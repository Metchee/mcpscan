use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use mcpscan_core::Severity;
use mcpscan_report::Format;

/// Security scanner for MCP (Model Context Protocol) servers.
#[derive(Parser)]
#[command(
    name = "mcpscan",
    version,
    about,
    long_about = None,
    after_help = "Exit codes: 0 clean, 1 findings at or above --fail-on (or changes for `diff`), \
                  2 invalid usage or configuration, 3 some servers unreachable.\n\
                  Rules: https://github.com/Metchee/mcpscan/tree/main/docs/rules"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Audit MCP servers for security issues.
    Scan(ScanArgs),
    /// Show what MCP servers expose: tools, prompts and resources.
    Inventory(InventoryArgs),
    /// Record a fingerprint of every tool in a lock file (default `mcp.lock`).
    Pin(PinArgs),
    /// Show what changed since `pin`: catches rug pulls.
    Diff(DiffArgs),
    /// List the detection rules.
    Rules,
}

#[derive(Args)]
pub struct CommonArgs {
    #[command(flatten)]
    pub target: Target,

    /// Only read the configuration: never start or contact a server.
    #[arg(long = "static")]
    pub static_only: bool,

    /// Seconds to wait for each server before giving up.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub timeout: u64,
}

#[derive(Args)]
pub struct ScanArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Pretty)]
    pub format: OutputFormat,

    /// Write the report to this file instead of standard output.
    #[arg(long, short, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Exit with code 1 when a finding is at least this severe.
    #[arg(long, value_name = "SEVERITY", default_value = "high", value_parser = parse_fail_on)]
    pub fail_on: FailOn,

    /// Policy file [default: .mcpscan.toml, if present].
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,

    /// Lock file to check for rug pulls [default: mcp.lock, if present].
    #[arg(long, value_name = "FILE")]
    pub lock: Option<PathBuf>,
}

#[derive(Args)]
pub struct InventoryArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Output format.
    #[arg(long, value_enum, default_value_t = InventoryFormat::Pretty)]
    pub format: InventoryFormat,
}

#[derive(Args)]
pub struct PinArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Lock file to write [default: mcp.lock].
    #[arg(long, value_name = "FILE")]
    pub lock: Option<PathBuf>,
}

#[derive(Args)]
pub struct DiffArgs {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Lock file to compare with [default: mcp.lock].
    #[arg(long, value_name = "FILE")]
    pub lock: Option<PathBuf>,
}

/// What to inspect. Exactly one must be given.
#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct Target {
    /// Every MCP client configuration found on this machine and in the
    /// current directory (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf).
    #[arg(long)]
    pub discover: bool,

    /// MCP client configuration file (Claude Desktop, Claude Code, Cursor, VS Code).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Command line that starts a local server over stdio. This RUNS the server.
    #[arg(long, value_name = "COMMAND")]
    pub stdio: Option<String>,

    /// URL of a remote server (Streamable HTTP).
    #[arg(long, value_name = "URL")]
    pub http: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum OutputFormat {
    Pretty,
    Json,
    Sarif,
}

impl From<OutputFormat> for Format {
    fn from(format: OutputFormat) -> Self {
        match format {
            OutputFormat::Pretty => Self::Pretty,
            OutputFormat::Json => Self::Json,
            OutputFormat::Sarif => Self::Sarif,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum InventoryFormat {
    Pretty,
    Json,
}

/// `--fail-on`: a severity, or `none` to always exit 0 on findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    None,
    Severity(Severity),
}

fn parse_fail_on(text: &str) -> Result<FailOn, String> {
    if text.eq_ignore_ascii_case("none") {
        return Ok(FailOn::None);
    }
    text.parse().map(FailOn::Severity).map_err(|error: String| {
        format!("{error} (expected none, info, low, medium, high or critical)")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_requires_exactly_one_target() {
        assert!(Cli::try_parse_from(["mcpscan", "scan"]).is_err());
        assert!(Cli::try_parse_from(["mcpscan", "scan", "--http", "a", "--stdio", "b"]).is_err());
        assert!(Cli::try_parse_from(["mcpscan", "scan", "--http", "https://x/mcp"]).is_ok());
    }

    #[test]
    fn parses_fail_on() {
        assert_eq!(parse_fail_on("none"), Ok(FailOn::None));
        assert_eq!(
            parse_fail_on("Medium"),
            Ok(FailOn::Severity(Severity::Medium))
        );
        assert!(parse_fail_on("urgent").is_err());
    }
}

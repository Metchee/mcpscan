use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use mcpscan_core::Engine;
use mcpscan_report::Format;

/// Security scanner for MCP (Model Context Protocol) servers.
#[derive(Parser)]
#[command(name = "mcpscan", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Audit one or more MCP servers.
    Scan(ScanArgs),
    /// Record a fingerprint of every tool in `mcp.lock`.
    Pin,
    /// Compare servers against `mcp.lock` to detect rug pulls.
    Diff,
}

#[derive(Args)]
struct ScanArgs {
    #[command(flatten)]
    target: Target,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Pretty)]
    format: OutputFormat,
}

/// What to scan. Exactly one must be given.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct Target {
    /// MCP client configuration file (Claude, Cursor, VS Code).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Command that starts a local server over stdio. This RUNS the server.
    #[arg(long)]
    stdio: Option<String>,

    /// URL of a remote server (Streamable HTTP).
    #[arg(long)]
    http: Option<String>,
}

impl Target {
    fn describe(&self) -> String {
        match (&self.config, &self.stdio, &self.http) {
            (Some(path), _, _) => format!("config file {}", path.display()),
            (_, Some(command), _) => format!("stdio command `{command}`"),
            (_, _, Some(url)) => format!("HTTP server {url}"),
            (None, None, None) => "nothing".to_owned(),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Pretty,
    Json,
}

impl From<OutputFormat> for Format {
    fn from(format: OutputFormat) -> Self {
        match format {
            OutputFormat::Pretty => Self::Pretty,
            OutputFormat::Json => Self::Json,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Pin | Command::Diff => {
            eprintln!("mcpscan: not implemented yet (planned for phase 4)");
            ExitCode::from(2)
        }
    }
}

fn scan(args: &ScanArgs) -> ExitCode {
    eprintln!(
        "mcpscan: connecting to {} is not implemented yet (planned for phase 1)",
        args.target.describe()
    );

    // No client and no rules yet: the pipeline runs end to end on empty input.
    let findings = Engine::new().run(&[]);

    match mcpscan_report::render(&findings, args.format.into()) {
        Ok(report) => {
            print!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mcpscan: {error}");
            ExitCode::FAILURE
        }
    }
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
}

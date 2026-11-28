use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use mcpscan_client::{CollectOptions, collect, load_config};
use mcpscan_core::{Engine, ServerConfig, ServerInventory, ServerSource};
use mcpscan_report::{Format, ReportError, sanitize};

/// Security scanner for MCP (Model Context Protocol) servers.
#[derive(Parser)]
#[command(name = "mcpscan", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Audit MCP servers for security issues.
    Scan(CommonArgs),
    /// Show what MCP servers expose: tools, prompts and resources.
    Inventory(CommonArgs),
    /// Record a fingerprint of every tool in `mcp.lock`.
    Pin,
    /// Compare servers against `mcp.lock` to detect rug pulls.
    Diff,
}

#[derive(Args)]
struct CommonArgs {
    #[command(flatten)]
    target: Target,

    /// Only read the configuration: never start or contact a server.
    #[arg(long = "static")]
    static_only: bool,

    /// Seconds to wait for each server before giving up.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    timeout: u64,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Pretty)]
    format: OutputFormat,
}

/// What to inspect. Exactly one must be given.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct Target {
    /// MCP client configuration file (Claude Desktop, Claude Code, Cursor, VS Code).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Command line that starts a local server over stdio. This RUNS the server.
    #[arg(long, value_name = "COMMAND")]
    stdio: Option<String>,

    /// URL of a remote server (Streamable HTTP).
    #[arg(long, value_name = "URL")]
    http: Option<String>,
}

impl Target {
    fn servers(&self) -> Result<Vec<ServerConfig>, String> {
        if let Some(path) = &self.config {
            return load_config(path).map_err(|error| error.to_string());
        }

        let source = if let Some(line) = &self.stdio {
            let mut words = split_command_line(line)
                .ok_or("--stdio: unbalanced quotes")?
                .into_iter();
            let command = words.next().ok_or("--stdio: missing command")?;
            ServerSource::Stdio {
                command,
                args: words.collect(),
            }
        } else if let Some(url) = &self.http {
            ServerSource::Http { url: url.clone() }
        } else {
            return Err("no target given".to_owned());
        };

        let name = match source {
            ServerSource::Stdio { .. } => "stdio",
            ServerSource::Http { .. } => "http",
        };
        Ok(vec![ServerConfig {
            name: name.to_owned(),
            source,
            env: Default::default(),
            headers: Default::default(),
        }])
    }
}

/// Splits a command line on whitespace, honouring single and double quotes.
///
/// Backslashes are kept as is (no escape sequences), so Windows paths such as
/// `C:\tools\server.exe` work. Returns `None` on an unclosed quote.
fn split_command_line(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;

    for character in line.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => current.push(character),
            None if character == '"' || character == '\'' => {
                quote = Some(character);
                in_word = true;
            }
            None if character.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            None => {
                current.push(character);
                in_word = true;
            }
        }
    }

    if quote.is_some() {
        return None;
    }
    if in_word {
        words.push(current);
    }
    Some(words)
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

/// Exit code for invalid arguments or configuration.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Inventory(args) => inventory(&args),
        Command::Pin | Command::Diff => {
            eprintln!("mcpscan: not implemented yet (planned for phase 4)");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn inventory(args: &CommonArgs) -> ExitCode {
    let gathered = match gather(args) {
        Ok(gathered) => gathered,
        Err(code) => return code,
    };
    let printed = print(mcpscan_report::render_inventory(
        &gathered.servers,
        args.format.into(),
    ));
    exit_code(printed, gathered.failures)
}

fn scan(args: &CommonArgs) -> ExitCode {
    let gathered = match gather(args) {
        Ok(gathered) => gathered,
        Err(code) => return code,
    };
    // Detection rules arrive in phase 2: the pipeline already runs end to end.
    let findings = Engine::new().run(&gathered.servers);
    let printed = print(mcpscan_report::render(&findings, args.format.into()));
    exit_code(printed, gathered.failures)
}

struct Gathered {
    servers: Vec<ServerInventory>,
    /// Servers that could not be reached. They are still in `servers`, with
    /// only their configuration, so static checks can run on them.
    failures: usize,
}

fn gather(args: &CommonArgs) -> Result<Gathered, ExitCode> {
    let configs = args.target.servers().map_err(|error| {
        eprintln!("mcpscan: {error}");
        ExitCode::from(EXIT_USAGE)
    })?;

    if args.static_only {
        return Ok(Gathered {
            servers: configs
                .into_iter()
                .map(ServerInventory::from_config)
                .collect(),
            failures: 0,
        });
    }

    warn_before_starting_local_servers(&configs);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            eprintln!("mcpscan: could not start the async runtime: {error}");
            ExitCode::FAILURE
        })?;
    let options = CollectOptions {
        timeout: Duration::from_secs(args.timeout),
        ..CollectOptions::default()
    };

    let mut gathered = Gathered {
        servers: Vec::with_capacity(configs.len()),
        failures: 0,
    };
    for config in configs {
        match runtime.block_on(collect(&config, &options)) {
            Ok(inventory) => gathered.servers.push(inventory),
            Err(error) => {
                // The error may quote the server's own words: sanitize it.
                eprintln!(
                    "mcpscan: {}: {}",
                    sanitize(&config.name),
                    sanitize(&error.to_string())
                );
                gathered.failures += 1;
                gathered.servers.push(ServerInventory::from_config(config));
            }
        }
    }
    Ok(gathered)
}

/// ADR 0002: starting a stdio server runs its code, so say so first.
fn warn_before_starting_local_servers(configs: &[ServerConfig]) {
    let local: Vec<String> = configs
        .iter()
        .filter(|config| matches!(config.source, ServerSource::Stdio { .. }))
        .map(|config| sanitize(&config.name))
        .collect();
    if !local.is_empty() {
        eprintln!(
            "mcpscan: warning: starting {} local server(s) to inspect them ({}). \
             This runs their code on this machine; use --static to avoid it.",
            local.len(),
            local.join(", ")
        );
    }
}

fn print(report: Result<String, ReportError>) -> bool {
    match report {
        Ok(text) => {
            print!("{text}");
            true
        }
        Err(error) => {
            eprintln!("mcpscan: {error}");
            false
        }
    }
}

fn exit_code(printed: bool, failures: usize) -> ExitCode {
    if printed && failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn target_of(args: &[&str]) -> Target {
        match Cli::try_parse_from(args).unwrap().command {
            Command::Scan(common) | Command::Inventory(common) => common.target,
            Command::Pin | Command::Diff => unreachable!("tests only parse scan or inventory"),
        }
    }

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
    fn stdio_command_line_honours_quotes() {
        let servers = target_of(&[
            "mcpscan",
            "inventory",
            "--stdio",
            "node 'my server.js' --port 3000",
        ])
        .servers()
        .unwrap();

        assert_eq!(
            servers[0].source,
            ServerSource::Stdio {
                command: "node".into(),
                args: vec!["my server.js".into(), "--port".into(), "3000".into()],
            }
        );
    }

    #[test]
    fn command_line_keeps_windows_paths_and_empty_quotes() {
        assert_eq!(
            split_command_line(r#"C:\tools\server.exe "C:\My Files\a.json" '' x"#).unwrap(),
            [r"C:\tools\server.exe", r"C:\My Files\a.json", "", "x"]
        );
    }

    #[test]
    fn stdio_rejects_unbalanced_quotes() {
        let target = target_of(&["mcpscan", "scan", "--stdio", "node 'oops"]);
        assert!(target.servers().is_err());
    }
}

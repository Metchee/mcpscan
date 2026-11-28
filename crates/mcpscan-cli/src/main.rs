mod args;
mod gather;

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use mcpscan_core::{ChangeKind, Engine, ItemKind, LockFile, Policy};
use mcpscan_report::{Format, Report, sanitize};

use crate::args::{Cli, Command, DiffArgs, FailOn, InventoryArgs, PinArgs, ScanArgs};
use crate::gather::{Gathered, gather};

/// Exit codes, documented in the README.
mod exit {
    /// Findings at or above `--fail-on`, or changes reported by `diff`.
    pub const FINDINGS: u8 = 1;
    /// Invalid arguments, configuration, policy or lock file.
    pub const USAGE: u8 = 2;
    /// Some servers could not be reached.
    pub const UNREACHABLE: u8 = 3;
}

const DEFAULT_POLICY: &str = ".mcpscan.toml";
const DEFAULT_LOCK: &str = "mcp.lock";

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Inventory(args) => inventory(&args),
        Command::Pin(args) => pin(&args),
        Command::Diff(args) => diff(&args),
        Command::Rules => {
            rules();
            Ok(ExitCode::SUCCESS)
        }
    };
    result.unwrap_or_else(|code| code)
}

/// A command's outcome: `Err` carries the exit code of an early failure,
/// already reported on stderr.
type Outcome = Result<ExitCode, ExitCode>;

fn usage_error(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("mcpscan: {message}");
    ExitCode::from(exit::USAGE)
}

fn scan(args: &ScanArgs) -> Outcome {
    let policy = load_policy(args.policy.as_deref())?;
    let lock = load_lock(args.lock.as_deref(), false)?;
    let gathered = gather(&args.common)?;

    let engine = Engine::with_default_rules().with_policy(policy);
    let findings = engine.run(&gathered.servers, lock.as_ref());
    let rules = engine.rules();
    let report = Report {
        findings: &findings,
        rules: &rules,
        servers: &gathered.servers,
    };
    let text = mcpscan_report::render(&report, args.format.into()).map_err(usage_error)?;
    write_output(&text, args.output.as_deref())?;

    let failing = match args.fail_on {
        FailOn::None => false,
        FailOn::Severity(threshold) => findings.iter().any(|f| f.severity >= threshold),
    };
    Ok(if failing {
        ExitCode::from(exit::FINDINGS)
    } else {
        unreachable_code(&gathered)
    })
}

fn inventory(args: &InventoryArgs) -> Outcome {
    let gathered = gather(&args.common)?;
    let format = match args.format {
        args::InventoryFormat::Pretty => Format::Pretty,
        args::InventoryFormat::Json => Format::Json,
    };
    let text = mcpscan_report::render_inventory(&gathered.servers, format).map_err(usage_error)?;
    write_output(&text, None)?;
    Ok(unreachable_code(&gathered))
}

fn pin(args: &PinArgs) -> Outcome {
    if args.common.static_only {
        return Err(usage_error(
            "pin needs to connect to the servers; drop --static",
        ));
    }
    let path = args.lock.as_deref().unwrap_or(Path::new(DEFAULT_LOCK));
    let gathered = gather(&args.common)?;

    // Keep entries of servers that were not reached this time.
    let mut lock = load_lock(Some(path), false)?.unwrap_or_default();
    let fresh = LockFile::from_servers(&gathered.servers);
    let pinned_tools: usize = fresh
        .servers
        .values()
        .map(|server| server.tools.len())
        .sum();
    let pinned_servers = fresh.servers.len();
    lock.version = fresh.version;
    lock.servers.extend(fresh.servers);

    let text = serde_json::to_string_pretty(&lock).map_err(usage_error)? + "\n";
    std::fs::write(path, text)
        .map_err(|error| usage_error(format!("could not write {}: {error}", path.display())))?;
    eprintln!(
        "mcpscan: pinned {pinned_tools} tool(s) from {pinned_servers} server(s) in {}",
        path.display()
    );
    Ok(unreachable_code(&gathered))
}

fn diff(args: &DiffArgs) -> Outcome {
    if args.common.static_only {
        return Err(usage_error(
            "diff needs to connect to the servers; drop --static",
        ));
    }
    let path = args.lock.as_deref().unwrap_or(Path::new(DEFAULT_LOCK));
    let Some(lock) = load_lock(Some(path), true)? else {
        return Err(usage_error(format!(
            "{} not found: run `mcpscan pin` first",
            path.display()
        )));
    };
    let gathered = gather(&args.common)?;

    let mut changed = 0;
    for server in &gathered.servers {
        let Some(changes) = lock.compare(server) else {
            if server.server_info.is_some() {
                println!("{}: not pinned", sanitize(server.name()));
            }
            continue;
        };
        if changes.is_empty() {
            println!("{}: unchanged", sanitize(server.name()));
            continue;
        }
        println!("{}: {} change(s)", sanitize(server.name()), changes.len());
        for change in changes {
            changed += 1;
            let what = match change.item {
                ItemKind::Instructions => "instructions".to_owned(),
                ItemKind::Tool => format!("tool `{}`", sanitize(&change.name)),
                ItemKind::Prompt => format!("prompt `{}`", sanitize(&change.name)),
                ItemKind::Resource => format!("resource `{}`", sanitize(&change.name)),
            };
            match change.kind {
                ChangeKind::Added => println!("  + {what}"),
                ChangeKind::Removed => println!("  - {what}"),
                ChangeKind::Modified {
                    old_description,
                    new_description,
                } => {
                    println!("  ~ {what}");
                    if old_description != new_description {
                        println!(
                            "      was: {}",
                            sanitize(&old_description.unwrap_or_default())
                        );
                        println!(
                            "      now: {}",
                            sanitize(&new_description.unwrap_or_default())
                        );
                    } else {
                        println!("      schema or annotations changed");
                    }
                }
            }
        }
    }

    Ok(if changed > 0 {
        ExitCode::from(exit::FINDINGS)
    } else {
        unreachable_code(&gathered)
    })
}

fn rules() {
    for rule in Engine::with_default_rules().rules() {
        println!(
            "{}  {:<22} {:<8}  {}",
            rule.id,
            rule.name,
            rule.default_severity.as_str(),
            rule.summary
        );
    }
}

fn unreachable_code(gathered: &Gathered) -> ExitCode {
    if gathered.failures > 0 {
        ExitCode::from(exit::UNREACHABLE)
    } else {
        ExitCode::SUCCESS
    }
}

/// Loads `--policy`, or `.mcpscan.toml` from the current directory if present.
fn load_policy(path: Option<&Path>) -> Result<Policy, ExitCode> {
    let (path, required) = match path {
        Some(path) => (path, true),
        None => (Path::new(DEFAULT_POLICY), false),
    };
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .parse()
            .map_err(|error| usage_error(format!("{}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
            Ok(Policy::default())
        }
        Err(error) => Err(usage_error(format!(
            "could not read {}: {error}",
            path.display()
        ))),
    }
}

/// Loads a lock file. A missing default file is not an error.
fn load_lock(path: Option<&Path>, required: bool) -> Result<Option<LockFile>, ExitCode> {
    let explicit = path.is_some();
    let path = path.unwrap_or(Path::new(DEFAULT_LOCK));
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .parse()
            .map(Some)
            .map_err(|error| usage_error(format!("{}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !(required && explicit) => {
            Ok(None)
        }
        Err(error) => Err(usage_error(format!(
            "could not read {}: {error}",
            path.display()
        ))),
    }
}

fn write_output(text: &str, path: Option<&Path>) -> Result<(), ExitCode> {
    match path {
        Some(path) => std::fs::write(path, text)
            .map_err(|error| usage_error(format!("could not write {}: {error}", path.display()))),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

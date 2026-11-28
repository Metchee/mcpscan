//! Turning the command-line target into server inventories.

use std::process::ExitCode;
use std::time::Duration;

use mcpscan_client::{CollectOptions, ConfigError, collect, discover, load_config};
use mcpscan_core::{ServerConfig, ServerInventory, ServerSource};
use mcpscan_report::sanitize;

use crate::args::{CommonArgs, Target};
use crate::usage_error;

pub struct Gathered {
    pub servers: Vec<ServerInventory>,
    /// Servers that could not be reached. They are still in `servers`, with
    /// only their configuration, so static checks can run on them.
    pub failures: usize,
}

pub fn gather(args: &CommonArgs) -> Result<Gathered, ExitCode> {
    let configs = servers(&args.target).map_err(usage_error)?;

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

fn servers(target: &Target) -> Result<Vec<ServerConfig>, String> {
    if target.discover {
        return discovered_servers();
    }
    if let Some(path) = &target.config {
        return load_config(path).map_err(|error| error.to_string());
    }

    let (name, source) = if let Some(line) = &target.stdio {
        let mut words = split_command_line(line)
            .ok_or("--stdio: unbalanced quotes")?
            .into_iter();
        let command = words.next().ok_or("--stdio: missing command")?;
        (
            "stdio",
            ServerSource::Stdio {
                command,
                args: words.collect(),
            },
        )
    } else if let Some(url) = &target.http {
        ("http", ServerSource::Http { url: url.clone() })
    } else {
        return Err("no target given".to_owned());
    };
    Ok(vec![ServerConfig::new(name, source)])
}

/// Servers of every configuration file found on the machine. Names are
/// prefixed with the client (`cursor/github`) so they stay unique.
fn discovered_servers() -> Result<Vec<ServerConfig>, String> {
    let known = discover();
    if known.is_empty() {
        return Err("no MCP client configuration found; use --config <FILE>".to_owned());
    }

    let mut servers = Vec::new();
    for config in known {
        match load_config(&config.path) {
            Ok(found) => {
                eprintln!(
                    "mcpscan: {}: {} server(s) in {}",
                    config.client,
                    found.len(),
                    config.path.display()
                );
                servers.extend(found.into_iter().map(|mut server| {
                    server.name = format!("{}/{}", config.client, server.name);
                    server
                }));
            }
            // `~/.claude.json` exists for every Claude Code user, with or without servers.
            Err(ConfigError::NoServers { .. }) => {}
            Err(error) => eprintln!("mcpscan: warning: skipping {error}"),
        }
    }
    Ok(servers)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_command_line_honours_quotes() {
        let target = Target {
            discover: false,
            config: None,
            stdio: Some("node 'my server.js' --port 3000".into()),
            http: None,
        };
        let servers = servers(&target).unwrap();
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
        assert!(split_command_line("node 'oops").is_none());
    }
}

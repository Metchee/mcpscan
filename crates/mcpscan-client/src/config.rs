//! Reading MCP client configuration files.
//!
//! Two layouts exist in the wild and are both accepted:
//!
//! - `{"mcpServers": {...}}`: Claude Desktop, Claude Code (`.mcp.json`,
//!   `~/.claude.json`) and Cursor (`.cursor/mcp.json`).
//! - `{"servers": {...}}`: VS Code (`.vscode/mcp.json`).
//!
//! `~/.claude.json` also keeps per-project servers under
//! `projects.<path>.mcpServers`; they are named `<project folder>/<server>`.
//!
//! Each entry has either a `command` (stdio) or a `url` (remote).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use mcpscan_core::{Origin, ServerConfig, ServerSource};
use serde::Deserialize;

/// Configuration files larger than this are rejected rather than parsed.
const MAX_CONFIG_BYTES: u64 = 10 * 1024 * 1024;

/// Errors raised while reading a configuration file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{} is larger than {MAX_CONFIG_BYTES} bytes", path.display())]
    TooLarge { path: PathBuf },
    #[error("{} is not valid JSON: {source}", path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("{} has no `mcpServers` or `servers` section", path.display())]
    NoServers { path: PathBuf },
    #[error("server `{name}` in {} has neither a `command` nor a `url`", path.display())]
    NoTransport { path: PathBuf, name: String },
}

#[derive(Deserialize)]
struct RawFile {
    #[serde(rename = "mcpServers")]
    mcp_servers: Option<BTreeMap<String, RawServer>>,
    servers: Option<BTreeMap<String, RawServer>>,
    /// `~/.claude.json` keeps per-project servers under `projects.<path>`.
    projects: Option<BTreeMap<String, RawProject>>,
}

#[derive(Deserialize)]
struct RawProject {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, RawServer>,
}

#[derive(Deserialize)]
struct RawServer {
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, serde_json::Value>,
    url: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, serde_json::Value>,
}

/// Reads every server declared in a configuration file. Nothing is started.
pub fn load_config(path: &Path) -> Result<Vec<ServerConfig>, ConfigError> {
    let read_error = |source| ConfigError::Read {
        path: path.to_owned(),
        source,
    };
    let size = std::fs::metadata(path).map_err(read_error)?.len();
    if size > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_owned(),
        });
    }
    let text = std::fs::read_to_string(path).map_err(read_error)?;
    parse_config(&text, path)
}

/// Parses the text of a configuration file. `origin` is only used in errors.
pub fn parse_config(text: &str, origin: &Path) -> Result<Vec<ServerConfig>, ConfigError> {
    let raw: RawFile = serde_json::from_str(text).map_err(|source| ConfigError::Parse {
        path: origin.to_owned(),
        source,
    })?;

    if raw.mcp_servers.is_none() && raw.servers.is_none() && raw.projects.is_none() {
        return Err(ConfigError::NoServers {
            path: origin.to_owned(),
        });
    }

    // Project servers are named `<project folder>/<server>`, so two projects
    // declaring a server with the same name stay distinct.
    let project_servers = raw
        .projects
        .into_iter()
        .flatten()
        .flat_map(|(path, project)| {
            let folder = project_folder(&path).to_owned();
            project
                .mcp_servers
                .into_iter()
                .map(move |(name, server)| (format!("{folder}/{name}"), name, server))
        });

    raw.mcp_servers
        .into_iter()
        .flatten()
        .chain(raw.servers.into_iter().flatten())
        .map(|(name, server)| (name.clone(), name, server))
        .chain(project_servers)
        .map(|(display, key, server)| to_server_config(display, &key, server, origin, text))
        .collect()
}

/// Last component of a project path, whatever the separator.
fn project_folder(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|folder| !folder.is_empty())
        .unwrap_or(path)
}

/// 1-based line of the `"name":` key that opens a server entry, so reports
/// (SARIF in particular) can point at it. Falls back to line 1.
fn line_of_entry(text: &str, name: &str) -> u32 {
    let key = format!("\"{name}\"");
    let offset = text
        .match_indices(&key)
        .map(|(at, _)| at)
        .find(|&at| text[at + key.len()..].trim_start().starts_with(':'));
    let line = offset.map_or(1, |at| text[..at].matches('\n').count() + 1);
    u32::try_from(line).unwrap_or(u32::MAX)
}

/// `name` is the name shown in reports; `key` is the JSON key of the entry.
fn to_server_config(
    name: String,
    key: &str,
    raw: RawServer,
    origin: &Path,
    text: &str,
) -> Result<ServerConfig, ConfigError> {
    let source = match (raw.command, raw.url) {
        (Some(command), _) => ServerSource::Stdio {
            command,
            args: raw.args,
        },
        (None, Some(url)) => ServerSource::Http { url },
        (None, None) => {
            return Err(ConfigError::NoTransport {
                path: origin.to_owned(),
                name,
            });
        }
    };

    let line = line_of_entry(text, key);
    Ok(ServerConfig {
        name,
        source,
        env: stringify_values(raw.env),
        headers: stringify_values(raw.headers),
        origin: Some(Origin {
            path: origin.to_string_lossy().into_owned(),
            line,
        }),
    })
}

/// Keeps non-string values (numbers, booleans) instead of rejecting the file:
/// a secret is a secret whatever its JSON type.
fn stringify_values(map: BTreeMap<String, serde_json::Value>) -> BTreeMap<String, String> {
    map.into_iter()
        .map(|(key, value)| {
            let value = match value {
                serde_json::Value::String(text) => text,
                other => other.to_string(),
            };
            (key, value)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Vec<ServerConfig>, ConfigError> {
        parse_config(text, Path::new("test.json"))
    }

    #[test]
    fn reads_claude_and_cursor_layout() {
        let servers = parse(
            r#"{
                "mcpServers": {
                    "files": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                        "env": { "DEBUG": "1", "PORT": 8080 }
                    },
                    "remote": { "url": "https://example.com/mcp", "headers": { "Authorization": "Bearer x" } }
                }
            }"#,
        )
        .unwrap();

        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "files");
        assert_eq!(
            servers[0].source,
            ServerSource::Stdio {
                command: "npx".into(),
                args: vec![
                    "-y".into(),
                    "@modelcontextprotocol/server-filesystem".into(),
                    "/tmp".into()
                ],
            }
        );
        assert_eq!(servers[0].env["PORT"], "8080");
        assert_eq!(
            servers[1].source,
            ServerSource::Http {
                url: "https://example.com/mcp".into()
            }
        );
        assert_eq!(servers[1].headers["Authorization"], "Bearer x");
        assert_eq!(servers[0].origin.as_ref().map(|o| o.line), Some(3));
        assert_eq!(servers[1].origin.as_ref().map(|o| o.line), Some(8));
    }

    #[test]
    fn reads_vscode_layout() {
        let servers = parse(
            r#"{ "inputs": [], "servers": { "gh": { "type": "http", "url": "https://api.example.com/mcp" } } }"#,
        )
        .unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "gh");
    }

    #[test]
    fn reads_claude_code_project_servers() {
        let servers = parse(
            r#"{
                "numStartups": 12,
                "mcpServers": { "global": { "command": "uvx", "args": ["mcp-server-time"] } },
                "projects": {
                    "/home/me/app": { "allowedTools": [], "mcpServers": {
                        "db": { "command": "npx", "args": ["db-mcp"] } } },
                    "C:\\Users\\me\\site\\": { "mcpServers": {
                        "db": { "type": "http", "url": "https://db.example/mcp" } } },
                    "/home/me/empty": { "history": [] }
                }
            }"#,
        )
        .unwrap();

        let names: Vec<&str> = servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["global", "app/db", "site/db"]);
        assert_eq!(servers[1].origin.as_ref().map(|o| o.line), Some(6));
    }

    #[test]
    fn rejects_a_file_without_servers() {
        assert!(matches!(
            parse(r#"{ "theme": "dark" }"#),
            Err(ConfigError::NoServers { .. })
        ));
    }

    #[test]
    fn rejects_a_server_without_transport() {
        assert!(matches!(
            parse(r#"{ "mcpServers": { "broken": { "args": [] } } }"#),
            Err(ConfigError::NoTransport { name, .. }) if name == "broken"
        ));
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(matches!(
            parse("{ not json"),
            Err(ConfigError::Parse { .. })
        ));
    }
}

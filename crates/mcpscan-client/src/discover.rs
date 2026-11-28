//! Finding the MCP client configuration files present on this machine.

use std::path::{Path, PathBuf};

/// A configuration file that exists on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownConfig {
    /// Short identifier of the client, used to prefix server names
    /// (`cursor/github`), e.g. `claude-desktop`, `vscode-project`.
    pub client: &'static str,
    pub path: PathBuf,
}

/// Directories the lookup depends on, so it can be tested.
#[derive(Debug, Clone, Default)]
struct Places {
    home: Option<PathBuf>,
    /// `%APPDATA%` on Windows.
    app_data: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME` on Linux.
    xdg_config: Option<PathBuf>,
    current_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    Windows,
    Mac,
    Other,
}

/// Every known client configuration file that exists, user-level files
/// first, then project files of the current directory.
pub fn discover() -> Vec<KnownConfig> {
    let env_dir = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let places = Places {
        home: env_dir("HOME").or_else(|| env_dir("USERPROFILE")),
        app_data: env_dir("APPDATA"),
        xdg_config: env_dir("XDG_CONFIG_HOME"),
        current_dir: std::env::current_dir().ok(),
    };
    let os = if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Mac
    } else {
        Platform::Other
    };

    let mut found: Vec<KnownConfig> = Vec::new();
    for candidate in candidates(&places, os) {
        // The same file can be reached twice (current directory = home).
        let duplicate = found
            .iter()
            .any(|known| same_file(&known.path, &candidate.path));
        if candidate.path.is_file() && !duplicate {
            found.push(candidate);
        }
    }
    found
}

fn candidates(places: &Places, os: Platform) -> Vec<KnownConfig> {
    let mut out = Vec::new();
    let mut add = |client: &'static str, path: Option<PathBuf>| {
        if let Some(path) = path {
            out.push(KnownConfig { client, path });
        }
    };
    let home = |relative: &str| places.home.as_ref().map(|home| home.join(relative));

    // Per-OS location of "application settings".
    let app_settings = |relative: &str| match os {
        Platform::Windows => places.app_data.as_ref().map(|dir| dir.join(relative)),
        Platform::Mac => home("Library/Application Support").map(|dir| dir.join(relative)),
        Platform::Other => places
            .xdg_config
            .clone()
            .or_else(|| home(".config"))
            .map(|dir| dir.join(relative)),
    };

    add(
        "claude-desktop",
        app_settings("Claude/claude_desktop_config.json"),
    );
    add("claude-code", home(".claude.json"));
    add("cursor", home(".cursor/mcp.json"));
    add("vscode", app_settings("Code/User/mcp.json"));
    add("windsurf", home(".codeium/windsurf/mcp_config.json"));

    if let Some(project) = &places.current_dir {
        add("claude-code-project", Some(project.join(".mcp.json")));
        add("cursor-project", Some(project.join(".cursor/mcp.json")));
        add("vscode-project", Some(project.join(".vscode/mcp.json")));
    }
    out
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places {
            home: Some(PathBuf::from("/home/me")),
            app_data: Some(PathBuf::from("C:/Users/me/AppData/Roaming")),
            xdg_config: None,
            current_dir: Some(PathBuf::from("/work/app")),
        }
    }

    fn paths(os: Platform) -> Vec<(String, String)> {
        candidates(&places(), os)
            .into_iter()
            .map(|known| {
                (
                    known.client.to_owned(),
                    known.path.to_string_lossy().replace('\\', "/"),
                )
            })
            .collect()
    }

    #[test]
    fn knows_where_each_client_keeps_its_configuration() {
        let linux = paths(Platform::Other);
        assert!(linux.contains(&(
            "claude-desktop".into(),
            "/home/me/.config/Claude/claude_desktop_config.json".into()
        )));
        assert!(linux.contains(&("claude-code".into(), "/home/me/.claude.json".into())));
        assert!(linux.contains(&("vscode-project".into(), "/work/app/.vscode/mcp.json".into())));

        let windows = paths(Platform::Windows);
        assert!(windows.contains(&(
            "claude-desktop".into(),
            "C:/Users/me/AppData/Roaming/Claude/claude_desktop_config.json".into()
        )));
        assert!(windows.contains(&(
            "vscode".into(),
            "C:/Users/me/AppData/Roaming/Code/User/mcp.json".into()
        )));

        let mac = paths(Platform::Mac);
        assert!(mac.contains(&("cursor".into(), "/home/me/.cursor/mcp.json".into())));
        assert!(mac.contains(&(
            "claude-desktop".into(),
            "/home/me/Library/Application Support/Claude/claude_desktop_config.json".into()
        )));
    }

    #[test]
    fn copes_with_missing_directories() {
        assert!(candidates(&Places::default(), Platform::Other).is_empty());
    }
}

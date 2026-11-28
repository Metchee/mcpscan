//! Finding the program behind a configured `command`.
//!
//! On Windows, MCP configurations usually say `npx` or `uvx`, which are really
//! `npx.cmd` / `uvx.exe` somewhere on `PATH`. Rust only tries `.exe` on its
//! own, so the lookup follows `PATHEXT` like a shell would. The current
//! directory is deliberately not searched, unlike `cmd.exe`: a scanner should
//! not run a `npx.cmd` planted in whatever folder it was started from.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Resolves `command` to the program to start.
pub(crate) fn resolve(command: &str) -> PathBuf {
    if cfg!(windows) {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        resolve_in(command, std::env::var_os("PATH").as_deref(), &pathext)
    } else {
        PathBuf::from(command)
    }
}

/// Windows lookup with explicit `PATH` and `PATHEXT` values, for tests.
fn resolve_in(command: &str, path: Option<&OsStr>, pathext: &str) -> PathBuf {
    let as_given = Path::new(command);
    // An explicit extension or a path (`.\server`, `C:\tools\server`) is used as is.
    if as_given.extension().is_some() || as_given.components().count() > 1 {
        return as_given.to_owned();
    }

    let extensions: Vec<&str> = pathext.split(';').filter(|ext| !ext.is_empty()).collect();
    for directory in path.map(std::env::split_paths).into_iter().flatten() {
        for extension in &extensions {
            let candidate = directory.join(format!("{command}{extension}"));
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    as_given.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mcpscan-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn finds_a_batch_file_through_pathext() {
        let dir = temp_dir("pathext");
        std::fs::write(dir.join("fakenpx.cmd"), "@echo off").unwrap();

        // Lowercase extensions so the test also holds on case-sensitive file systems.
        let found = resolve_in("fakenpx", Some(dir.as_os_str()), ".exe;.cmd");

        assert_eq!(found, dir.join("fakenpx.cmd"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keeps_explicit_paths_and_extensions() {
        assert_eq!(
            resolve_in("server.exe", None, ".CMD"),
            PathBuf::from("server.exe")
        );
        assert_eq!(
            resolve_in("./server", None, ".CMD"),
            PathBuf::from("./server")
        );
    }

    #[test]
    fn falls_back_to_the_bare_name() {
        assert_eq!(
            resolve_in("not-installed", None, ".CMD"),
            PathBuf::from("not-installed")
        );
    }
}

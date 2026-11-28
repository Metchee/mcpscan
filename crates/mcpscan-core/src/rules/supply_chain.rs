use crate::{
    Confidence, Context, Element, Finding, Location, Rule, ServerInventory, ServerSource, Severity,
};

/// `MCP006`: how a stdio server gets installed. `npx some-server` downloads
/// and runs whatever version is current at every start, so a hijacked
/// package or a typo in its name compromises the machine.
pub struct SupplyChain;

const ID: &str = "MCP006";

/// Widely used MCP packages, to recognise near-miss names.
const KNOWN_PACKAGES: &[&str] = &[
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/inspector",
    "@playwright/mcp",
    "@upstash/context7-mcp",
    "@notionhq/notion-mcp-server",
    "@stripe/mcp",
    "@supabase/mcp-server-supabase",
    "@sentry/mcp-server",
    "mcp-server-fetch",
    "mcp-server-git",
    "mcp-server-time",
    "mcp-server-sqlite",
];

/// Flags taking a value, so the value is not mistaken for the package.
const NPX_VALUE_FLAGS: &[&str] = &["-p", "--package", "-c", "--call", "--registry"];
const UVX_VALUE_FLAGS: &[&str] = &[
    "--from",
    "--with",
    "--python",
    "-p",
    "--index-url",
    "--index",
];
const DOCKER_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--env",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "--name",
    "--network",
    "-w",
    "--workdir",
    "--entrypoint",
    "-u",
    "--user",
    "--env-file",
    "--mount",
    "--platform",
    "-l",
    "--label",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Npm,
    Python,
}

impl Rule for SupplyChain {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "supply-chain"
    }

    fn summary(&self) -> &'static str {
        "Servers installed from unpinned or look-alike packages, or from piped scripts."
    }

    fn default_severity(&self) -> Severity {
        Severity::High
    }

    fn check(&self, server: &ServerInventory, _context: &Context<'_>) -> Vec<Finding> {
        let ServerSource::Stdio { command, args } = &server.config.source else {
            return Vec::new();
        };
        let location = || Location::new(server.name(), Element::Config).with_field("args");
        let mut findings = Vec::new();

        if let Some((package, ecosystem)) = package_spec(command, args) {
            let (name, version) = split_version(package, ecosystem);

            if let Some(known) = typosquat_of(name) {
                findings.push(
                    Finding::new(
                        ID,
                        Severity::High,
                        format!("package `{name}` is one or two letters away from the well-known `{known}`: possible typosquatting"),
                        location(),
                    )
                    .with_confidence(Confidence::Medium),
                );
            }

            match version {
                None | Some("latest" | "next" | "*" | "") => findings.push(
                    Finding::new(
                        ID,
                        Severity::Medium,
                        format!("package `{name}` is not pinned: every start runs whatever version is published at that moment"),
                        location(),
                    )
                    .with_evidence(package.to_owned()),
                ),
                Some(version) if !is_exact(version) => findings.push(
                    Finding::new(
                        ID,
                        Severity::Low,
                        format!("package `{name}` uses the version range `{version}` instead of an exact version"),
                        location(),
                    )
                    .with_evidence(package.to_owned()),
                ),
                Some(_) => {}
            }
        }

        if let Some(image) = docker_image(command, args) {
            let pinned = image.contains("@sha256:");
            let tag = image
                .rsplit_once(':')
                .map(|(_, tag)| tag)
                .filter(|tag| !tag.contains('/'));
            if !pinned && matches!(tag, None | Some("latest")) {
                findings.push(
                    Finding::new(
                        ID,
                        Severity::Low,
                        format!("container image `{image}` is not pinned to a version or digest"),
                        location(),
                    )
                    .with_evidence(image.to_owned()),
                );
            }
        }

        if pipes_a_download_into_a_shell(command, args) {
            findings.push(Finding::new(
                ID,
                Severity::High,
                "downloads a script and runs it at every start",
                location(),
            ));
        }

        findings
    }
}

fn program_name(command: &str) -> String {
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let lowered = file.to_ascii_lowercase();
    [".exe", ".cmd", ".bat", ".ps1"]
        .iter()
        .find_map(|ext| lowered.strip_suffix(ext))
        .unwrap_or(&lowered)
        .to_owned()
}

/// The package a launcher (`npx`, `pnpm dlx`, `uvx`...) will download.
fn package_spec<'a>(command: &str, args: &'a [String]) -> Option<(&'a str, Ecosystem)> {
    let program = program_name(command);
    let (rest, ecosystem, value_flags): (&[String], _, &[&str]) = match program.as_str() {
        "npx" | "bunx" => (args, Ecosystem::Npm, NPX_VALUE_FLAGS),
        "pnpm" | "yarn" | "bun" if args.first().is_some_and(|a| a == "dlx" || a == "x") => {
            (&args[1..], Ecosystem::Npm, NPX_VALUE_FLAGS)
        }
        "npm" if args.first().is_some_and(|a| a == "exec" || a == "x") => {
            (&args[1..], Ecosystem::Npm, NPX_VALUE_FLAGS)
        }
        "uvx" => (args, Ecosystem::Python, UVX_VALUE_FLAGS),
        "uv" | "pipx" if args.first().is_some_and(|a| a == "run" || a == "tool") => {
            let skip = if args.get(1).is_some_and(|a| a == "run") {
                2
            } else {
                1
            };
            (
                args.get(skip..).unwrap_or_default(),
                Ecosystem::Python,
                UVX_VALUE_FLAGS,
            )
        }
        _ => return None,
    };

    // An explicit `--package`/`--from` names the package directly.
    if let Some(index) = rest
        .iter()
        .position(|arg| arg == "-p" || arg == "--package" || arg == "--from")
    {
        return rest.get(index + 1).map(|value| (value.as_str(), ecosystem));
    }
    first_positional(rest, value_flags).map(|package| (package, ecosystem))
}

fn first_positional<'a>(args: &'a [String], value_flags: &[&str]) -> Option<&'a str> {
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            continue;
        }
        if arg.starts_with('-') {
            skip_next = value_flags.contains(&arg.as_str());
            continue;
        }
        return Some(arg);
    }
    None
}

/// Splits `@scope/name@1.2.3` / `name==1.2` into name and version.
fn split_version(spec: &str, ecosystem: Ecosystem) -> (&str, Option<&str>) {
    match ecosystem {
        Ecosystem::Npm => {
            // Skip the `@` that starts a scope.
            let search_from = usize::from(spec.starts_with('@'));
            match spec[search_from..].find('@') {
                Some(at) => {
                    let at = at + search_from;
                    (&spec[..at], Some(&spec[at + 1..]))
                }
                None => (spec, None),
            }
        }
        Ecosystem::Python => {
            for separator in ["==", "@", ">=", "~=", "<="] {
                if let Some((name, version)) = spec.split_once(separator) {
                    let version = if separator == "==" || separator == "@" {
                        version
                    } else {
                        // Keep the operator so it reads as a range.
                        &spec[name.len()..]
                    };
                    return (name, Some(version));
                }
            }
            (spec, None)
        }
    }
}

fn is_exact(version: &str) -> bool {
    !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn typosquat_of(name: &str) -> Option<&'static str> {
    let lowered = name.to_ascii_lowercase();
    // A known package is not a typo of its neighbour (`server-github` vs `server-gitlab`).
    if KNOWN_PACKAGES.contains(&lowered.as_str()) {
        return None;
    }
    KNOWN_PACKAGES.iter().copied().find(|known| {
        if lowered == *known {
            return false;
        }
        let distance = levenshtein(&lowered, known);
        // Unscoped copies of scoped packages: `server-filesystem`.
        let unscoped_copy = known
            .split_once('/')
            .is_some_and(|(_, bare)| lowered == bare && known.starts_with('@'));
        (1..=2).contains(&distance) || unscoped_copy
    })
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut current = vec![i + 1; b.len() + 1];
        for (j, &cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitution.min(previous[j + 1] + 1).min(current[j] + 1);
        }
        previous = current;
    }
    previous[b.len()]
}

fn docker_image<'a>(command: &str, args: &'a [String]) -> Option<&'a str> {
    let program = program_name(command);
    if !matches!(program.as_str(), "docker" | "podman") {
        return None;
    }
    let run = args.iter().position(|arg| arg == "run")?;
    first_positional(&args[run + 1..], DOCKER_VALUE_FLAGS)
}

fn pipes_a_download_into_a_shell(command: &str, args: &[String]) -> bool {
    let program = program_name(command);
    if !matches!(
        program.as_str(),
        "sh" | "bash" | "zsh" | "cmd" | "powershell" | "pwsh"
    ) {
        return false;
    }
    let line = args.join(" ").to_ascii_lowercase();
    let downloads = [
        "curl ",
        "wget ",
        "iwr ",
        "invoke-webrequest",
        "irm ",
        "invoke-restmethod",
    ]
    .iter()
    .any(|tool| line.contains(tool));
    downloads && (line.contains('|') || line.contains("iex"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::check;
    use crate::{ServerConfig, ServerInventory};

    fn stdio(command: &str, args: &[&str]) -> ServerInventory {
        ServerInventory::from_config(ServerConfig::new(
            "s",
            ServerSource::Stdio {
                command: command.into(),
                args: args.iter().map(|a| (*a).to_owned()).collect(),
            },
        ))
    }

    fn messages(command: &str, args: &[&str]) -> Vec<String> {
        check(&SupplyChain, &stdio(command, args))
            .into_iter()
            .map(|finding| finding.message)
            .collect()
    }

    #[test]
    fn flags_unpinned_npx_packages() {
        let found = messages(
            "npx",
            &["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("not pinned"));
    }

    #[test]
    fn accepts_exact_versions() {
        assert!(
            messages(
                "npx",
                &["-y", "@modelcontextprotocol/server-github@2025.4.8"]
            )
            .is_empty()
        );
        assert!(messages("uvx", &["mcp-server-git==0.6.2"]).is_empty());
        assert!(messages("C:\\nodejs\\npx.cmd", &["@playwright/mcp@0.0.30"]).is_empty());
    }

    #[test]
    fn flags_ranges_and_typosquats() {
        assert!(messages("npx", &["@playwright/mcp@^0.0.30"])[0].contains("range"));
        let found = messages(
            "npx",
            &["-y", "@modelcontextprotocol/server-filesystern@1.0.0"],
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("typosquatting"));
        assert!(messages("npx", &["server-filesystem@1.0.0"])[0].contains("typosquatting"));
    }

    #[test]
    fn understands_other_launchers() {
        assert_eq!(messages("pnpm", &["dlx", "mcp-server-time"]).len(), 1);
        assert_eq!(
            messages("uvx", &["--from", "mcp-server-git", "mcp-server-git"]).len(),
            1
        );
        assert_eq!(
            messages(
                "docker",
                &["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/acme/mcp"]
            )
            .len(),
            1
        );
        assert!(messages("docker", &["run", "-i", "ghcr.io/acme/mcp:1.4.2"]).is_empty());
        assert!(messages("node", &["server.js"]).is_empty());
    }

    #[test]
    fn flags_curl_pipe_shell() {
        let found = messages(
            "bash",
            &["-c", "curl -fsSL https://get.example/mcp.sh | sh"],
        );
        assert_eq!(found, ["downloads a script and runs it at every start"]);
    }

    #[test]
    fn levenshtein_distances() {
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(levenshtein("abc", "abc"), 0);
    }
}

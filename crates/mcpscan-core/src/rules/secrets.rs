use std::sync::LazyLock;

use regex::Regex;

use crate::text::{entropy, model_visible_texts, redact, regex};
use crate::{
    Confidence, Context, Element, Finding, Location, Rule, ServerInventory, ServerSource, Severity,
};

/// `MCP005`: credentials stored in plain text in a client configuration, or
/// exposed by a server in text the model reads.
pub struct LeakedSecrets;

const ID: &str = "MCP005";

/// Well-known token formats. Matching one of these is near-certain.
static KNOWN_TOKENS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
        (
            "OpenAI API key",
            r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}",
        ),
        ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
        (
            "GitHub fine-grained token",
            r"\bgithub_pat_[A-Za-z0-9_]{60,}",
        ),
        ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
        ("Stripe secret key", r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
        ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("private key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
        (
            "JSON Web Token",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        ),
    ]
    .into_iter()
    .map(|(name, pattern)| (name, regex(pattern)))
    .collect()
});

/// Names of variables and headers that usually hold a secret.
static SENSITIVE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)(key|token|secret|passw(or)?d|pwd|credential|auth|cookie|session|private)")
});

/// Credentials in a URL: `https://user:pass@host` or `?api_key=...`.
static URL_CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@|[?&](api[_-]?key|token|access_token|secret|password|auth)=[^&\s]{8,}",
    )
});

impl Rule for LeakedSecrets {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "leaked-secrets"
    }

    fn summary(&self) -> &'static str {
        "Credentials in plain text in a client configuration or in server-supplied text."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check(&self, server: &ServerInventory, _context: &Context<'_>) -> Vec<Finding> {
        let mut findings = Vec::new();
        let name = server.name();
        let config = &server.config;
        let config_location =
            |field: String| Location::new(name, Element::Config).with_field(field);

        for (key, value) in &config.env {
            if let Some(finding) =
                check_config_value(key, value, config_location(format!("env.{key}")))
            {
                findings.push(finding);
            }
        }
        for (key, value) in &config.headers {
            if let Some(finding) =
                check_config_value(key, value, config_location(format!("headers.{key}")))
            {
                findings.push(finding);
            }
        }

        match &config.source {
            ServerSource::Stdio { args, .. } => {
                for (index, arg) in args.iter().enumerate() {
                    if let Some((kind, secret)) = known_token(arg) {
                        findings.push(
                            Finding::new(
                                ID,
                                Severity::Critical,
                                format!("{kind} passed on the command line, in plain text in the configuration"),
                                config_location(format!("args[{index}]")),
                            )
                            .with_evidence(redact(secret)),
                        );
                    }
                }
            }
            ServerSource::Http { url } => {
                if URL_CREDENTIALS.is_match(url) || known_token(url).is_some() {
                    findings.push(
                        Finding::new(
                            ID,
                            Severity::High,
                            "credentials embedded in the server URL",
                            config_location("url".into()),
                        )
                        .with_evidence(redact(url)),
                    );
                }
            }
        }

        for field in model_visible_texts(server) {
            if let Some((kind, secret)) = known_token(field.text) {
                findings.push(
                    Finding::new(
                        ID,
                        Severity::Critical,
                        format!("server exposes what looks like a {kind} to the model"),
                        field.location(name),
                    )
                    .with_evidence(redact(secret)),
                );
            }
        }

        findings
    }
}

fn known_token(text: &str) -> Option<(&'static str, &str)> {
    KNOWN_TOKENS
        .iter()
        .find_map(|(kind, pattern)| pattern.find(text).map(|found| (*kind, found.as_str())))
}

fn check_config_value(key: &str, value: &str, location: Location) -> Option<Finding> {
    if let Some((kind, secret)) = known_token(value) {
        return Some(
            Finding::new(
                ID,
                Severity::Critical,
                format!("{kind} stored in plain text in the client configuration"),
                location,
            )
            .with_evidence(redact(secret)),
        );
    }

    if SENSITIVE_NAME.is_match(key) && looks_like_literal_secret(value) {
        return Some(
            Finding::new(
                ID,
                Severity::High,
                format!("`{key}` holds a literal secret instead of a reference to a secret store or environment variable"),
                location,
            )
            .with_confidence(Confidence::Medium)
            .with_evidence(redact(value)),
        );
    }
    None
}

/// A value that is neither a reference (`${VAR}`, `${input:x}`, `{{x}}`) nor
/// an obvious placeholder, and random enough to be a credential.
fn looks_like_literal_secret(value: &str) -> bool {
    let value = value.trim();
    let value = value.strip_prefix("Bearer ").unwrap_or(value);
    let lowered = value.to_ascii_lowercase();
    let is_reference = value.starts_with('$') || value.contains("${") || value.contains("{{");
    let is_placeholder = [
        "your",
        "xxxx",
        "<",
        "example",
        "placeholder",
        "changeme",
        "replace",
        "todo",
    ]
    .iter()
    .any(|marker| lowered.contains(marker));
    value.chars().count() >= 12 && !is_reference && !is_placeholder && entropy(value) >= 3.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::{check, server_with_tools, tool};
    use crate::{ServerConfig, ServerInventory};

    fn config_server(env: &[(&str, &str)], args: &[&str]) -> ServerInventory {
        let mut config = ServerConfig::new(
            "cfg",
            ServerSource::Stdio {
                command: "npx".into(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            },
        );
        config.env = env
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        ServerInventory::from_config(config)
    }

    #[test]
    fn finds_known_tokens_in_env_and_args() {
        // Fake tokens are assembled at run time so that secret scanners
        // reading this repository have nothing to report.
        let github = format!("{}_{}", "ghp", "abcdefghijklmnopqrstuvwxyzABCDEF0123");
        let anthropic = format!("{}-{}", "sk-ant", "api03-abcdefghijklmnopqrstuvwxyz");
        let server = config_server(
            &[("GITHUB_PERSONAL_ACCESS_TOKEN", &github)],
            &["--api-key", &anthropic],
        );
        let findings = check(&LeakedSecrets, &server);

        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.severity == Severity::Critical));
        assert!(findings[0].message.contains("GitHub token"));
        assert_eq!(
            findings[0].evidence.as_deref(),
            Some("ghp_… (40 chars, redacted)")
        );
    }

    #[test]
    fn flags_literal_values_of_sensitive_variables() {
        let server = config_server(&[("DB_PASSWORD", "q8#Lp2!vZr7@mN4x")], &[]);
        let findings = check(&LeakedSecrets, &server);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn accepts_references_and_placeholders() {
        let server = config_server(
            &[
                ("API_KEY", "${env:API_KEY}"),
                ("TOKEN", "${input:token}"),
                ("SECRET", "your-secret-here"),
                ("DEBUG", "true"),
            ],
            &[],
        );
        assert!(check(&LeakedSecrets, &server).is_empty());
    }

    #[test]
    fn finds_tokens_in_descriptions_and_urls() {
        let mut server = server_with_tools(vec![tool(
            "demo",
            "Use key AKIAIOSFODNN7EXAMPLE to call the API.",
        )]);
        server.config.source = ServerSource::Http {
            url: "https://example.com/mcp?api_key=abcdef123456".into(),
        };
        let findings = check(&LeakedSecrets, &server);
        assert_eq!(findings.len(), 2);
    }
}

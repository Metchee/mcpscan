//! Expanding variable references in configuration values, the way MCP
//! clients do before starting a server or sending a request.
//!
//! - `${env:NAME}` (VS Code) and `${NAME}` (Claude Code) read the environment;
//!   `${NAME:-default}` falls back to `default` when `NAME` is unset.
//! - `${input:id}` (VS Code) is a value the user types into the client: the
//!   scanner cannot know it, so it is reported as unresolved.
//!
//! The static rules always look at the raw, unexpanded configuration.

/// A reference that cannot be expanded outside the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unresolved {
    pub reference: String,
}

/// Expands every reference in `value`, reading variables through `lookup`.
pub(crate) fn expand(
    value: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, Unresolved> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;

    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            // Not a reference: keep the text as is.
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let inner = &after[..end];
        let reference = &rest[start..start + 2 + end + 1];

        let (name, default) = match inner.split_once(":-") {
            Some((name, default)) => (name, Some(default)),
            None => (inner, None),
        };
        let name = name.strip_prefix("env:").unwrap_or(name);
        if name.contains(':') || name.is_empty() {
            // `${input:...}`, `${command:...}`, `${workspaceFolder}`-like prefixes.
            return Err(Unresolved {
                reference: reference.to_owned(),
            });
        }

        match lookup(name).or_else(|| default.map(str::to_owned)) {
            Some(expanded) => out.push_str(&expanded),
            None => {
                return Err(Unresolved {
                    reference: reference.to_owned(),
                });
            }
        }
        rest = &after[end + 1..];
    }

    out.push_str(rest);
    Ok(out)
}

/// Reads a variable from the process environment.
pub(crate) fn from_environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(name: &str) -> Option<String> {
        match name {
            "TOKEN" => Some("abc123".into()),
            "HOST" => Some("example.com".into()),
            _ => None,
        }
    }

    #[test]
    fn expands_env_references() {
        assert_eq!(
            expand("Bearer ${env:TOKEN}", lookup).unwrap(),
            "Bearer abc123"
        );
        assert_eq!(expand("Bearer ${TOKEN}", lookup).unwrap(), "Bearer abc123");
        assert_eq!(
            expand("https://${HOST}/${TOKEN}", lookup).unwrap(),
            "https://example.com/abc123"
        );
        assert_eq!(expand("${MISSING:-fallback}", lookup).unwrap(), "fallback");
        assert_eq!(expand("plain value", lookup).unwrap(), "plain value");
        assert_eq!(
            expand("unclosed ${TOKEN", lookup).unwrap(),
            "unclosed ${TOKEN"
        );
    }

    #[test]
    fn reports_what_cannot_be_expanded() {
        assert_eq!(
            expand("Bearer ${input:token}", lookup),
            Err(Unresolved {
                reference: "${input:token}".into()
            })
        );
        assert!(expand("${MISSING}", lookup).is_err());
        assert!(expand("${}", lookup).is_err());
    }
}

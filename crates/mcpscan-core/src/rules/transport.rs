use crate::{Context, Element, Finding, Location, Rule, ServerInventory, ServerSource, Severity};

/// `MCP007`: remote servers reached without encryption. Anyone on the path
/// can read the traffic or, worse, rewrite tool descriptions on the fly.
pub struct InsecureTransport;

const ID: &str = "MCP007";

impl Rule for InsecureTransport {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "insecure-transport"
    }

    fn summary(&self) -> &'static str {
        "Remote servers reached over plain HTTP."
    }

    fn default_severity(&self) -> Severity {
        Severity::Critical
    }

    fn check(&self, server: &ServerInventory, _context: &Context<'_>) -> Vec<Finding> {
        let ServerSource::Http { url } = &server.config.source else {
            return Vec::new();
        };
        let Some(rest) = strip_prefix_ignore_case(url, "http://") else {
            return Vec::new();
        };
        if is_loopback(host(rest)) {
            return Vec::new();
        }

        let location = Location::new(server.name(), Element::Config).with_field("url");
        let finding = if server.config.headers.is_empty() {
            Finding::new(
                ID,
                Severity::High,
                "remote server over plain HTTP: traffic and tool definitions can be read or rewritten in transit",
                location,
            )
        } else {
            Finding::new(
                ID,
                Severity::Critical,
                "credentials sent to a remote server over plain HTTP",
                location,
            )
        };
        vec![finding.with_evidence(url.clone())]
    }
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Host part of `host:port/path` (IPv6 literals keep their brackets).
fn host(rest: &str) -> &str {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.starts_with('[') {
        return authority
            .split(']')
            .next()
            .map_or(authority, |h| &authority[..=h.len()]);
    }
    authority.split(':').next().unwrap_or(authority)
}

fn is_loopback(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with("127.")
        || host == "[::1]"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::test_support::check;
    use crate::{ServerConfig, ServerInventory};

    fn remote(url: &str, header: bool) -> Vec<Finding> {
        let mut config = ServerConfig::new("r", ServerSource::Http { url: url.into() });
        if header {
            config
                .headers
                .insert("Authorization".into(), "${input:token}".into());
        }
        check(&InsecureTransport, &ServerInventory::from_config(config))
    }

    #[test]
    fn flags_plain_http() {
        assert_eq!(
            remote("http://mcp.example.com/mcp", false)[0].severity,
            Severity::High
        );
        assert_eq!(
            remote("HTTP://mcp.example.com:8080", true)[0].severity,
            Severity::Critical
        );
    }

    #[test]
    fn allows_https_and_loopback() {
        assert!(remote("https://mcp.example.com/mcp", true).is_empty());
        assert!(remote("http://localhost:3000/mcp", false).is_empty());
        assert!(remote("http://127.0.0.1:3000/mcp", false).is_empty());
        assert!(remote("http://[::1]:3000/mcp", false).is_empty());
    }
}

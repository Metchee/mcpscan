//! `.mcpscan.toml`: project-level tuning of the scan.
//!
//! ```toml
//! [rules]
//! disable = ["MCP009"]
//!
//! [[ignore]]
//! rule = "MCP004"
//! server = "filesystem"
//! tool = "write_file"
//! reason = "Runs in a disposable container"
//! ```

use serde::Deserialize;

use crate::{Element, Finding};

/// Disabled rules and accepted findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    rules: RulesSection,
    #[serde(default)]
    ignore: Vec<Ignore>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesSection {
    #[serde(default)]
    disable: Vec<String>,
}

/// A finding the project has reviewed and accepted.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ignore {
    /// Rule identifier, or `*` for every rule.
    pub rule: String,
    /// Only for this server.
    #[serde(default)]
    pub server: Option<String>,
    /// Only for this tool.
    #[serde(default)]
    pub tool: Option<String>,
    /// Why it is accepted. Not used by the scanner, but required reading for reviewers.
    #[serde(default)]
    pub reason: Option<String>,
}

impl Policy {
    pub fn is_enabled(&self, rule_id: &str) -> bool {
        !self
            .rules
            .disable
            .iter()
            .any(|disabled| disabled.eq_ignore_ascii_case(rule_id))
    }

    pub fn is_ignored(&self, finding: &Finding) -> bool {
        self.ignore.iter().any(|ignore| ignore.matches(finding))
    }

    /// Number of ignore entries, for reporting.
    pub fn ignore_count(&self) -> usize {
        self.ignore.len()
    }
}

impl Ignore {
    fn matches(&self, finding: &Finding) -> bool {
        let rule = self.rule == "*" || self.rule.eq_ignore_ascii_case(&finding.rule_id);
        let server = self
            .server
            .as_ref()
            .is_none_or(|server| *server == finding.location.server);
        let tool = self.tool.as_ref().is_none_or(
            |tool| matches!(&finding.location.element, Element::Tool { name } if name == tool),
        );
        rule && server && tool
    }
}

impl std::str::FromStr for Policy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        toml::from_str(text).map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Location, Severity};

    fn finding(rule: &str, server: &str, tool: &str) -> Finding {
        Finding::new(
            rule,
            Severity::High,
            "x",
            Location::new(server, Element::Tool { name: tool.into() }),
        )
    }

    #[test]
    fn ignores_matching_findings_only() {
        let policy: Policy = r#"
            [[ignore]]
            rule = "MCP004"
            server = "fs"
            tool = "write_file"
            reason = "sandboxed"
        "#
        .parse()
        .unwrap();

        assert!(policy.is_ignored(&finding("MCP004", "fs", "write_file")));
        assert!(!policy.is_ignored(&finding("MCP004", "fs", "read_file")));
        assert!(!policy.is_ignored(&finding("MCP002", "fs", "write_file")));
        assert!(!policy.is_ignored(&finding("MCP004", "other", "write_file")));
    }

    #[test]
    fn disables_rules_and_rejects_typos() {
        let policy: Policy = "[rules]\ndisable = [\"mcp009\"]".parse().unwrap();
        assert!(!policy.is_enabled("MCP009"));
        assert!(policy.is_enabled("MCP001"));
        assert!("[rules]\ndisabled = []".parse::<Policy>().is_err());
    }
}

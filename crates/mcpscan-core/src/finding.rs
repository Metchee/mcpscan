use std::fmt;

use serde::{Deserialize, Serialize};

/// How serious a finding is. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(label)
    }
}

/// The part of a server a finding points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Element {
    /// The server as a whole (its configuration or transport).
    Server,
    Tool {
        name: String,
    },
    Prompt {
        name: String,
    },
    Resource {
        uri: String,
    },
}

/// Where a finding was detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub server: String,
    pub element: Element,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.element {
            Element::Server => write!(f, "{}", self.server),
            Element::Tool { name } => write!(f, "{} > tool `{name}`", self.server),
            Element::Prompt { name } => write!(f, "{} > prompt `{name}`", self.server),
            Element::Resource { uri } => write!(f, "{} > resource `{uri}`", self.server),
        }
    }
}

/// A single issue reported by a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier of the rule, e.g. `MCP001`.
    pub rule_id: String,
    pub severity: Severity,
    /// Human-readable explanation of what was found.
    pub message: String,
    pub location: Location,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn location_display_names_the_element() {
        let location = Location {
            server: "github".into(),
            element: Element::Tool {
                name: "create_issue".into(),
            },
        };
        assert_eq!(location.to_string(), "github > tool `create_issue`");
    }
}

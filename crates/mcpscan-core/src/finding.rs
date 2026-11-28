use std::fmt;
use std::str::FromStr;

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

impl Severity {
    pub const ALL: [Self; 5] = [
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|severity| severity.as_str().eq_ignore_ascii_case(text))
            .ok_or_else(|| format!("unknown severity `{text}`"))
    }
}

/// How sure a rule is that a finding is a real problem.
///
/// Deterministic checks (an invisible character is there or not) are `High`;
/// heuristics on natural language are `Medium` or `Low`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// The part of a server a finding points at.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Element {
    /// The client-side configuration entry (command, arguments, env, headers).
    Config,
    /// What the server says about itself (name, version, instructions).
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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Location {
    pub server: String,
    pub element: Element,
    /// The field inside the element, e.g. `description`, `env.API_KEY` or
    /// `input_schema.properties.path.description`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl Location {
    pub fn new(server: impl Into<String>, element: Element) -> Self {
        Self {
            server: server.into(),
            element,
            field: None,
        }
    }

    #[must_use]
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.element {
            Element::Config => write!(f, "{} > config", self.server)?,
            Element::Server => write!(f, "{} > server", self.server)?,
            Element::Tool { name } => write!(f, "{} > tool `{name}`", self.server)?,
            Element::Prompt { name } => write!(f, "{} > prompt `{name}`", self.server)?,
            Element::Resource { uri } => write!(f, "{} > resource `{uri}`", self.server)?,
        }
        if let Some(field) = &self.field {
            write!(f, " ({field})")?;
        }
        Ok(())
    }
}

/// A single issue reported by a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier of the rule, e.g. `MCP001`.
    pub rule_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// Human-readable explanation of what was found.
    pub message: String,
    pub location: Location,
    /// The offending text, shortened and with secrets redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

impl Finding {
    /// A finding with high confidence and no evidence.
    pub fn new(
        rule_id: &str,
        severity: Severity,
        message: impl Into<String>,
        location: Location,
    ) -> Self {
        Self {
            rule_id: rule_id.to_owned(),
            severity,
            confidence: Confidence::High,
            message: message.into(),
            location,
            evidence: None,
        }
    }

    #[must_use]
    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    #[must_use]
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }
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
    fn severity_parses_case_insensitively() {
        assert_eq!("HIGH".parse::<Severity>(), Ok(Severity::High));
        assert!("urgent".parse::<Severity>().is_err());
    }

    #[test]
    fn location_display_names_the_element_and_field() {
        let location = Location::new(
            "github",
            Element::Tool {
                name: "create_issue".into(),
            },
        );
        assert_eq!(location.to_string(), "github > tool `create_issue`");
        assert_eq!(
            location.with_field("description").to_string(),
            "github > tool `create_issue` (description)"
        );
    }
}

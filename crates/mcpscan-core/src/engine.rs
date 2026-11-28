use crate::{Finding, Rule, ServerInventory};

/// Runs a set of rules against a set of servers.
#[derive(Default)]
pub struct Engine {
    rules: Vec<Box<dyn Rule>>,
}

impl Engine {
    /// Creates an engine with no rules.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a rule to the engine.
    #[must_use]
    pub fn with_rule(mut self, rule: impl Rule + 'static) -> Self {
        self.rules.push(Box::new(rule));
        self
    }

    /// Number of registered rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Runs every rule on every server. Findings are sorted most severe first,
    /// then by rule identifier, so the output is deterministic.
    pub fn run(&self, servers: &[ServerInventory]) -> Vec<Finding> {
        let mut findings: Vec<Finding> = servers
            .iter()
            .flat_map(|server| self.rules.iter().flat_map(|rule| rule.check(server)))
            .collect();

        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Element, Location, ServerConfig, ServerSource, Severity};

    /// Flags every server, with a fixed severity.
    struct AlwaysFlag {
        id: &'static str,
        severity: Severity,
    }

    impl Rule for AlwaysFlag {
        fn id(&self) -> &'static str {
            self.id
        }

        fn name(&self) -> &'static str {
            "always-flag"
        }

        fn default_severity(&self) -> Severity {
            self.severity
        }

        fn check(&self, server: &ServerInventory) -> Vec<Finding> {
            vec![Finding {
                rule_id: self.id.to_owned(),
                severity: self.severity,
                message: "flagged".into(),
                location: Location {
                    server: server.name().to_owned(),
                    element: Element::Server,
                },
            }]
        }
    }

    fn server(name: &str) -> ServerInventory {
        ServerInventory::from_config(ServerConfig {
            name: name.into(),
            source: ServerSource::Http {
                url: "https://example.com/mcp".into(),
            },
            env: Default::default(),
            headers: Default::default(),
        })
    }

    #[test]
    fn empty_engine_reports_nothing() {
        assert!(Engine::new().run(&[server("a")]).is_empty());
    }

    #[test]
    fn findings_are_sorted_most_severe_first() {
        let engine = Engine::new()
            .with_rule(AlwaysFlag {
                id: "MCP002",
                severity: Severity::Low,
            })
            .with_rule(AlwaysFlag {
                id: "MCP001",
                severity: Severity::Critical,
            });

        let findings = engine.run(&[server("a"), server("b")]);

        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[3].severity, Severity::Low);
    }
}

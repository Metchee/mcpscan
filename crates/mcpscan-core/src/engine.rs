use crate::rule::RuleInfo;
use crate::{Context, Finding, LockFile, Policy, Rule, ServerInventory, rules};

/// Runs a set of rules against a set of servers.
#[derive(Default)]
pub struct Engine {
    rules: Vec<Box<dyn Rule>>,
    policy: Policy,
}

impl Engine {
    /// Creates an engine with no rules.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an engine with every built-in rule.
    pub fn with_default_rules() -> Self {
        rules::all()
            .into_iter()
            .fold(Self::new(), |engine, rule| engine.with_boxed_rule(rule))
    }

    /// Adds a rule to the engine.
    #[must_use]
    pub fn with_rule(self, rule: impl Rule + 'static) -> Self {
        self.with_boxed_rule(Box::new(rule))
    }

    #[must_use]
    fn with_boxed_rule(mut self, rule: Box<dyn Rule>) -> Self {
        self.rules.push(rule);
        self
    }

    /// Applies a policy (disabled rules, ignored findings) to every run.
    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Number of registered rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Description of every registered rule, in registration order.
    pub fn rules(&self) -> Vec<RuleInfo> {
        self.rules
            .iter()
            .map(|rule| RuleInfo {
                id: rule.id(),
                name: rule.name(),
                summary: rule.summary(),
                default_severity: rule.default_severity(),
            })
            .collect()
    }

    /// Runs every enabled rule on every server. Findings are sorted most
    /// severe first, then by rule and location, so output is deterministic.
    pub fn run(&self, servers: &[ServerInventory], lock: Option<&LockFile>) -> Vec<Finding> {
        let context = Context::new(servers).with_lock(lock);

        let mut findings: Vec<Finding> = servers
            .iter()
            .flat_map(|server| {
                self.rules
                    .iter()
                    .filter(|rule| self.policy.is_enabled(rule.id()))
                    .flat_map(move |rule| rule.check(server, &context))
            })
            .filter(|finding| !self.policy.is_ignored(finding))
            .collect();

        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.location.to_string().cmp(&b.location.to_string()))
        });
        findings.dedup();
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

        fn summary(&self) -> &'static str {
            "Flags everything."
        }

        fn default_severity(&self) -> Severity {
            self.severity
        }

        fn check(&self, server: &ServerInventory, _context: &Context<'_>) -> Vec<Finding> {
            vec![Finding::new(
                self.id,
                self.severity,
                "flagged",
                Location::new(server.name(), Element::Server),
            )]
        }
    }

    fn server(name: &str) -> ServerInventory {
        ServerInventory::from_config(ServerConfig::new(
            name,
            ServerSource::Http {
                url: "https://example.com/mcp".into(),
            },
        ))
    }

    #[test]
    fn empty_engine_reports_nothing() {
        assert!(Engine::new().run(&[server("a")], None).is_empty());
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

        let findings = engine.run(&[server("a"), server("b")], None);

        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[3].severity, Severity::Low);
    }

    #[test]
    fn policy_disables_rules() {
        let policy: Policy = "[rules]\ndisable = [\"MCP001\"]".parse().unwrap();
        let engine = Engine::new()
            .with_rule(AlwaysFlag {
                id: "MCP001",
                severity: Severity::High,
            })
            .with_policy(policy);

        assert!(engine.run(&[server("a")], None).is_empty());
    }

    #[test]
    fn default_rules_have_unique_ids() {
        let mut ids: Vec<_> = Engine::with_default_rules()
            .rules()
            .into_iter()
            .map(|rule| rule.id)
            .collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count);
    }
}

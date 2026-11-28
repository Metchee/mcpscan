use crate::{Finding, LockFile, ServerInventory, Severity};

/// Everything a rule may look at beyond the server it is checking.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// Every server in this scan, including the one being checked. Used by
    /// rules that compare servers with each other (tool shadowing).
    pub servers: &'a [ServerInventory],
    /// Tool fingerprints recorded by `mcpscan pin`, if a lock file was found.
    pub lock: Option<&'a LockFile>,
}

impl<'a> Context<'a> {
    pub fn new(servers: &'a [ServerInventory]) -> Self {
        Self {
            servers,
            lock: None,
        }
    }

    #[must_use]
    pub fn with_lock(mut self, lock: Option<&'a LockFile>) -> Self {
        self.lock = lock;
        self
    }
}

/// A security check run against one server.
///
/// Implementations must be pure: no I/O, no global state. Everything a rule
/// needs is in the [`ServerInventory`] and [`Context`] it receives.
pub trait Rule: Send + Sync {
    /// Stable identifier, e.g. `MCP001`. Never reuse an identifier.
    fn id(&self) -> &'static str;

    /// Short kebab-case name, e.g. `hidden-unicode`.
    fn name(&self) -> &'static str;

    /// One sentence describing what the rule detects.
    fn summary(&self) -> &'static str;

    /// Highest severity the rule can report.
    fn default_severity(&self) -> Severity;

    /// Inspects a server and returns every issue found.
    fn check(&self, server: &ServerInventory, context: &Context<'_>) -> Vec<Finding>;
}

/// Static description of a rule, for reports and documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub default_severity: Severity,
}

impl RuleInfo {
    /// Link to the rule's documentation page.
    pub fn help_uri(&self) -> String {
        format!(
            "https://github.com/Metchee/mcpscan/blob/main/docs/rules/{}.md",
            self.id
        )
    }
}

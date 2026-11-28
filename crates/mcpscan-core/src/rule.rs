use crate::{Finding, ServerInventory, Severity};

/// A security check run against one server.
///
/// Implementations must be pure: no I/O, no global state. Everything a rule
/// needs is in the [`ServerInventory`] it receives.
pub trait Rule: Send + Sync {
    /// Stable identifier, e.g. `MCP001`. Never reuse an identifier.
    fn id(&self) -> &'static str;

    /// Short name, e.g. `hidden-unicode`.
    fn name(&self) -> &'static str;

    /// Severity used when the rule does not compute a more precise one.
    fn default_severity(&self) -> Severity;

    /// Inspects a server and returns every issue found.
    fn check(&self, server: &ServerInventory) -> Vec<Finding>;
}

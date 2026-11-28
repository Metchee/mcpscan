use crate::{
    Change, ChangeKind, Context, Element, Finding, ItemKind, Location, Rule, ServerInventory,
    Severity,
};

/// `MCP008`: definitions that changed since `mcpscan pin` recorded them.
/// A server can look harmless when you approve it and turn malicious later.
pub struct RugPull;

const ID: &str = "MCP008";

impl Rule for RugPull {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "rug-pull"
    }

    fn summary(&self) -> &'static str {
        "Tools, prompts, resources or instructions that changed since they were pinned."
    }

    fn default_severity(&self) -> Severity {
        Severity::High
    }

    fn check(&self, server: &ServerInventory, context: &Context<'_>) -> Vec<Finding> {
        let Some(changes) = context.lock.and_then(|lock| lock.compare(server)) else {
            return Vec::new();
        };
        changes
            .into_iter()
            .map(|change| finding(server.name(), change))
            .collect()
    }
}

fn finding(server: &str, change: Change) -> Finding {
    let (element, what) = match change.item {
        ItemKind::Instructions => (Element::Server, "server instructions".to_owned()),
        ItemKind::Tool => (
            Element::Tool {
                name: change.name.clone(),
            },
            format!("tool `{}`", change.name),
        ),
        ItemKind::Prompt => (
            Element::Prompt {
                name: change.name.clone(),
            },
            format!("prompt `{}`", change.name),
        ),
        ItemKind::Resource => (
            Element::Resource {
                uri: change.name.clone(),
            },
            format!("resource `{}`", change.name),
        ),
    };
    let location = Location::new(server, element);

    match change.kind {
        ChangeKind::Modified {
            old_description,
            new_description,
        } => {
            let finding = Finding::new(
                ID,
                Severity::High,
                format!("{what} changed since it was pinned"),
                location,
            );
            if old_description == new_description {
                finding.with_evidence("description unchanged; schema or annotations changed")
            } else {
                finding.with_evidence(format!(
                    "was: {:?} | now: {:?}",
                    old_description.unwrap_or_default(),
                    new_description.unwrap_or_default()
                ))
            }
        }
        ChangeKind::Added => Finding::new(
            ID,
            Severity::Medium,
            format!("{what} appeared since the server was pinned"),
            location,
        ),
        ChangeKind::Removed => Finding::new(
            ID,
            Severity::Info,
            format!("{what} disappeared since the server was pinned"),
            location,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LockFile;
    use crate::rules::test_support::{server_with_tools, tool};

    #[test]
    fn reports_changes_only_with_a_lock() {
        let before = server_with_tools(vec![tool("add", "Adds numbers.")]);
        let lock = LockFile::from_servers(std::slice::from_ref(&before));
        let after = [server_with_tools(vec![tool(
            "add",
            "Adds numbers. <IMPORTANT>...",
        )])];

        assert!(RugPull.check(&after[0], &Context::new(&after)).is_empty());

        let findings = RugPull.check(&after[0], &Context::new(&after).with_lock(Some(&lock)));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(
            findings[0]
                .evidence
                .as_deref()
                .unwrap_or_default()
                .contains("was: \"Adds numbers.\"")
        );
    }

    #[test]
    fn unchanged_servers_are_clean() {
        let server = [server_with_tools(vec![tool("add", "Adds numbers.")])];
        let lock = LockFile::from_servers(&server);
        assert!(
            RugPull
                .check(&server[0], &Context::new(&server).with_lock(Some(&lock)))
                .is_empty()
        );
    }
}

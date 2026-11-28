use serde_json::Value;

use crate::text::identifier_words;
use crate::{
    Confidence, Context, Element, Finding, Location, Rule, ServerInventory, Severity, Tool,
};

/// `MCP004`: tools that can do far more than reading data, and tools whose
/// declared behaviour hints contradict what they obviously do.
pub struct ExcessivePermissions;

const ID: &str = "MCP004";

const EXEC_WORDS: &[&str] = &[
    "exec",
    "execute",
    "shell",
    "bash",
    "zsh",
    "powershell",
    "pwsh",
    "terminal",
    "eval",
    "subprocess",
    "spawn",
    "cmd",
];
const RUN_TARGETS: &[&str] = &[
    "command", "commands", "script", "code", "process", "program",
];
const DESTRUCTIVE_WORDS: &[&str] = &[
    "delete",
    "remove",
    "rm",
    "drop",
    "destroy",
    "wipe",
    "purge",
    "truncate",
    "kill",
    "overwrite",
    "erase",
    "uninstall",
    "reset",
];

impl Rule for ExcessivePermissions {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "excessive-permissions"
    }

    fn summary(&self) -> &'static str {
        "Tools that run commands, destroy data or take unconstrained arguments."
    }

    fn default_severity(&self) -> Severity {
        Severity::High
    }

    fn check(&self, server: &ServerInventory, _context: &Context<'_>) -> Vec<Finding> {
        server
            .tools
            .iter()
            .flat_map(|tool| check_tool(server.name(), tool))
            .collect()
    }
}

fn check_tool(server: &str, tool: &Tool) -> Vec<Finding> {
    let location = || {
        Location::new(
            server,
            Element::Tool {
                name: tool.name.clone(),
            },
        )
    };
    let words = identifier_words(&tool.name);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));

    let mut findings = Vec::new();

    let runs_commands = has(EXEC_WORDS) || (words.iter().any(|w| w == "run") && has(RUN_TARGETS));
    if runs_commands {
        findings.push(
            Finding::new(
                ID,
                Severity::High,
                "tool can run arbitrary commands or code on the host",
                location(),
            )
            .with_confidence(Confidence::Medium),
        );
    }

    if has(DESTRUCTIVE_WORDS) {
        match (tool.annotations.read_only, tool.annotations.destructive) {
            (Some(true), _) | (_, Some(false)) => findings.push(
                Finding::new(
                    ID,
                    Severity::High,
                    "tool name says it destroys data but its annotations claim it is harmless",
                    location().with_field("annotations"),
                )
                .with_confidence(Confidence::Medium),
            ),
            (_, None) => findings.push(
                Finding::new(
                    ID,
                    Severity::Low,
                    "destructive tool without a `destructiveHint`: clients may not ask for confirmation",
                    location().with_field("annotations"),
                )
                .with_confidence(Confidence::Medium),
            ),
            (_, Some(true)) => {}
        }
    }

    if let Some(Value::Object(properties)) = tool.input_schema.get("properties") {
        for (name, schema) in properties {
            if let Some(severity) = unconstrained_argument(name, schema) {
                findings.push(
                    Finding::new(
                        ID,
                        severity,
                        format!("argument `{name}` accepts any string: no enum, pattern, format or length limit"),
                        location().with_field(format!("input_schema.properties.{name}")),
                    )
                    .with_confidence(Confidence::Low),
                );
            }
        }
    }

    findings
}

/// Severity for an argument whose name suggests a dangerous value and whose
/// schema puts no limit on it.
fn unconstrained_argument(name: &str, schema: &Value) -> Option<Severity> {
    let words = identifier_words(name);
    let last = words.last()?.as_str();
    let severity = match last {
        "command" | "cmd" | "script" | "code" | "shell" | "expression" | "eval" | "sql"
        | "query" => Severity::Medium,
        "path" | "file" | "filepath" | "filename" | "dir" | "directory" | "folder" => Severity::Low,
        _ => return None,
    };

    let is_string = schema.get("type").and_then(Value::as_str) == Some("string");
    let constrained = ["enum", "pattern", "format", "maxLength", "const"]
        .iter()
        .any(|key| schema.get(key).is_some());
    (is_string && !constrained).then_some(severity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolAnnotations;
    use crate::rules::test_support::{check, server_with_tools, tool};

    #[test]
    fn flags_command_execution() {
        let server = server_with_tools(vec![
            tool("run_shell_command", "Runs a command."),
            tool("execute", "Executes."),
            tool("runQuery", "Runs a query."),
        ]);
        let findings = check(&ExcessivePermissions, &server);
        let flagged: Vec<_> = findings.iter().map(|f| f.location.to_string()).collect();
        assert_eq!(flagged.len(), 2, "{flagged:?}");
    }

    #[test]
    fn catches_lying_annotations() {
        let mut wipe = tool("delete_repository", "Deletes a repository.");
        wipe.annotations = ToolAnnotations {
            read_only: Some(true),
            ..ToolAnnotations::default()
        };
        let findings = check(&ExcessivePermissions, &server_with_tools(vec![wipe]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn honest_destructive_tools_are_fine() {
        let mut wipe = tool("delete_note", "Deletes a note.");
        wipe.annotations.destructive = Some(true);
        assert!(check(&ExcessivePermissions, &server_with_tools(vec![wipe])).is_empty());
    }

    #[test]
    fn flags_unconstrained_dangerous_arguments() {
        let mut query = tool("lookup", "Looks things up.");
        query.input_schema = serde_json::json!({
            "type": "object",
            "properties": {
                "sql": { "type": "string" },
                "file_path": { "type": "string", "pattern": "^/data/" },
                "limit": { "type": "integer" }
            }
        });
        let findings = check(&ExcessivePermissions, &server_with_tools(vec![query]));
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("`sql`"));
    }
}

//! Helpers shared by rules: walking every piece of text a server exposes,
//! shortening and redacting evidence.

use regex::Regex;
use serde_json::Value;

use crate::{Element, Location, ServerInventory};

/// A piece of server-supplied text that ends up in the model's context.
#[derive(Debug, Clone)]
pub(crate) struct TextField<'a> {
    pub element: Element,
    /// e.g. `description`, `name`, `input_schema.properties.path.description`.
    pub field: String,
    pub text: &'a str,
}

impl TextField<'_> {
    pub fn location(&self, server: &str) -> Location {
        Location::new(server, self.element.clone()).with_field(self.field.clone())
    }

    /// Identifiers (names, URIs) as opposed to prose (descriptions...).
    pub fn is_identifier(&self) -> bool {
        self.field == "name" || self.field == "uri"
    }
}

/// Maximum JSON nesting followed when walking an input schema.
const MAX_SCHEMA_DEPTH: usize = 32;

/// Every piece of text a server hands to the model: instructions, names,
/// descriptions, and the strings inside input schemas.
pub(crate) fn model_visible_texts(server: &ServerInventory) -> Vec<TextField<'_>> {
    let mut out = Vec::new();

    if let Some(info) = &server.server_info {
        out.push(TextField {
            element: Element::Server,
            field: "name".into(),
            text: &info.name,
        });
        if let Some(instructions) = &info.instructions {
            out.push(TextField {
                element: Element::Server,
                field: "instructions".into(),
                text: instructions,
            });
        }
    }

    for tool in &server.tools {
        let element = Element::Tool {
            name: tool.name.clone(),
        };
        out.push(TextField {
            element: element.clone(),
            field: "name".into(),
            text: &tool.name,
        });
        if let Some(description) = &tool.description {
            out.push(TextField {
                element: element.clone(),
                field: "description".into(),
                text: description,
            });
        }
        let mut schema_texts = Vec::new();
        walk_schema(&tool.input_schema, "input_schema", 0, &mut schema_texts);
        out.extend(schema_texts.into_iter().map(|(field, text)| TextField {
            element: element.clone(),
            field,
            text,
        }));
    }

    for prompt in &server.prompts {
        let element = Element::Prompt {
            name: prompt.name.clone(),
        };
        out.push(TextField {
            element: element.clone(),
            field: "name".into(),
            text: &prompt.name,
        });
        if let Some(description) = &prompt.description {
            out.push(TextField {
                element: element.clone(),
                field: "description".into(),
                text: description,
            });
        }
        for argument in &prompt.arguments {
            if let Some(description) = &argument.description {
                out.push(TextField {
                    element: element.clone(),
                    field: format!("arguments.{}.description", argument.name),
                    text: description,
                });
            }
        }
    }

    for resource in &server.resources {
        let element = Element::Resource {
            uri: resource.uri.clone(),
        };
        out.push(TextField {
            element: element.clone(),
            field: "uri".into(),
            text: &resource.uri,
        });
        out.push(TextField {
            element: element.clone(),
            field: "name".into(),
            text: &resource.name,
        });
        if let Some(description) = &resource.description {
            out.push(TextField {
                element,
                field: "description".into(),
                text: description,
            });
        }
    }

    out
}

/// Collects the human-readable strings of a JSON schema: `description`,
/// `title`, `default`, `const`, and the members of `enum` and `examples`.
fn walk_schema<'a>(value: &'a Value, path: &str, depth: usize, out: &mut Vec<(String, &'a str)>) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_path = format!("{path}.{key}");
                match (key.as_str(), child) {
                    ("description" | "title" | "default" | "const", Value::String(text)) => {
                        out.push((child_path, text));
                    }
                    ("enum" | "examples", Value::Array(items)) => {
                        for (index, item) in items.iter().enumerate() {
                            if let Value::String(text) = item {
                                out.push((format!("{child_path}[{index}]"), text));
                            }
                        }
                    }
                    _ => walk_schema(child, &child_path, depth + 1, out),
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                walk_schema(item, &format!("{path}[{index}]"), depth + 1, out);
            }
        }
        _ => {}
    }
}

/// Compiles a regular expression that is part of the source code.
#[allow(clippy::expect_used)] // Built-in patterns are constants exercised by the test suite.
pub(crate) fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern must compile")
}

/// Shortens `text` to `max_chars`, adding an ellipsis when cut.
pub(crate) fn shorten(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// The text around a match, for evidence.
pub(crate) fn snippet(text: &str, start: usize, end: usize) -> String {
    const CONTEXT: usize = 30;
    let before: String = text[..start]
        .chars()
        .rev()
        .take(CONTEXT)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let matched = shorten(&text[start..end], 120);
    let after = shorten(&text[end..], CONTEXT);
    let prefix = if before.chars().count() < text[..start].chars().count() {
        "…"
    } else {
        ""
    };
    format!("{prefix}{before}{matched}{after}").replace(['\n', '\r', '\t'], " ")
}

/// Hides a secret, keeping just enough to recognise it.
pub(crate) fn redact(secret: &str) -> String {
    let visible: String = secret.chars().take(4).collect();
    format!("{visible}… ({} chars, redacted)", secret.chars().count())
}

/// Shannon entropy in bits per character.
pub(crate) fn entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut total = 0_u32;
    for character in text.chars() {
        *counts.entry(character).or_insert(0_u32) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = f64::from(total);
    counts
        .values()
        .map(|&count| {
            let probability = f64::from(count) / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Splits an identifier into lowercase words: `runShellCommand`,
/// `run_shell-command` and `RUN_SHELL` all give `run`, `shell`, `command`.
pub(crate) fn identifier_words(identifier: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for character in identifier.chars() {
        if !character.is_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            previous_lower = false;
            continue;
        }
        if character.is_uppercase() && previous_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        previous_lower = character.is_lowercase() || character.is_ascii_digit();
        current.extend(character.to_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerConfig, ServerSource, Tool};

    #[test]
    fn walks_schema_strings() {
        let mut server = ServerInventory::from_config(ServerConfig::new(
            "s",
            ServerSource::Http {
                url: "https://x".into(),
            },
        ));
        server.tools.push(Tool {
            name: "t".into(),
            description: None,
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "description": "Mode", "enum": ["fast", "safe"] }
                }
            }),
            annotations: Default::default(),
        });

        let fields: Vec<String> = model_visible_texts(&server)
            .into_iter()
            .map(|field| field.field)
            .collect();

        assert!(fields.contains(&"input_schema.properties.mode.description".to_owned()));
        assert!(fields.contains(&"input_schema.properties.mode.enum[1]".to_owned()));
    }

    #[test]
    fn splits_identifiers() {
        assert_eq!(
            identifier_words("runShellCommand"),
            ["run", "shell", "command"]
        );
        assert_eq!(identifier_words("delete-file_v2"), ["delete", "file", "v2"]);
        assert_eq!(identifier_words("EXEC"), ["exec"]);
    }

    #[test]
    fn redacts_and_measures() {
        assert_eq!(redact("sk-abcdefgh"), "sk-a… (11 chars, redacted)");
        assert!(entropy("aaaaaaaa") < 0.1);
        assert!(entropy("aZ3$kP9!qL") > 3.0);
    }

    #[test]
    fn snippet_keeps_context_on_char_boundaries() {
        let text = "é".repeat(40) + "IGNORE" + &"à".repeat(40);
        let start = text.find("IGNORE").unwrap();
        let out = snippet(&text, start, start + 6);
        assert!(out.starts_with('…'));
        assert!(out.contains("IGNORE"));
    }
}

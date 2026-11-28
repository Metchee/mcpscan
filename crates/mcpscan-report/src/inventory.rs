use mcpscan_core::{ServerInventory, ServerSource, ToolAnnotations};

use crate::text::{sanitize, summary};

const DESCRIPTION_CHARS: usize = 80;

pub(crate) fn render_pretty(servers: &[ServerInventory]) -> String {
    let mut out = String::new();
    for (index, server) in servers.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        render_server(&mut out, server);
    }
    out
}

fn render_server(out: &mut String, server: &ServerInventory) {
    let transport = match &server.config.source {
        ServerSource::Stdio { command, args } => {
            let mut line = format!("stdio: {command}");
            for arg in args {
                line.push(' ');
                line.push_str(arg);
            }
            line
        }
        ServerSource::Http { url } => format!("http: {url}"),
    };
    out.push_str(&format!(
        "{} ({})\n",
        sanitize(server.name()),
        sanitize(&transport)
    ));

    match &server.server_info {
        Some(info) => {
            out.push_str(&format!(
                "  server: {} {}\n",
                sanitize(&info.name),
                sanitize(&info.version)
            ));
            if let Some(instructions) = &info.instructions {
                out.push_str(&format!(
                    "  instructions: {}\n",
                    summary(instructions, DESCRIPTION_CHARS)
                ));
            }
        }
        None => out.push_str("  not connected (static analysis only)\n"),
    }

    if !server.tools.is_empty() {
        out.push_str(&format!("  tools ({})\n", server.tools.len()));
        for tool in &server.tools {
            let hints = hints(&tool.annotations);
            out.push_str(&format!(
                "    {}{}{}\n",
                sanitize(&tool.name),
                description(tool.description.as_deref()),
                hints
            ));
        }
    }

    if !server.prompts.is_empty() {
        out.push_str(&format!("  prompts ({})\n", server.prompts.len()));
        for prompt in &server.prompts {
            out.push_str(&format!(
                "    {}{}\n",
                sanitize(&prompt.name),
                description(prompt.description.as_deref())
            ));
        }
    }

    if !server.resources.is_empty() {
        out.push_str(&format!("  resources ({})\n", server.resources.len()));
        for resource in &server.resources {
            out.push_str(&format!(
                "    {}{}\n",
                sanitize(&resource.uri),
                description(resource.description.as_deref())
            ));
        }
    }
}

fn description(text: Option<&str>) -> String {
    match text {
        Some(text) if !text.trim().is_empty() => {
            format!(" - {}", summary(text, DESCRIPTION_CHARS))
        }
        _ => String::new(),
    }
}

fn hints(annotations: &ToolAnnotations) -> String {
    let mut labels = Vec::new();
    if annotations.read_only == Some(true) {
        labels.push("read-only");
    }
    if annotations.destructive == Some(true) {
        labels.push("destructive");
    }
    if annotations.open_world == Some(true) {
        labels.push("open-world");
    }
    if labels.is_empty() {
        String::new()
    } else {
        format!(" [{}]", labels.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use mcpscan_core::{ServerConfig, ServerInfo, Tool};

    use super::*;

    #[test]
    fn lists_tools_with_hints_and_escapes_hostile_text() {
        let mut server = ServerInventory::from_config(ServerConfig {
            name: "demo".into(),
            source: ServerSource::Http {
                url: "https://example.com/mcp".into(),
            },
            env: Default::default(),
            headers: Default::default(),
        });
        server.server_info = Some(ServerInfo {
            name: "demo-server".into(),
            version: "1.0".into(),
            instructions: None,
        });
        server.tools.push(Tool {
            name: "wipe".into(),
            description: Some("Deletes\u{200B} everything".into()),
            input_schema: serde_json::json!({ "type": "object" }),
            annotations: ToolAnnotations {
                destructive: Some(true),
                ..ToolAnnotations::default()
            },
        });

        let out = render_pretty(&[server]);

        assert!(out.starts_with("demo (http: https://example.com/mcp)\n"));
        assert!(out.contains("  server: demo-server 1.0\n"));
        assert!(out.contains("    wipe - Deletes\\u{200B} everything [destructive]\n"));
    }

    #[test]
    fn says_when_nothing_was_collected() {
        let server = ServerInventory::from_config(ServerConfig {
            name: "local".into(),
            source: ServerSource::Stdio {
                command: "node".into(),
                args: vec!["server.js".into()],
            },
            env: Default::default(),
            headers: Default::default(),
        });

        let out = render_pretty(&[server]);

        assert!(out.contains("local (stdio: node server.js)"));
        assert!(out.contains("not connected (static analysis only)"));
    }
}

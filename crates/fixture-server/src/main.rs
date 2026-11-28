//! A deliberately tiny MCP server for tests.
//!
//! Usage: `mcpscan-fixture-server <fixture.json>`
//!
//! It speaks newline-delimited JSON-RPC over stdio and answers `initialize`,
//! `ping`, `tools/list`, `prompts/list` and `resources/list` with whatever the
//! fixture file contains, verbatim. That makes it easy to write malicious
//! fixtures (hidden Unicode, poisoned descriptions...) without writing a
//! server for each one.
//!
//! Fixture keys: `serverInfo`, `instructions`, `tools`, `prompts`,
//! `resources`, and `silent` (when `true`, the server reads requests but never
//! answers, to test time-outs).

use std::io::{self, BufRead, Write};

use serde_json::{Map, Value, json};

fn main() -> io::Result<()> {
    let path = std::env::args().nth(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: mcpscan-fixture-server <fixture.json>",
        )
    })?;
    let fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(path)?).map_err(io::Error::other)?;
    let silent = fixture.get("silent").and_then(Value::as_bool) == Some(true);

    let mut stdout = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        // Requests without an id are notifications and get no answer.
        let Some(id) = request.get("id").cloned() else {
            continue;
        };
        if silent {
            continue;
        }

        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let response = match respond(&fixture, method, request.get("params")) {
            Some(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            None => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }
    Ok(())
}

fn respond(fixture: &Value, method: &str, params: Option<&Value>) -> Option<Value> {
    match method {
        "initialize" => Some(initialize(fixture, params)),
        "ping" => Some(json!({})),
        "tools/list" => list(fixture, "tools"),
        "prompts/list" => list(fixture, "prompts"),
        "resources/list" => list(fixture, "resources"),
        _ => None,
    }
}

fn initialize(fixture: &Value, params: Option<&Value>) -> Value {
    // Agree to whatever version the client asks for.
    let version = params
        .and_then(|params| params.get("protocolVersion"))
        .cloned()
        .unwrap_or_else(|| json!("2025-06-18"));

    let mut capabilities = Map::new();
    for key in ["tools", "prompts", "resources"] {
        if fixture.get(key).is_some() {
            capabilities.insert(key.to_owned(), json!({}));
        }
    }

    let server_info = fixture
        .get("serverInfo")
        .cloned()
        .unwrap_or_else(|| json!({ "name": "fixture", "version": "0.0.0" }));

    let mut result = Map::new();
    result.insert("protocolVersion".to_owned(), version);
    result.insert("capabilities".to_owned(), Value::Object(capabilities));
    result.insert("serverInfo".to_owned(), server_info);
    if let Some(instructions) = fixture.get("instructions") {
        result.insert("instructions".to_owned(), instructions.clone());
    }
    Value::Object(result)
}

fn list(fixture: &Value, key: &str) -> Option<Value> {
    let items = fixture.get(key)?.clone();
    let mut result = Map::new();
    result.insert(key.to_owned(), items);
    Some(Value::Object(result))
}

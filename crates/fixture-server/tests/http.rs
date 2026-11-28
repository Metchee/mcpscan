//! End-to-end tests over Streamable HTTP, against a tiny in-process server
//! that rejects every request without the right `Authorization` header.

// Test scaffolding may fail loudly.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use mcpscan_client::{CollectError, CollectOptions, collect};
use mcpscan_core::{ServerConfig, ServerSource};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "Bearer test-token-123";

/// `Authorization` header of every request the server received.
type Seen = Arc<Mutex<Vec<Option<String>>>>;

async fn start_server() -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let seen = Arc::clone(&shared);
            tokio::spawn(async move {
                let _ = serve(socket, seen).await;
            });
        }
    });
    (url, seen)
}

/// Minimal HTTP/1.1 keep-alive loop: enough for an MCP client.
async fn serve(socket: TcpStream, seen: Seen) -> std::io::Result<()> {
    let (read, mut write) = socket.into_split();
    let mut reader = BufReader::new(read);
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).await? == 0 {
            return Ok(());
        }
        let method = request_line
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned();

        let mut content_length = 0;
        let mut authorization = None;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                match name.trim().to_ascii_lowercase().as_str() {
                    "content-length" => content_length = value.trim().parse().unwrap_or(0),
                    "authorization" => authorization = Some(value.trim().to_owned()),
                    _ => {}
                }
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body).await?;
        seen.lock().unwrap().push(authorization.clone());

        let response = if authorization.as_deref() != Some(TOKEN) {
            http_response("401 Unauthorized", None, "")
        } else {
            match method.as_str() {
                "POST" => {
                    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    match request.get("id") {
                        // Notifications are acknowledged without a body.
                        None => http_response("202 Accepted", None, ""),
                        Some(id) => {
                            let body =
                                json!({ "jsonrpc": "2.0", "id": id, "result": respond(&request) });
                            http_response("200 OK", Some("application/json"), &body.to_string())
                        }
                    }
                }
                // No server-to-client stream.
                "GET" => http_response("405 Method Not Allowed", None, ""),
                _ => http_response("200 OK", None, ""),
            }
        };
        write.write_all(response.as_bytes()).await?;
    }
}

fn http_response(status: &str, content_type: Option<&str>, body: &str) -> String {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nMcp-Session-Id: test-session\r\n",
        body.len()
    );
    if let Some(content_type) = content_type {
        response.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(body);
    response
}

fn respond(request: &Value) -> Value {
    match request.get("method").and_then(Value::as_str) {
        Some("initialize") => json!({
            "protocolVersion": request["params"]["protocolVersion"],
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "auth-fixture", "version": "1.0.0" }
        }),
        Some("tools/list") => json!({
            "tools": [{ "name": "whoami", "description": "Returns the current user.", "inputSchema": { "type": "object" } }]
        }),
        _ => json!({}),
    }
}

fn remote(url: &str, authorization: Option<&str>) -> ServerConfig {
    let mut config = ServerConfig::new("remote", ServerSource::Http { url: url.into() });
    if let Some(value) = authorization {
        config.headers.insert("Authorization".into(), value.into());
    }
    config
}

#[tokio::test]
async fn sends_configured_headers() {
    let (url, seen) = start_server().await;

    let inventory = collect(&remote(&url, Some(TOKEN)), &CollectOptions::default())
        .await
        .unwrap();

    assert_eq!(inventory.server_info.unwrap().name, "auth-fixture");
    assert_eq!(inventory.tools[0].name, "whoami");
    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|header| header.as_deref() == Some(TOKEN)),
        "{seen:?}"
    );
}

#[tokio::test]
async fn fails_cleanly_without_credentials() {
    let (url, _) = start_server().await;
    let error = collect(&remote(&url, None), &CollectOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(error, CollectError::Handshake(_)), "{error}");
}

#[tokio::test]
async fn does_not_send_unresolvable_references() {
    let (url, seen) = start_server().await;
    let error = collect(
        &remote(&url, Some("Bearer ${input:token}")),
        &CollectOptions::default(),
    )
    .await
    .unwrap_err();

    assert!(matches!(error, CollectError::Unresolved { .. }), "{error}");
    assert!(seen.lock().unwrap().is_empty(), "a request was sent anyway");
}

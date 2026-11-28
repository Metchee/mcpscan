//! Connecting to a server and collecting what it exposes.

use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use http::{HeaderName, HeaderValue};

use mcpscan_core::{
    Prompt, PromptArgument, Resource, ServerConfig, ServerInfo, ServerInventory, ServerSource,
    Tool, ToolAnnotations,
};
use rmcp::service::RoleClient;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use rmcp::{Peer, ServiceExt};

use crate::{program, resolve};

/// Limits applied while talking to a server.
#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Maximum time for the whole exchange with one server.
    pub timeout: Duration,
    /// Maximum number of pages followed for each paginated list.
    pub max_pages: usize,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_pages: 20,
        }
    }
}

/// Errors raised while collecting a server's inventory.
#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    #[error("could not start `{command}`: {source}")]
    Spawn {
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("MCP handshake failed: {0}")]
    Handshake(String),
    #[error("`{method}` failed: {message}")]
    Request {
        method: &'static str,
        message: String,
    },
    #[error("no answer within {} seconds", .0.as_secs())]
    Timeout(Duration),
    #[error(
        "`{field}` uses `{reference}`, which only the MCP client can fill in; \
         set the variable in the environment, or use --static"
    )]
    Unresolved { field: String, reference: String },
    #[error("header `{name}` is not valid: {reason}")]
    InvalidHeader { name: String, reason: String },
}

/// Connects to a server, lists its tools, prompts and resources, then
/// disconnects.
///
/// For a stdio server this **starts the server process**: see ADR 0002.
pub async fn collect(
    config: &ServerConfig,
    options: &CollectOptions,
) -> Result<ServerInventory, CollectError> {
    match tokio::time::timeout(options.timeout, collect_unbounded(config, options)).await {
        Ok(result) => result,
        Err(_) => Err(CollectError::Timeout(options.timeout)),
    }
}

async fn collect_unbounded(
    config: &ServerConfig,
    options: &CollectOptions,
) -> Result<ServerInventory, CollectError> {
    let handshake =
        |error: rmcp::service::ClientInitializeError| CollectError::Handshake(error.to_string());

    match &config.source {
        ServerSource::Stdio { command, args } => {
            let command = expand(command, "command")?;
            let args = args
                .iter()
                .map(|arg| expand(arg, "args"))
                .collect::<Result<Vec<_>, _>>()?;
            let env = config
                .env
                .iter()
                .map(|(key, value)| Ok((key, expand(value, &format!("env.{key}"))?)))
                .collect::<Result<Vec<_>, CollectError>>()?;

            let mut process = tokio::process::Command::new(program::resolve(&command));
            process.args(&args).envs(env).kill_on_drop(true);

            let (transport, _stderr) = TokioChildProcess::builder(process)
                .stderr(Stdio::null())
                .spawn()
                .map_err(|source| CollectError::Spawn {
                    command: command.clone(),
                    source,
                })?;

            let client = ().serve(transport).await.map_err(handshake)?;
            let inventory = read_inventory(&client, config, options).await;
            // The server may already be gone; there is nothing useful to do
            // with a failure to shut it down cleanly.
            let _ = client.cancel().await;
            inventory
        }
        ServerSource::Http { url } => {
            let url = expand(url, "url")?;
            let transport_config = StreamableHttpClientTransportConfig::with_uri(url)
                .custom_headers(http_headers(config)?);
            let transport = StreamableHttpClientTransport::from_config(transport_config);
            let client = ().serve(transport).await.map_err(handshake)?;
            let inventory = read_inventory(&client, config, options).await;
            let _ = client.cancel().await;
            inventory
        }
    }
}

/// Expands `${env:VAR}`-style references, as the MCP client would.
fn expand(value: &str, field: &str) -> Result<String, CollectError> {
    resolve::expand(value, resolve::from_environment).map_err(|unresolved| {
        CollectError::Unresolved {
            field: field.to_owned(),
            reference: unresolved.reference,
        }
    })
}

/// The configured headers, expanded and validated.
fn http_headers(config: &ServerConfig) -> Result<HashMap<HeaderName, HeaderValue>, CollectError> {
    config
        .headers
        .iter()
        .map(|(name, value)| {
            let field = format!("headers.{name}");
            let value = expand(value, &field)?;
            let invalid = |reason: String| CollectError::InvalidHeader {
                name: name.clone(),
                reason,
            };
            let name = HeaderName::try_from(name.as_str()).map_err(|e| invalid(e.to_string()))?;
            let mut value =
                HeaderValue::try_from(value.as_str()).map_err(|e| invalid(e.to_string()))?;
            // Keep credentials out of debug logs.
            value.set_sensitive(true);
            Ok((name, value))
        })
        .collect()
}

async fn read_inventory(
    peer: &Peer<RoleClient>,
    config: &ServerConfig,
    options: &CollectOptions,
) -> Result<ServerInventory, CollectError> {
    let request = |method| {
        move |error: rmcp::ServiceError| CollectError::Request {
            method,
            message: error.to_string(),
        }
    };

    let peer_info = peer.peer_info();
    let capabilities = peer_info.as_deref().map(|info| &info.capabilities);
    let server_info = peer_info.as_deref().map(|info| ServerInfo {
        name: info
            .server_info
            .as_ref()
            .map(|implementation| implementation.name.clone())
            .unwrap_or_default(),
        version: info
            .server_info
            .as_ref()
            .map(|implementation| implementation.version.clone())
            .unwrap_or_default(),
        instructions: info.instructions.clone(),
    });

    let mut inventory = ServerInventory::from_config(config.clone());
    inventory.server_info = server_info;

    // Only ask for what the server advertises: asking for the rest would just
    // return "method not found".
    if capabilities.is_some_and(|caps| caps.tools.is_some()) {
        let tools = peer
            .list_all_tools_with_max_pages(options.max_pages)
            .await
            .map_err(request("tools/list"))?;
        inventory.tools = tools.items.into_iter().map(convert_tool).collect();
    }

    if capabilities.is_some_and(|caps| caps.prompts.is_some()) {
        let prompts = peer
            .list_all_prompts_with_max_pages(options.max_pages)
            .await
            .map_err(request("prompts/list"))?;
        inventory.prompts = prompts.items.into_iter().map(convert_prompt).collect();
    }

    if capabilities.is_some_and(|caps| caps.resources.is_some()) {
        let resources = peer
            .list_all_resources_with_max_pages(options.max_pages)
            .await
            .map_err(request("resources/list"))?;
        inventory.resources = resources.items.into_iter().map(convert_resource).collect();
    }

    Ok(inventory)
}

fn convert_tool(tool: rmcp::model::Tool) -> Tool {
    let annotations = tool
        .annotations
        .map(|hints| ToolAnnotations {
            read_only: hints.read_only_hint,
            destructive: hints.destructive_hint,
            idempotent: hints.idempotent_hint,
            open_world: hints.open_world_hint,
        })
        .unwrap_or_default();

    Tool {
        name: tool.name.into_owned(),
        description: tool.description.map(|text| text.into_owned()),
        input_schema: serde_json::Value::Object((*tool.input_schema).clone()),
        annotations,
    }
}

fn convert_prompt(prompt: rmcp::model::Prompt) -> Prompt {
    Prompt {
        name: prompt.name,
        description: prompt.description,
        arguments: prompt
            .arguments
            .unwrap_or_default()
            .into_iter()
            .map(|argument| PromptArgument {
                name: argument.name,
                description: argument.description,
            })
            .collect(),
    }
}

fn convert_resource(resource: rmcp::model::Resource) -> Resource {
    Resource {
        uri: resource.uri,
        name: resource.name,
        description: resource.description,
    }
}

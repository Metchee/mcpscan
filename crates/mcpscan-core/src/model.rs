use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// How a client is configured to reach one MCP server, as read from a client
/// configuration file (or built from the command line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Name of the server, as declared in the client configuration.
    pub name: String,
    /// How the server is reached.
    pub source: ServerSource,
    /// Environment variables passed to a stdio server.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// HTTP headers sent to a remote server.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Where this entry was declared, when it came from a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

impl ServerConfig {
    /// A configuration with no env, headers or origin.
    pub fn new(name: impl Into<String>, source: ServerSource) -> Self {
        Self {
            name: name.into(),
            source,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
            origin: None,
        }
    }
}

/// Position of a server entry in a configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// Path of the file, as given on the command line.
    pub path: String,
    /// 1-based line where the entry starts.
    pub line: u32,
}

/// Transport used to reach a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerSource {
    /// A local process speaking MCP over stdin/stdout.
    Stdio { command: String, args: Vec<String> },
    /// A remote server speaking MCP over Streamable HTTP.
    Http { url: String },
}

/// Everything known about one MCP server: its configuration and, when the
/// scanner connected to it, what it exposes.
///
/// In static mode (no connection) only `config` is filled in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerInventory {
    pub config: ServerConfig,
    /// What the server said about itself during `initialize`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_info: Option<ServerInfo>,
    #[serde(default)]
    pub tools: Vec<Tool>,
    #[serde(default)]
    pub prompts: Vec<Prompt>,
    #[serde(default)]
    pub resources: Vec<Resource>,
}

impl ServerInventory {
    /// An inventory holding only the configuration (nothing was collected).
    pub fn from_config(config: ServerConfig) -> Self {
        Self {
            config,
            server_info: None,
            tools: Vec::new(),
            prompts: Vec::new(),
            resources: Vec::new(),
        }
    }

    /// Name of the server, as declared in the client configuration.
    pub fn name(&self) -> &str {
        &self.config.name
    }
}

/// The server's answer to `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
    /// Free-form instructions the server asks the client to give the model.
    /// They reach the model like tool descriptions do, so they are scanned too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
}

/// A tool definition returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema of the tool's arguments, kept verbatim.
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub annotations: ToolAnnotations,
}

/// Behaviour hints a server declares for a tool. They are claims made by the
/// server, not guarantees, which is exactly why they are worth checking.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAnnotations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world: Option<bool>,
}

/// A prompt definition returned by `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<PromptArgument>,
}

/// One argument of a prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptArgument {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A resource definition returned by `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub uri: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

use serde::{Deserialize, Serialize};

/// Everything a single MCP server exposes, as collected by the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerInventory {
    /// Name of the server, as declared in the client configuration.
    pub name: String,
    /// How the server is reached.
    pub source: ServerSource,
    pub tools: Vec<Tool>,
    pub prompts: Vec<Prompt>,
    pub resources: Vec<Resource>,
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

/// A tool definition returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub description: Option<String>,
    /// JSON Schema of the tool's arguments, kept verbatim.
    pub input_schema: serde_json::Value,
}

/// A prompt definition returned by `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    pub name: String,
    pub description: Option<String>,
}

/// A resource definition returned by `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub uri: String,
    pub name: String,
    pub description: Option<String>,
}

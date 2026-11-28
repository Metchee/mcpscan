//! MCP client for `mcpscan`.
//!
//! Planned for phase 1: connect to a server over stdio or Streamable HTTP
//! (using the official `rmcp` SDK), run `initialize`, `tools/list`,
//! `prompts/list` and `resources/list`, and turn the answers into a
//! `mcpscan_core::ServerInventory`. It will also read client configuration
//! files (Claude Desktop, Claude Code, Cursor, VS Code).
//!
//! Every response is treated as hostile input: sizes are bounded and parsing
//! never panics.

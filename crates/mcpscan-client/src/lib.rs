//! MCP client for `mcpscan`.
//!
//! - [`load_config`] reads MCP client configuration files (Claude Desktop,
//!   Claude Code, Cursor, VS Code, Windsurf) into
//!   [`mcpscan_core::ServerConfig`]s without starting anything, and
//!   [`discover`] finds those files on the machine.
//! - [`collect`] connects to one server over stdio or Streamable HTTP and
//!   returns everything it exposes as a [`mcpscan_core::ServerInventory`].
//!
//! Every server response is treated as hostile input: connections time out,
//! paginated lists are capped and nothing here panics on malformed data.

mod collect;
mod config;
mod discover;
mod program;
mod resolve;

pub use collect::{CollectError, CollectOptions, collect};
pub use config::{ConfigError, load_config, parse_config};
pub use discover::{KnownConfig, discover};

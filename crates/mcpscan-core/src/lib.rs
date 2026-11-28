//! Core of `mcpscan`: the data model describing what an MCP server exposes,
//! the [`Finding`] type, the [`Rule`] trait and the [`Engine`] that runs rules.
//!
//! Rules are pure functions over a [`ServerInventory`]: they never perform I/O,
//! which keeps them deterministic and trivial to test.

mod engine;
mod finding;
mod model;
mod rule;

pub use engine::Engine;
pub use finding::{Element, Finding, Location, Severity};
pub use model::{
    Prompt, PromptArgument, Resource, ServerConfig, ServerInfo, ServerInventory, ServerSource,
    Tool, ToolAnnotations,
};
pub use rule::Rule;

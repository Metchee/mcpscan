//! Core of `mcpscan`: the data model describing what an MCP server exposes,
//! the [`Finding`] type, the [`Rule`] trait, the built-in [`rules`], the
//! [`Engine`] that runs them, the [`Policy`] that tunes them and the
//! [`LockFile`] used to detect rug pulls.
//!
//! Rules are pure functions over a [`ServerInventory`]: they never perform I/O,
//! which keeps them deterministic and trivial to test.

mod engine;
mod finding;
mod lock;
mod model;
mod policy;
mod rule;
pub mod rules;
mod text;

pub use engine::Engine;
pub use finding::{Confidence, Element, Finding, Location, Severity};
pub use lock::{Change, ChangeKind, ItemKind, LockFile, LockedItem, LockedServer};
pub use model::{
    Origin, Prompt, PromptArgument, Resource, ServerConfig, ServerInfo, ServerInventory,
    ServerSource, Tool, ToolAnnotations,
};
pub use policy::{Ignore, Policy};
pub use rule::{Context, Rule, RuleInfo};

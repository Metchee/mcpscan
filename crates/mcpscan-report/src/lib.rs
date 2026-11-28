//! Output formats for `mcpscan`: findings (text, JSON, SARIF) and server
//! inventories (text, JSON).
//!
//! Text output never prints server-supplied strings raw: control and
//! invisible characters are escaped first (see [`sanitize`]), so a hostile
//! server cannot inject terminal escape sequences or hide text from the
//! person reading the report. SARIF messages are sanitized the same way,
//! because GitHub renders them.

mod findings;
mod inventory;
mod sarif;
mod text;

use mcpscan_core::{Finding, RuleInfo, ServerInventory};

pub use text::sanitize;

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Human-readable text for a terminal.
    Pretty,
    /// Machine-readable JSON.
    Json,
    /// SARIF 2.1.0, for GitHub code scanning and other tools.
    Sarif,
}

/// Errors that can happen while rendering a report.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("could not serialize to JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the {0} format is not available for this command")]
    Unsupported(&'static str),
}

/// Everything a findings report needs.
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    pub findings: &'a [Finding],
    /// Description of every rule that ran.
    pub rules: &'a [RuleInfo],
    /// The scanned servers (for counts and file locations).
    pub servers: &'a [ServerInventory],
}

/// Renders findings in the requested format.
pub fn render(report: &Report<'_>, format: Format) -> Result<String, ReportError> {
    match format {
        Format::Pretty => Ok(findings::render_pretty(report)),
        Format::Json => Ok(serde_json::to_string_pretty(report.findings)? + "\n"),
        Format::Sarif => Ok(serde_json::to_string_pretty(&sarif::build(report))? + "\n"),
    }
}

/// Renders what each server exposes, in the requested format.
pub fn render_inventory(
    servers: &[ServerInventory],
    format: Format,
) -> Result<String, ReportError> {
    match format {
        Format::Pretty => Ok(inventory::render_pretty(servers)),
        Format::Json => Ok(serde_json::to_string_pretty(servers)? + "\n"),
        Format::Sarif => Err(ReportError::Unsupported("sarif")),
    }
}

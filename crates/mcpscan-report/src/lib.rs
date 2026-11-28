//! Output formats for `mcpscan`: findings and server inventories.
//!
//! Text output never prints server-supplied strings raw: control and
//! invisible characters are escaped first (see [`sanitize`]), so a hostile
//! server cannot inject terminal escape sequences or hide text from the
//! person reading the report.
//!
//! SARIF 2.1.0 output (for GitHub code scanning) is planned for phase 5.

mod inventory;
mod text;

use mcpscan_core::{Finding, ServerInventory};

pub use text::sanitize;

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Human-readable text for a terminal.
    Pretty,
    /// Machine-readable JSON.
    Json,
}

/// Errors that can happen while rendering a report.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("could not serialize to JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Renders findings in the requested format.
pub fn render(findings: &[Finding], format: Format) -> Result<String, ReportError> {
    match format {
        Format::Pretty => Ok(render_pretty(findings)),
        Format::Json => Ok(serde_json::to_string_pretty(findings)? + "\n"),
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
    }
}

fn render_pretty(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No issues found.\n".to_owned();
    }

    let mut out = String::new();
    for finding in findings {
        out.push_str(&format!(
            "[{}] {} {}\n    {}\n",
            finding.severity,
            finding.rule_id,
            sanitize(&finding.location.to_string()),
            sanitize(&finding.message)
        ));
    }
    out.push_str(&format!("\n{} issue(s) found.\n", findings.len()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpscan_core::{Element, Location, Severity};

    fn finding() -> Finding {
        Finding {
            rule_id: "MCP001".into(),
            severity: Severity::High,
            message: "hidden Unicode tag characters in description".into(),
            location: Location {
                server: "demo".into(),
                element: Element::Tool {
                    name: "read_file".into(),
                },
            },
        }
    }

    #[test]
    fn pretty_reports_no_issues() {
        assert_eq!(render(&[], Format::Pretty).unwrap(), "No issues found.\n");
    }

    #[test]
    fn pretty_lists_findings() {
        let out = render(&[finding()], Format::Pretty).unwrap();
        assert!(out.contains("[high] MCP001 demo > tool `read_file`"));
        assert!(out.contains("1 issue(s) found."));
    }

    #[test]
    fn json_round_trips() {
        let out = render(&[finding()], Format::Json).unwrap();
        let parsed: Vec<Finding> = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed, vec![finding()]);
    }
}

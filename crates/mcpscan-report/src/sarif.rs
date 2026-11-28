//! SARIF 2.1.0, as accepted by GitHub code scanning.
//!
//! Findings point at the server's entry in its configuration file when the
//! scan read one, so GitHub can show them inline on `mcp.json`.

use mcpscan_core::{Finding, Severity};
use serde_json::{Value, json};

use crate::Report;
use crate::text::sanitize;

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/Metchee/mcpscan";

pub(crate) fn build(report: &Report<'_>) -> Value {
    let rules: Vec<Value> = report
        .rules
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": { "text": rule.summary },
                "fullDescription": { "text": rule.summary },
                "helpUri": rule.help_uri(),
                "help": { "text": format!("{} See {}", rule.summary, rule.help_uri()) },
                "defaultConfiguration": { "level": level(rule.default_severity) },
                "properties": {
                    "tags": ["security", "mcp", "llm"],
                    "security-severity": security_severity(rule.default_severity),
                    "precision": "medium"
                }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| result(report, finding))
        .collect();

    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mcpscan",
                    "version": env!("CARGO_PKG_VERSION"),
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "informationUri": INFORMATION_URI,
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

fn result(report: &Report<'_>, finding: &Finding) -> Value {
    let location = sanitize(&finding.location.to_string());
    let mut message = format!("{}: {}", location, sanitize(&finding.message));
    if let Some(evidence) = &finding.evidence {
        message.push_str(&format!(" (evidence: {})", sanitize(evidence)));
    }

    let mut sarif_location = json!({
        "logicalLocations": [{ "fullyQualifiedName": location, "kind": "member" }]
    });
    let origin = report
        .servers
        .iter()
        .find(|server| server.name() == finding.location.server)
        .and_then(|server| server.config.origin.as_ref());
    if let (Some(origin), Value::Object(map)) = (origin, &mut sarif_location) {
        map.insert(
            "physicalLocation".to_owned(),
            json!({
                "artifactLocation": { "uri": origin.path.replace('\\', "/") },
                "region": { "startLine": origin.line }
            }),
        );
    }

    let mut result = json!({
        "ruleId": finding.rule_id,
        "level": level(finding.severity),
        "message": { "text": message },
        "locations": [sarif_location],
        "partialFingerprints": { "mcpscan/v1": fingerprint(finding) },
        "properties": {
            "severity": finding.severity.as_str(),
            "confidence": finding.confidence.to_string()
        }
    });
    if let (Some(index), Value::Object(map)) = (
        report
            .rules
            .iter()
            .position(|rule| rule.id == finding.rule_id),
        &mut result,
    ) {
        map.insert("ruleIndex".to_owned(), json!(index));
    }
    result
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub's 0-10 scale: 9+ critical, 7+ high, 4+ medium, below is low.
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

/// Stable identity of a finding across runs (FNV-1a over rule, location and
/// message), so GitHub can track an alert instead of reopening it.
fn fingerprint(finding: &Finding) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let input = format!(
        "{}|{}|{}",
        finding.rule_id, finding.location, finding.message
    );
    for byte in input.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use mcpscan_core::{
        Element, Location, Origin, RuleInfo, ServerConfig, ServerInventory, ServerSource,
    };

    use super::*;

    #[test]
    fn builds_a_github_compatible_document() {
        let mut config = ServerConfig::new(
            "files",
            ServerSource::Stdio {
                command: "npx".into(),
                args: vec![],
            },
        );
        config.origin = Some(Origin {
            path: ".vscode\\mcp.json".into(),
            line: 4,
        });
        let servers = [ServerInventory::from_config(config)];
        let findings = [Finding::new(
            "MCP006",
            Severity::Medium,
            "package `x` is not pinned",
            Location::new("files", Element::Config).with_field("args"),
        )];
        let rules = [RuleInfo {
            id: "MCP006",
            name: "supply-chain",
            summary: "Unpinned packages.",
            default_severity: Severity::High,
        }];

        let sarif = build(&Report {
            findings: &findings,
            rules: &rules,
            servers: &servers,
        });

        assert_eq!(sarif["version"], "2.1.0");
        let run = &sarif["runs"][0];
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "8.0"
        );
        let result = &run["results"][0];
        assert_eq!(result["level"], "warning");
        assert_eq!(result["ruleIndex"], 0);
        let physical = &result["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], ".vscode/mcp.json");
        assert_eq!(physical["region"]["startLine"], 4);
        assert_eq!(
            result["partialFingerprints"]["mcpscan/v1"]
                .as_str()
                .map(str::len),
            Some(16)
        );
    }
}

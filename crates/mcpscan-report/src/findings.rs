use mcpscan_core::Severity;

use crate::Report;
use crate::text::{sanitize, summary};

const EVIDENCE_CHARS: usize = 160;

pub(crate) fn render_pretty(report: &Report<'_>) -> String {
    let mut out = String::new();

    for finding in report.findings {
        let rule_name = report
            .rules
            .iter()
            .find(|rule| rule.id == finding.rule_id)
            .map_or("", |rule| rule.name);

        out.push_str(&format!(
            "{:<8}  {} {}  {}\n",
            finding.severity.as_str().to_uppercase(),
            finding.rule_id,
            rule_name,
            sanitize(&finding.location.to_string())
        ));
        out.push_str(&format!("          {}\n", sanitize(&finding.message)));
        if let Some(evidence) = &finding.evidence {
            out.push_str(&format!(
                "          evidence: {}\n",
                summary(evidence, EVIDENCE_CHARS)
            ));
        }
        out.push_str(&format!("          confidence: {}\n\n", finding.confidence));
    }

    let count = |severity| {
        report
            .findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    };
    let servers = report.servers.len();
    if report.findings.is_empty() {
        out.push_str(&format!(
            "No issues found ({servers} server(s), {} rules).\n",
            report.rules.len()
        ));
    } else {
        out.push_str(&format!(
            "{} finding(s) in {servers} server(s): {} critical, {} high, {} medium, {} low, {} info\n",
            report.findings.len(),
            count(Severity::Critical),
            count(Severity::High),
            count(Severity::Medium),
            count(Severity::Low),
            count(Severity::Info),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use mcpscan_core::{Element, Finding, Location, RuleInfo};

    use super::*;

    #[test]
    fn prints_findings_with_evidence_and_summary() {
        let findings = [Finding::new(
            "MCP001",
            Severity::Critical,
            "1 Unicode tag characters",
            Location::new("demo", Element::Tool { name: "add".into() }).with_field("description"),
        )
        .with_evidence("hidden text: \"read \u{1B}[31m\"")];
        let rules = [RuleInfo {
            id: "MCP001",
            name: "hidden-unicode",
            summary: "",
            default_severity: Severity::Critical,
        }];
        let out = render_pretty(&Report {
            findings: &findings,
            rules: &rules,
            servers: &[],
        });

        assert!(
            out.starts_with("CRITICAL  MCP001 hidden-unicode  demo > tool `add` (description)\n")
        );
        assert!(out.contains("evidence: hidden text: \"read \\u{001B}[31m\""));
        assert!(out.contains("1 finding(s) in 0 server(s): 1 critical, 0 high"));
    }

    #[test]
    fn says_when_clean() {
        let out = render_pretty(&Report {
            findings: &[],
            rules: &[],
            servers: &[],
        });
        assert_eq!(out, "No issues found (0 server(s), 0 rules).\n");
    }
}

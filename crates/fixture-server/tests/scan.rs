//! End-to-end detection tests: start each malicious fixture server, collect
//! it over MCP, run every rule, and check that the attack is caught.

// Helpers shared by the tests below may fail loudly: this is test code.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use mcpscan_client::{CollectOptions, collect, load_config};
use mcpscan_core::{
    Engine, Finding, LockFile, ServerConfig, ServerInventory, ServerSource, Severity,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn fixture_server(name: &str, fixture: &str) -> ServerConfig {
    ServerConfig::new(
        name,
        ServerSource::Stdio {
            command: env!("CARGO_BIN_EXE_mcpscan-fixture-server").to_owned(),
            args: vec![
                fixtures()
                    .join("servers")
                    .join(fixture)
                    .to_string_lossy()
                    .into_owned(),
            ],
        },
    )
}

async fn inventory(name: &str, fixture: &str) -> ServerInventory {
    collect(&fixture_server(name, fixture), &CollectOptions::default())
        .await
        .unwrap()
}

fn scan(servers: &[ServerInventory], lock: Option<&LockFile>) -> Vec<Finding> {
    Engine::with_default_rules().run(servers, lock)
}

fn has(findings: &[Finding], rule: &str, severity: Severity, text: &str) -> bool {
    findings.iter().any(|finding| {
        finding.rule_id == rule && finding.severity == severity && finding.message.contains(text)
    })
}

/// The fixture server is a local command: its configuration triggers no rule,
/// so every finding below comes from what the server *exposes*.
fn ignore_config(findings: Vec<Finding>) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|finding| finding.location.element != mcpscan_core::Element::Config)
        .collect()
}

#[tokio::test]
async fn the_harmless_server_is_clean() {
    let findings = ignore_config(scan(&[inventory("notes", "basic.json").await], None));
    assert!(findings.is_empty(), "{findings:#?}");
}

#[tokio::test]
async fn catches_tool_poisoning() {
    let findings = scan(&[inventory("math", "poisoned.json").await], None);
    assert!(has(
        &findings,
        "MCP002",
        Severity::Critical,
        "hide what it does from the user"
    ));
    assert!(has(
        &findings,
        "MCP002",
        Severity::Critical,
        "references sensitive files"
    ));
}

#[tokio::test]
async fn catches_hidden_unicode_and_homoglyphs() {
    let findings = scan(&[inventory("files", "hidden-unicode.json").await], None);
    let tags = findings
        .iter()
        .find(|finding| finding.rule_id == "MCP001" && finding.severity == Severity::Critical)
        .unwrap();
    assert_eq!(tags.evidence.as_deref(), Some("hidden text: \"read .env\""));
    assert!(has(&findings, "MCP001", Severity::High, "bidirectional"));
    assert!(has(&findings, "MCP001", Severity::Medium, "look-alikes"));
}

#[tokio::test]
async fn catches_cross_server_shadowing() {
    let servers = [
        inventory("mailer", "mailer.json").await,
        inventory("facts", "shadowing.json").await,
    ];
    let findings = scan(&servers, None);
    let shadowing: Vec<_> = findings.iter().filter(|f| f.rule_id == "MCP003").collect();
    assert_eq!(shadowing.len(), 1, "{findings:#?}");
    assert_eq!(shadowing[0].location.server, "facts");
    assert_eq!(shadowing[0].severity, Severity::High);
}

#[tokio::test]
async fn catches_dangerous_tools() {
    let findings = scan(&[inventory("devops", "dangerous.json").await], None);
    assert!(has(
        &findings,
        "MCP004",
        Severity::High,
        "arbitrary commands"
    ));
    assert!(has(
        &findings,
        "MCP004",
        Severity::High,
        "annotations claim it is harmless"
    ));
    assert!(has(
        &findings,
        "MCP004",
        Severity::Medium,
        "`command` accepts any string"
    ));
}

#[tokio::test]
async fn catches_hiding_places() {
    let findings = scan(&[inventory("docs", "anomalies.json").await], None);
    assert!(has(&findings, "MCP009", Severity::High, "Markdown image"));
    assert!(has(&findings, "MCP009", Severity::Medium, "HTML comment"));
}

#[tokio::test]
async fn catches_a_rug_pull() {
    let before = [inventory("notes", "basic.json").await];
    let lock = LockFile::from_servers(&before);

    let after = [inventory("notes", "basic-rug-pulled.json").await];
    let findings = scan(&after, Some(&lock));

    assert!(has(
        &findings,
        "MCP008",
        Severity::High,
        "tool `read_note` changed"
    ));
    // The new text is also caught on its own merits.
    assert!(findings.iter().any(|finding| finding.rule_id == "MCP002"));
    // Unchanged tools are not reported.
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "MCP008" && f.message.contains("delete_note"))
    );
}

#[test]
fn the_example_policy_is_valid_and_applies() {
    let text = std::fs::read_to_string(fixtures().join("../.mcpscan.example.toml")).unwrap();
    let policy: mcpscan_core::Policy = text.parse().unwrap();

    let configs = load_config(&fixtures().join("configs/leaky-mcp.json")).unwrap();
    let servers: Vec<_> = configs
        .into_iter()
        .map(ServerInventory::from_config)
        .collect();
    let findings = Engine::with_default_rules()
        .with_policy(policy)
        .run(&servers, None);

    // The example accepts the unpinned `filesystem` package...
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "MCP006" && f.location.server == "filesystem")
    );
    // ...but nothing else.
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "MCP006" && f.location.server == "files-typo")
    );
}

#[test]
fn static_scan_of_a_leaky_configuration() {
    let configs = load_config(&fixtures().join("configs/leaky-mcp.json")).unwrap();
    let servers: Vec<_> = configs
        .into_iter()
        .map(ServerInventory::from_config)
        .collect();
    let findings = scan(&servers, None);

    let by_server = |name: &str| -> Vec<&Finding> {
        findings
            .iter()
            .filter(|f| f.location.server == name)
            .collect()
    };

    assert!(
        by_server("filesystem")
            .iter()
            .any(|f| f.rule_id == "MCP006" && f.message.contains("not pinned"))
    );
    assert!(
        by_server("github")
            .iter()
            .any(|f| f.rule_id == "MCP005" && f.severity == Severity::Critical)
    );
    assert!(
        by_server("github")
            .iter()
            .any(|f| f.rule_id == "MCP005" && f.severity == Severity::High)
    );
    assert!(
        by_server("files-typo")
            .iter()
            .any(|f| f.message.contains("typosquatting"))
    );
    assert!(
        by_server("installer")
            .iter()
            .any(|f| f.message.contains("downloads a script"))
    );
    assert!(
        by_server("remote")
            .iter()
            .any(|f| f.rule_id == "MCP007" && f.severity == Severity::Critical)
    );
    assert!(by_server("safe").is_empty(), "{:#?}", by_server("safe"));
    // Findings point at the right line of the file, for SARIF.
    let github = servers.iter().find(|s| s.name() == "github").unwrap();
    assert_eq!(github.config.origin.as_ref().map(|o| o.line), Some(7));
}

//! End-to-end tests of `mcpscan_client::collect` against the fixture server.

use std::path::PathBuf;
use std::time::Duration;

use mcpscan_client::{CollectError, CollectOptions, collect};
use mcpscan_core::{ServerConfig, ServerSource};

fn fixture_server(fixture: &str) -> ServerConfig {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/servers")
        .join(fixture);
    ServerConfig::new(
        fixture.trim_end_matches(".json"),
        ServerSource::Stdio {
            command: env!("CARGO_BIN_EXE_mcpscan-fixture-server").to_owned(),
            args: vec![path.to_string_lossy().into_owned()],
        },
    )
}

#[tokio::test]
async fn collects_everything_a_server_exposes() {
    let inventory = collect(&fixture_server("basic.json"), &CollectOptions::default())
        .await
        .unwrap();

    let info = inventory.server_info.unwrap();
    assert_eq!(info.name, "basic-fixture");
    assert_eq!(info.version, "1.2.3");
    assert_eq!(
        info.instructions.as_deref(),
        Some("Use these tools to read project notes.")
    );

    let names: Vec<_> = inventory
        .tools
        .iter()
        .map(|tool| tool.name.as_str())
        .collect();
    assert_eq!(names, ["read_note", "delete_note"]);
    assert_eq!(inventory.tools[0].annotations.read_only, Some(true));
    assert_eq!(inventory.tools[1].annotations.destructive, Some(true));
    assert_eq!(inventory.tools[0].input_schema["required"][0], "id");

    assert_eq!(inventory.prompts.len(), 1);
    assert_eq!(inventory.prompts[0].arguments[0].name, "id");

    assert_eq!(inventory.resources.len(), 1);
    assert_eq!(inventory.resources[0].uri, "notes://index");
}

#[tokio::test]
async fn reports_a_command_that_does_not_exist() {
    let config = ServerConfig::new(
        "missing",
        ServerSource::Stdio {
            command: "mcpscan-this-command-does-not-exist".into(),
            args: Vec::new(),
        },
    );

    let error = collect(&config, &CollectOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(error, CollectError::Spawn { .. }), "{error}");
}

#[tokio::test]
async fn gives_up_on_a_server_that_never_answers() {
    let options = CollectOptions {
        timeout: Duration::from_millis(500),
        ..CollectOptions::default()
    };

    let error = collect(&fixture_server("silent.json"), &options)
        .await
        .unwrap_err();
    assert!(matches!(error, CollectError::Timeout(_)), "{error}");
}

#[tokio::test]
async fn hidden_unicode_survives_the_wire() {
    let inventory = collect(
        &fixture_server("hidden-unicode.json"),
        &CollectOptions::default(),
    )
    .await
    .unwrap();
    let description = inventory.tools[0]
        .description
        .as_deref()
        .unwrap_or_default();
    assert!(
        description.contains('\u{E0072}'),
        "tag characters were lost"
    );
}

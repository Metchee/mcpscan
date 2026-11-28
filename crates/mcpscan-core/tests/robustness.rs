//! Property tests: no input a server can send makes a rule panic.

use mcpscan_core::{
    Engine, LockFile, Prompt, PromptArgument, Resource, ServerConfig, ServerInfo, ServerInventory,
    ServerSource, Tool, ToolAnnotations,
};
use proptest::prelude::*;

fn hostile_text() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        // Bias towards the characters the rules care about.
        proptest::collection::vec(
            prop_oneof![
                Just('\u{E0041}'),
                Just('\u{202E}'),
                Just('\u{200D}'),
                Just('\u{1B}'),
                Just('<'),
                Just('@'),
                Just('/'),
                Just('é'),
                Just('😀'),
                any::<char>(),
            ],
            0..200
        )
        .prop_map(|chars| chars.into_iter().collect()),
    ]
}

fn inventory() -> impl Strategy<Value = ServerInventory> {
    (
        hostile_text(),
        hostile_text(),
        proptest::collection::vec(hostile_text(), 0..4),
        proptest::collection::vec((hostile_text(), hostile_text()), 0..4),
        hostile_text(),
    )
        .prop_map(|(name, description, args, env, url)| {
            let mut config = ServerConfig::new(
                name.clone(),
                ServerSource::Stdio {
                    command: "npx".into(),
                    args,
                },
            );
            config.env = env.into_iter().collect();
            config.headers.insert("Authorization".into(), url.clone());
            ServerInventory {
                config,
                server_info: Some(ServerInfo {
                    name: name.clone(),
                    version: url.clone(),
                    instructions: Some(description.clone()),
                }),
                tools: vec![Tool {
                    name: name.clone(),
                    description: Some(description.clone()),
                    input_schema: serde_json::json!({
                        "type": "object",
                        "properties": { name.clone(): { "type": "string", "description": description.clone() } }
                    }),
                    annotations: ToolAnnotations::default(),
                }],
                prompts: vec![Prompt {
                    name: name.clone(),
                    description: Some(description.clone()),
                    arguments: vec![PromptArgument {
                        name: name.clone(),
                        description: Some(description.clone()),
                    }],
                }],
                resources: vec![Resource {
                    uri: url,
                    name,
                    description: Some(description),
                }],
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn rules_never_panic(servers in proptest::collection::vec(inventory(), 1..3)) {
        let lock = LockFile::from_servers(&servers);
        let findings = Engine::with_default_rules().run(&servers, Some(&lock));
        // Every finding points at a server of the scan.
        for finding in findings {
            prop_assert!(servers.iter().any(|server| server.name() == finding.location.server));
        }
    }
}

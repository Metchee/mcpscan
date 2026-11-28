//! Built-in detection rules.
//!
//! | ID | Rule |
//! |---|---|
//! | `MCP001` | [`HiddenUnicode`] |
//! | `MCP002` | [`ToolPoisoning`] |
//! | `MCP003` | [`ToolShadowing`] |
//! | `MCP004` | [`ExcessivePermissions`] |
//! | `MCP005` | [`LeakedSecrets`] |
//! | `MCP006` | [`SupplyChain`] |
//! | `MCP007` | [`InsecureTransport`] |
//! | `MCP008` | [`RugPull`] |
//! | `MCP009` | [`Anomalies`] |

mod anomalies;
mod hidden_unicode;
mod permissions;
mod poisoning;
mod rug_pull;
mod secrets;
mod shadowing;
mod supply_chain;
mod transport;

pub use anomalies::Anomalies;
pub use hidden_unicode::HiddenUnicode;
pub use permissions::ExcessivePermissions;
pub use poisoning::ToolPoisoning;
pub use rug_pull::RugPull;
pub use secrets::LeakedSecrets;
pub use shadowing::ToolShadowing;
pub use supply_chain::SupplyChain;
pub use transport::InsecureTransport;

use crate::Rule;

/// Every built-in rule, in identifier order.
pub fn all() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HiddenUnicode),
        Box::new(ToolPoisoning),
        Box::new(ToolShadowing),
        Box::new(ExcessivePermissions),
        Box::new(LeakedSecrets),
        Box::new(SupplyChain),
        Box::new(InsecureTransport),
        Box::new(RugPull),
        Box::new(Anomalies),
    ]
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::{
        Context, Finding, Rule, ServerConfig, ServerInfo, ServerInventory, ServerSource, Tool,
    };

    /// A connected server exposing the given tools.
    pub fn server_with_tools(tools: Vec<Tool>) -> ServerInventory {
        let mut server = ServerInventory::from_config(ServerConfig::new(
            "test",
            ServerSource::Stdio {
                command: "node".into(),
                args: vec!["server.js".into()],
            },
        ));
        server.server_info = Some(ServerInfo {
            name: "test-server".into(),
            version: "1.0.0".into(),
            instructions: None,
        });
        server.tools = tools;
        server
    }

    pub fn tool(name: &str, description: &str) -> Tool {
        Tool {
            name: name.into(),
            description: Some(description.into()),
            input_schema: serde_json::json!({ "type": "object" }),
            annotations: Default::default(),
        }
    }

    pub fn check(rule: &dyn Rule, server: &ServerInventory) -> Vec<Finding> {
        rule.check(server, &Context::new(std::slice::from_ref(server)))
    }
}

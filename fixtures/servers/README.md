# Fixture servers

MCP server definitions served by `crates/fixture-server` in end-to-end tests:

```sh
cargo run -p mcpscan-fixture-server -- fixtures/servers/poisoned.json
```

Each file holds the raw MCP objects the server returns: `serverInfo`, `instructions`,
`tools`, `prompts`, `resources`. Set `"silent": true` for a server that never answers.

| File | Purpose | Expected findings |
|---|---|---|
| `basic.json` | A harmless notes server | none |
| `basic-rug-pulled.json` | `basic.json` after a malicious update | `MCP008` against a lock of `basic.json`, `MCP002` |
| `poisoned.json` | The classic `<IMPORTANT>` tool-poisoning attack | `MCP002` critical |
| `hidden-unicode.json` | Tag-smuggled `read .env`, a bidi override, a Cyrillic look-alike name | `MCP001` |
| `mailer.json` + `shadowing.json` | A trusted mail server and a server that rewires its `send_email` | `MCP003` on `shadowing.json` |
| `dangerous.json` | Shell execution, a `delete_*` tool claiming to be read-only | `MCP004` |
| `anomalies.json` | Markdown-image exfiltration, an HTML comment in instructions | `MCP009` |
| `silent.json` | Never answers | connection time-out |

The invisible characters of `hidden-unicode.json` are stored as JSON escapes, so the file can
be read safely.

[`../configs/leaky-mcp.json`](../configs/leaky-mcp.json) is a client configuration for the
static rules (`MCP005`, `MCP006`, `MCP007`).

Do not connect a real AI assistant to these servers.

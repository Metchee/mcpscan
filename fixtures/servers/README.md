# Vulnerable fixture servers

MCP server definitions served by `crates/fixture-server` in end-to-end tests:

```sh
cargo run -p mcpscan-fixture-server -- fixtures/servers/basic.json
```

Each file holds the raw MCP objects the server returns: `serverInfo`, `instructions`,
`tools`, `prompts`, `resources`. Set `"silent": true` for a server that never answers.

- `basic.json`: a harmless server, used to check what the client collects.
- `silent.json`: never answers, used to check time-outs.

Deliberately malicious fixtures arrive in phase 2, one per rule.

Do not connect a real AI assistant to these servers.

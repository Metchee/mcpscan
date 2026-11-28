# mcpscan

**A security scanner for MCP (Model Context Protocol) servers.**

AI assistants trust the tool descriptions MCP servers hand them. A malicious or compromised
server can hide instructions in those descriptions, change them after you approved it, or ask
for far more access than it needs. `mcpscan` audits what a server exposes before your agent
trusts it.

> **Status:** early development (phase 0: project skeleton). Nothing is detected yet.

## What it will detect

| ID | Category | Detects |
|---|---|---|
| `MCP001` | Hidden Unicode | Tag characters, zero-width characters, bidi overrides, homoglyphs |
| `MCP002` | Tool poisoning | Instructions aimed at the model ("ignore previous", `<IMPORTANT>`, "don't tell the user") |
| `MCP003` | Tool shadowing | A tool whose description changes how *another* tool behaves |
| `MCP004` | Excessive permissions | Shell/exec/delete tools, unconstrained `path` or `command` arguments |
| `MCP005` | Leaked secrets | API keys in configuration files or descriptions |
| `MCP006` | Supply chain | Unpinned `npx`/`uvx` packages, typosquatted names |
| `MCP007` | Insecure transport | Plain HTTP, remote servers without authentication |
| `MCP008` | Rug pull | Tool definitions that changed since they were pinned |
| `MCP009` | Anomalies | Oversized descriptions, encoded payloads |

## Usage (planned)

```sh
mcpscan scan --config ~/.cursor/mcp.json       # every server in a client config
mcpscan scan --stdio "npx some-mcp-server"     # a local server (this runs it)
mcpscan scan --http https://example.com/mcp    # a remote server
mcpscan pin                                    # fingerprint tools into mcp.lock
mcpscan diff                                   # detect rug pulls against mcp.lock
mcpscan scan --config mcp.json --format sarif  # for GitHub code scanning
```

> **Warning:** scanning a server over stdio starts it, which runs its code on your machine.
> Only scan servers you are willing to run, ideally inside a container.
> See [ADR 0002](docs/adr/0002-stdio-scanning-runs-untrusted-code.md).

## Architecture

```
crates/
├── mcpscan-core/    data model, Rule trait, rule engine (pure, no I/O)
├── mcpscan-client/  MCP client: stdio + Streamable HTTP, config file discovery
├── mcpscan-report/  text, JSON and SARIF output
└── mcpscan-cli/     the `mcpscan` binary
```

Rules are pure functions from a server inventory to a list of findings. They never touch the
network or the file system, so every rule is deterministic and unit-testable.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

## Roadmap

- [x] Phase 0: workspace, CI, dependency audit
- [ ] Phase 1: MCP client and inventory
- [ ] Phase 2: rule engine, `MCP001` and `MCP005`, vulnerable fixture servers
- [ ] Phase 3: heuristic rules, confidence scores, `.mcpscan.toml`
- [ ] Phase 4: `pin` / `diff` (rug pull detection)
- [ ] Phase 5: SARIF output and CI exit codes
- [ ] Phase 6: GitHub Action
- [ ] Phase 7: release binaries, docs, demo

## License

MIT

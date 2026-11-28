# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-11-28

### Fixed

- Configured HTTP `headers` (such as `Authorization`) are now sent to remote servers; servers
  that require authentication could not be inventoried before.
- `${env:VAR}`, `${VAR}` and `${VAR:-default}` in `command`, `args`, `env`, `url` and `headers`
  are expanded before connecting, like MCP clients do. `${input:...}` values stop the
  connection with a clear error instead of being sent literally.
- ADR 0002 now describes what is implemented; container sandboxing and `cargo-fuzz` are listed
  as future work.

### Added

- `--discover`: scan every MCP configuration found on the machine and in the current directory
  (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf).
- Per-project servers of `~/.claude.json` are read, named `<project folder>/<server>`.
- End-to-end tests over Streamable HTTP against a server that requires an `Authorization` header.
- Animated demo in the README.

## [0.1.0] - 2026-11-28

First release.

### Added

- `mcpscan scan`: audits MCP servers from a client configuration file (Claude Desktop, Claude
  Code, Cursor, VS Code), a stdio command or a Streamable HTTP URL, with nine rules:
  - `MCP001` hidden Unicode (tag characters are decoded and shown), bidi controls, zero-width
    characters, homoglyph names;
  - `MCP002` tool poisoning;
  - `MCP003` cross-server tool shadowing;
  - `MCP004` command execution, lying annotations, unconstrained arguments;
  - `MCP005` leaked secrets, always redacted in reports;
  - `MCP006` supply chain: unpinned packages, typosquatting, piped installers;
  - `MCP007` plain HTTP transport;
  - `MCP008` rug pulls, against `mcp.lock`;
  - `MCP009` hiding places: Markdown image exfiltration, HTML comments, padding, encoded blobs.
- `mcpscan inventory`, `pin`, `diff` and `rules` commands.
- `--static` mode that never starts or contacts a server.
- Text, JSON and SARIF 2.1.0 output; `--fail-on` and documented exit codes.
- `.mcpscan.toml` policy: disable rules, accept reviewed findings.
- GitHub Action that uploads results to code scanning.
- Prebuilt binaries for Linux (x86_64, arm64), macOS (arm64, x86_64) and Windows (x86_64).

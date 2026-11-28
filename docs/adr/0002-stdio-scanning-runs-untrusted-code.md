# ADR 0002: Scanning over stdio runs untrusted code

**Status:** accepted

## Context

To list the tools of a stdio MCP server, the scanner has to start it. Starting a server means
executing its code with the user's privileges. A malicious server can therefore attack the
machine that scans it before any rule has a chance to run.

## Decision

- Never start a server implicitly. `--stdio` and configuration scanning say so in their help
  text and print a warning before launching anything.
- Provide a `--static` mode that only analyses configuration files (commands, package
  versions, secrets in `env`, transport) and starts nothing.
- Document running the scanner in a container, and add a `--docker` option that launches the
  server inside an isolated container with no network.
- Treat every response as hostile: bound message sizes and time-outs, and never panic on
  malformed data (covered by fuzzing).

## Consequences

- The default behaviour is explicit about risk, which matters for a security tool.
- `--static` gives a safe first pass that also works in CI without installing servers.

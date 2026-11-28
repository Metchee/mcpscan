# ADR 0002: Scanning over stdio runs untrusted code

**Status:** accepted

## Context

To list the tools of a stdio MCP server, the scanner has to start it. Starting a server means
executing its code with the user's privileges. A malicious server can therefore attack the
machine that scans it before any rule has a chance to run.

## Decision

- Starting servers is always tied to an explicit request (`--stdio`, or a configuration scan
  without `--static`) and is announced on standard error, with the list of servers, before
  anything is launched.
- Provide a `--static` mode that only analyses configuration files (commands, package
  versions, secrets in `env` and `headers`, transport) and starts nothing. The GitHub Action
  uses it by default, so CI runners never execute the servers they audit.
- Variable references (`${env:VAR}`, `${VAR}`) are expanded like MCP clients do before a server
  is started or contacted. Values only the client can provide (`${input:...}`) stop the
  connection with an explicit error instead of being sent as literal text.
- Treat every response as hostile: one overall time-out per server (30 s by default), at most
  20 pages per list, response size limits from the MCP SDK, and server processes killed when
  the scan ends. Production code cannot panic on malformed data: `unwrap`, `expect` and
  `unsafe` are rejected by workspace lints, and property tests (proptest) feed every rule random
  and adversarial text.

## Consequences

- The default behaviour is explicit about risk, which matters for a security tool.
- `--static` gives a safe first pass that also works in CI without installing servers.
- For a full scan of servers you do not trust, run `mcpscan` itself inside a disposable
  container or virtual machine (see the README).

## Future work

- A `--sandbox` option that starts each stdio server inside an isolated container instead of
  on the host.
- Coverage-guided fuzzing (`cargo-fuzz`) of configuration parsing and of the MCP client.

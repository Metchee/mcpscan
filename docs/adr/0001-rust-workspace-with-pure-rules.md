# ADR 0001: Rust workspace with pure rules

**Status:** accepted

## Context

`mcpscan` parses data from servers that may be hostile, runs in CI on every platform and is
meant to be extended with new rules over time.

## Decision

- Write it in Rust: memory safety for hostile input, a single static binary that is easy to
  ship in a GitHub Action, and the official `rmcp` SDK for the protocol.
- Split it into four crates: `core` (model and rules), `client` (network, processes and
  configuration files), `report` (output formats) and `cli` (the binary, which also reads and
  writes the policy and lock files). A fifth, unpublished crate, `fixture-server`, holds the
  test MCP server and the end-to-end tests.
- Make rules pure: a rule receives a `ServerInventory` and a read-only `Context` (the other
  servers of the scan, the lock file) and returns findings. `core` performs no I/O at all.
- Forbid `unsafe`, `unwrap` and `expect` in production code, enforced by workspace lints.

## Consequences

- Rules can be tested with plain in-memory fixtures, without starting a server.
- Adding a rule never requires touching the client or the output formats.
- A separate crate boundary makes it obvious when a change mixes I/O into rule logic.

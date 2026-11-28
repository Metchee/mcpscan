# ADR 0004: Lock file with canonical fingerprints

**Status:** accepted

## Context

A rug pull is a server changing its tool definitions after the user approved them. Detecting it
needs a record of what was approved, comparable over time, readable in code review, and stable
against changes that do not matter.

## Decision

- `mcpscan pin` writes `mcp.lock`, a JSON file meant to be committed next to the MCP
  configuration, with one entry per server and per tool, prompt, resource and instructions.
- Each entry stores the SHA-256 of the **canonical JSON** of the whole definition (object keys
  sorted, so a server reordering keys changes nothing), and the description in clear, so `diff`
  and `MCP008` can show what changed and not just that something changed.
- Servers that could not be reached are never pinned, and pinning again keeps the entries of
  servers that were not reached this time.
- The file has a `version` field; unknown versions are rejected instead of misread.

## Consequences

- `mcpscan diff` exits with code 1 on any change, which makes it a CI gate.
- Reviewers see description changes in the lock file's own diff in pull requests.
- Schema or annotation changes are detected even when the description is unchanged, and
  reported as such.

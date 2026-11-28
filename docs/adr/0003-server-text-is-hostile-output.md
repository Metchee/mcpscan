# ADR 0003: Server-supplied text is hostile output

**Status:** accepted

## Context

`mcpscan` prints tool names, descriptions and error messages that come from the servers it is
auditing, which are by assumption possibly malicious. Printed raw, that text can:

- inject ANSI escape sequences that rewrite the terminal (hide lines, fake a clean report);
- carry invisible characters, so the person reading the report does not see what the model sees;
- reach GitHub through SARIF, where it is rendered again.

## Decision

- Every server-supplied string goes through `mcpscan_report::sanitize` before it is printed:
  control characters and invisible formatting characters (zero-width, bidi, Unicode tags) are
  replaced by a visible `\u{XXXX}`. Ordinary non-ASCII text is kept.
- Descriptions are shown as bounded one-line summaries; `inventory --format json` gives the full
  text for investigation.
- SARIF messages are sanitized the same way; JSON output keeps the exact text, since it is meant
  for machines and is escaped by the JSON encoder.
- Secrets found by `MCP005` are redacted at the source (in the finding), not at display time, so
  no output format can leak them.

## Consequences

- A report can be trusted even when it describes an attack on the reader.
- Unit tests cover escape sequences, tags and bidi characters in the renderer.

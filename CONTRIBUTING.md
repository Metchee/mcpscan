# Contributing

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), and CI
rejects any that do not:

```text
<type>(<optional scope>): <description in lower case>

<optional body: what changed and why>
```

| Type | Use it for |
|---|---|
| `feat` | A new capability for users (a rule, a command, an output format) |
| `fix` | A bug fix |
| `docs` | Documentation only |
| `test` | Tests or fixtures only |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `build` | Cargo configuration, dependencies |
| `ci` | CI, release workflows, the GitHub Action's plumbing |
| `chore` | Anything else that does not touch shipped code |
| `revert` | Reverting a previous commit |

Common scopes: `core`, `rules`, `client`, `report`, `cli`, `action`. Add `!` after the type
(`feat!:`) for a breaking change.

## Adding a rule

1. Implement `Rule` in `crates/mcpscan-core/src/rules/`, with unit tests, and register it in
   `rules::all()`.
2. Add a malicious fixture in `fixtures/` and an end-to-end test in
   `crates/fixture-server/tests/scan.rs`.
3. Document it in `docs/rules/MCPxxx.md` and in the README table.

## Before opening a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

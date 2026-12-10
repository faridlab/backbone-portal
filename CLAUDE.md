## Rules

- **MUST** read and follow the target repo's own `CLAUDE.md` when working across repos — before editing in another repo, read its rules; the more local `CLAUDE.md` always wins.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- For codebase questions, first run `graphify query "<question>"` when graphify-out/graph.json exists. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).

## Enforced here

- `cargo deny check` must pass: the policy, with the reason for every ignored advisory, is [`deny.toml`](deny.toml). Run it locally with `cargo deny check` (needs `cargo install cargo-deny`). Take a fix with `cargo update -p <crate>` (add `--precise <version>` when cargo keeps the older release); ignore an advisory only with a reason, and drop an entry once the lock no longer matches it. The shared crate-release workflow runs it through `scripts/rust-gate.py` (it counts `deny_errors` against `.github/rust-gate.baseline`, held at 0).

<!-- rust-rules:start (full text: metaphora docs/handbook/rust-rules.md) -->
## Rust rules (NS01 to NS12)

Every Rust change follows NS01 to NS12 (types carry meaning, never panic on input, typed errors,
designed ownership, contained unsafe, pure core, structure, naming, reuse, dependencies, proof,
the CI gate). Full text: [`docs/handbook/rust-rules.md`](https://github.com/faridlab/metaphora/blob/main/docs/handbook/rust-rules.md)
in metaphora. Cite the code (for example `NS04`) in reviews and commits.

Enforced here: CI (`crate-release.yml`) runs backbone-framework's `scripts/rust-gate.py` against `.github/rust-gate.baseline` (fmt, clippy warnings and pedantic, non-test `unwrap`/`expect`, `schema doctor` / `undeclared`); each count may only fall.
<!-- rust-rules:end -->

# Repository Guidelines

## Project Structure & Module Organization

`janitor` is a single-crate, Linux-only Rust CLI. `src/main.rs` parses and dispatches commands defined in `src/cli.rs`; focused modules such as `acl.rs`, `audit.rs`, `snapshot.rs`, and `render.rs` contain domain logic. Unit tests live beside their code in `#[cfg(test)]` modules. End-to-end coverage is in `tests/smoke-test.sh`, with `tests/Dockerfile` providing the root-capable Debian environment. User documentation lives in `README.md` and `docs/janitor.1`; packaging automation is under `scripts/`.

## Build, Test, and Development Commands

Use Rust 1.85 or newer on Linux. Install the system `acl` tools for local ACL work and Docker for smoke tests.

```sh
cargo build                                  # debug binary
cargo run -- --help                          # run the CLI locally
cargo test --release --all-targets           # unit tests
cargo fmt --all -- --check                   # formatting gate
cargo clippy --all-targets --release -- -D warnings
cargo build --release
docker build -f tests/Dockerfile -t janitor-test .
docker run --rm janitor-test                 # end-to-end suite
scripts/package.sh assets-only               # regenerate man/completion assets
```

## Coding Style & Naming Conventions

Run `rustfmt`; `rustfmt.toml` sets edition 2021 and a 100-column limit. Follow Rust conventions: `snake_case` functions/modules, `CamelCase` types, and `SCREAMING_SNAKE_CASE` constants. Use `Path`/`PathBuf` for filesystem paths and route user-facing failures through `PmError`; do not `unwrap()` user input. Every mutation must snapshot first, honor `--dry-run`, and avoid following symlinks for ownership changes.

## Testing Guidelines

Name unit tests after the behavior or regression they verify and keep them near the implementation. New subcommands require at least one assertion in `tests/smoke-test.sh`. Run unit, lint, format, and Docker smoke checks before submitting; CI enforces these checks but has no numeric coverage threshold.

## Commit & Pull Request Guidelines

Use Conventional Commits, matching history: `feat(audit): ...`, `fix(acl): ...`, or `docs: ...`. Land work on `dev`; `main` accepts tested merges from `dev`. Keep PRs focused, explain user-visible behavior, link relevant issues, and report commands run. CLI changes must update both the README command table and `docs/janitor.1`.

## Security

Do not open public issues for vulnerabilities; use GitHub's private **Report a vulnerability** workflow.

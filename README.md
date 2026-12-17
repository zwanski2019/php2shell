# PHP2Shell

A defensive PHP source analyzer and isolated PHP behavior simulator for authorized source review and training.

## Safety model

The lab does **not** expose arbitrary command execution, a webshell, or a command parameter passed to a shell. Its `simulate` endpoint returns deterministic mock results for three fixed operations. The container binds only to host loopback, uses an internal network, runs unprivileged, drops Linux capabilities, and has a read-only root filesystem.

## Features

- Recursive `.php` source discovery without following symbolic links
- Pattern checks for dynamic evaluation, process execution, dynamic includes, deserialization, file writes/uploads, request superglobals, and common obfuscation primitives
- Conservative same-file input/process-sink correlation, explicitly marked as unproven
- JSON and Markdown reports
- Optional severity threshold exit code for CI
- Docker Compose lab lifecycle commands
- Vulnerable and safer training fixtures

## Requirements

- Rust stable toolchain and Cargo
- Docker Engine with the Compose plugin (lab only)

## Build and test

Run from this directory:

```bash
cargo fmt --check
cargo test
cargo clippy -- -D warnings
cargo build --release
```

For a repeatable local smoke test, run `./scripts/smoke-test.sh`. It checks formatting, tests, builds the release binary, and scans the included examples; it does not start Docker.

## Scan a project

```bash
cargo run -- scan examples
cargo run -- scan /path/to/authorized/php/source --output report.json
cargo run -- scan /path/to/authorized/php/source --output report.md --fail-on high
```

Exit codes: `0` success/no threshold breach, `1` operational error, `2` configured severity threshold met.

## Start the isolated lab

Run these commands from this project directory:

```bash
cargo run -- lab up
curl http://127.0.0.1:8088/index.php?mode=health
curl 'http://127.0.0.1:8088/index.php?mode=simulate&operation=hostname'
curl 'http://127.0.0.1:8088/index.php?mode=simulate&operation=php-version'
cargo run -- lab status
cargo run -- lab down
```

Only `hostname`, `php-version`, and `identity` are accepted. Unknown operations return HTTP 400. The simulator never invokes a shell.
See [docs/LAB.md](docs/LAB.md) for the security-focused lab checklist.

## Detection limitations

This is a rule-based source scanner, not a full PHP parser or interprocedural taint engine. It can produce false positives and false negatives. The same-file correlation does not prove data flow. Review findings manually; a clean scan is not proof of security.

## Project layout

- `src/lib.rs` — scanner rules and report generation
- `src/main.rs` — CLI and fixed Docker Compose lifecycle commands
- `tests/` — scanner and simulator tests
- `examples/` — deliberately vulnerable and safer PHP examples
- `rules/` — rule identifier inventory
- `lab/` — restricted Docker PHP simulator
- `docs/` — architecture and lab notes

## License

MIT

## Intended use and safety boundaries

php2shell is intended for defensive source review, secure-coding education, and isolated training. The scanner uses heuristic rules and same-file correlation; it is not a PHP parser, a proof of exploitability, or a substitute for a full static-analysis and manual-review process. The lab simulator exposes only its documented fixed operations and is not an execution environment for arbitrary commands.

Scan only source trees you own or are authorized to review. Treat reports as potentially sensitive because file paths and code excerpts may reveal implementation details. Redact them before sharing and avoid committing customer source or generated reports.

## Contributing

Please include a minimal PHP fixture, expected finding and severity, actual output, and a regression test. For lab changes, document the security boundary being preserved and test both accepted and rejected operations. Run the formatting, test, lint, and smoke-test commands listed above before opening a pull request.

## Project discovery

**Suggested GitHub topics:** php, static-analysis, secure-coding, application-security, rust, docker, security-training

For issues, include a minimal reproduction, expected versus actual behavior, relevant version information, and sanitized evidence. Please read the license before reuse or redistribution.

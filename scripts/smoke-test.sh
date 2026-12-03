#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(CDPATH= cd -- "$script_dir/.." && pwd)
cd "$project_root"

cargo fmt --check
cargo test
cargo build --release

report="$project_root/target/php2shell-smoke-report.json"
./target/release/php2shell scan examples --output "$report"
grep -q '"rule": "PHP-CMD-001"' "$report"

printf '%s\n' "PHP2Shell smoke tests passed."

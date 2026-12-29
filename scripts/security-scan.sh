#!/usr/bin/env bash
set -euo pipefail

required=(cargo cargo-audit semgrep trivy gitleaks)
missing=()
for tool in "${required[@]}"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    missing+=("$tool")
  fi
done
if ((${#missing[@]})); then
  printf 'Missing scanner(s): %s\n' "${missing[*]}" >&2
  printf 'Install the missing tools, or run the GitHub Actions security workflow.\n' >&2
  exit 2
fi

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit
semgrep scan --config auto --error .
trivy fs --scanners vuln,misconfig,license --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 .
gitleaks git --redact --exit-code 1 .

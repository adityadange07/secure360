# DevSecOps pipeline

The `Secure360 security checks` GitHub Actions workflow runs on pushes, pull requests, manual dispatch, and weekly. It grants workflows only repository read access.

## Checks

- Rust formatting, Clippy with warnings denied, and all workspace tests.
- `cargo audit` against `Cargo.lock`.
- Semgrep Community Edition with `auto` rules. `.semgrepignore` excludes the intentionally vulnerable application security lab; that lab has its own focused tests.
- Trivy filesystem scanning for high/critical fixed dependency vulnerabilities, supported IaC misconfiguration, and license findings.
- Gitleaks scanning full Git history. The workflow disables PR comments and only needs GitHub's standard token. Gitleaks organizations may also need to configure `GITLEAKS_LICENSE` as a repository secret.

The workflow uses current action lines: checkout v6, Gitleaks Action v3, and Trivy Action v0.36.0. Semgrep uses its official container and the unauthenticated Community Edition scan command.

## Local run

Install `cargo-audit`, Semgrep, Trivy, and Gitleaks, then run:

```sh
./scripts/security-scan.sh
```

The script also runs formatting, Clippy, and tests before the scanners. It exits if a required scanner is missing or a check fails. The security lab is excluded from Semgrep because its vulnerable code is an intentional training fixture; it remains included in Trivy, dependency audit, and tests.

Weekly Dependabot updates are enabled for Cargo and GitHub Actions in `.github/dependabot.yml`.

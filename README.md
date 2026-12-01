# security-kit

The security checks shared by all of the owner's repositories: one reusable GitHub Actions workflow and one local report script. Free tools only, pinned versions, read-only.

## What the scan does (`.github/workflows/scan.yml`)

| Check | Tool | Pinned version |
|---|---|---|
| Secrets in the whole git history | [gitleaks](https://github.com/gitleaks/gitleaks) (MIT), values redacted | 8.30.1, SHA-256 checked |
| Vulnerable dependencies (npm, Composer, pip, pub, Cargo, Gradle…) | [OSV-Scanner](https://github.com/google/osv-scanner) (Apache-2.0) | 2.7.1, SHA-256 checked |
| Code | [Semgrep Community Edition](https://github.com/semgrep/semgrep) (LGPL-2.1), rules `p/default`, `--metrics=off` | 1.187.0, image digest |

Semgrep skips `test/` and `tests/` folders by default (its built-in ignore list).

It writes a report (run summary + `security-report` artifact) and fails when a scanner fails or a secret is found. It uploads no SARIF, so it works the same on private repositories, where GitHub code scanning is not free. In a public repository the run summary shows counts only and the location of a secret is never written.

## Use it in a repository

`.github/workflows/security.yml`:

```yaml
name: Security
on:
  push:
    branches: [stg, main]
  pull_request:
  schedule:
    - cron: "23 4 * * 1" # Mondays; scheduled runs only happen on the default branch
  workflow_dispatch:
permissions:
  contents: read
jobs:
  scan:
    uses: ApollonASM8977/security-kit/.github/workflows/scan.yml@<full commit SHA> # <tag>
```

Optional inputs: `fail-on-secrets` (default `true`), `semgrep-config` (default `p/default`), `semgrep-exclude-rules` (rule ids, separated by spaces).

## False positives (prove it first, then write why)

A real secret is revoked and rotated, never ignored. Only a finding proven harmless is silenced, in the project itself, with its reason:

| Tool | How |
|---|---|
| gitleaks | the finding's fingerprint (`commit:file:rule:line`, from a local `gitleaks git --redact --report-path r.json`) on its own line in `.gitleaksignore` at the root, with a `#` comment line above it |
| OSV-Scanner | `osv-scanner.toml` next to the dependency file: `[[IgnoredVulns]]` (one advisory) or `[[PackageOverrides]]` (one package), with `reason` and `effectiveUntil` |
| Semgrep | `semgrep-exclude-rules` input in the caller, with a comment; or `# nosemgrep: <rule id>` on the line |

## Report in the project traces (`security_report.py`)

`python security_report.py [--only name1,name2]` reads GitHub through the signed-in `gh` CLI (it changes nothing there) and writes `docs/agent/SECURITY_REPORT.md` in each project of `~/agents-rules/projects.json` (counts only for public repositories) and, on a full run (no `--only`), the private overview `~/agents-rules/SECURITY_OVERVIEW.md`. `python security_report.py --self-test` checks that a public report never holds details.

## Self-test

`.github/workflows/self-test.yml` scans this repository, whose `selftest-fixture/` holds a fake secret, an old dependency and an unsafe call on purpose, and checks that all three are found and that the secret's location is not published.

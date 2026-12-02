# security-kit

The security checks shared by all of the owner's repositories: one reusable GitHub Actions workflow, one command to run the checks yourself (`kit.py`) and one local report script. Free tools only, pinned versions, read-only.

**Guide in French for the owner: [`docs/GUIDE-fr.md`](docs/GUIDE-fr.md).**

## Run it yourself: `kit.py` (Windows, macOS, Linux)

Python 3.9 or later, nothing to install: the scanners are downloaded on first use into `~/.security-kit/`, with the same versions as the workflow, and their SHA-256 is checked before anything runs.

| Command | What it checks |
|---|---|
| `python kit.py` (or `python kit.py <folder> --url <site>`) | detects what the folder holds and runs everything that applies |
| `python kit.py scan <folder>` | secrets in the whole git history (gitleaks, values redacted), vulnerable dependencies (OSV-Scanner), code (Semgrep, once installed), GitHub Actions hygiene (unpinned actions, missing `permissions`, `write-all`, `pull_request_target` with the PR's code, untrusted `${{ github.event… }}` in `run:`, secrets echoed); then a **Checklist 2** table of the owner's 7 "security before shipping" points: point 1 from the scanners, points 2–7 from code hints (a hole found is "to fix", a hint is "to check", never "OK": only tests prove them) |
| `python kit.py web <url> [<url> …]` | a live site: HTTPS redirect, HSTS, certificate expiry, security headers, cookies, exposed files (`.env`, `.git`…), **secrets in the site's JavaScript** (AWS, Stripe, GitHub, Slack, OpenAI, Anthropic, SendGrid, private keys, Supabase `service_role`; Google keys flagged for restriction), public source maps, robots.txt, sitemap, real 404, security.txt, favicon and phone icon, viewport, language, images without `alt`, heavy or old-format images, broken links (checked twice; `--external` for other sites), privacy and legal notice links, trackers without a consent tool, audience measurement, Lighthouse with `--lighthouse`; then a **Checklist 1** table of the owner's 19 "website ready to ship" points (OK, to fix, to check by hand, not measured) |
| `python kit.py mobile <folder>` | Android (debuggable, backups, cleartext HTTP, trusted user certificates, exported components, deep links, sensitive permissions, release signed with the debug key, R8), iOS (App Transport Security), Capacitor, signing files committed by mistake, `flutter analyze` when Flutter is installed |
| `python kit.py setup --semgrep` | installs Semgrep in its own virtual environment (`~/.security-kit/semgrep`) |
| `python kit.py --self-test` | proves that every check still finds its fixture and that only GET and HEAD are sent |

- **An HTML copy** of every report is written next to it (escaped text, no script, a CSP that loads nothing); `--open` opens it in the browser. With `--lighthouse`, Lighthouse 13 audits also answer Checklist 1 points 5, 8, 9 and 12.
- **The report is in French**, printed and written to `~/.security-kit/reports/`, outside every project, so that the details of a public repository or of a live site are never committed by mistake. `--out <file>` writes it elsewhere, `--json` prints it for scripts. In the default folder a JSON copy is kept, and the next report of the same target says what is new and what was fixed.
- **Project settings, `.security-kit.json`** at the root of a project (committed, nothing secret in it): `urls` (its live sites, public addresses only, checked by `python kit.py <folder>`), `ignore` (a finding id, or a prefix ending in `*`, mapped to the reason it is harmless: the reason is required and the report lists every ignored finding). A rule that could hide a secret is refused (a secret is revoked, never ignored), except `web.js-secret.google` for a key restricted to its site. The file comes from the repository, so its sites are re-checked as public addresses at every request, and it cannot start Lighthouse (pass `--lighthouse` yourself).
- **Exit code**: 0 nothing at or above `--fail-on` (default `haute`), 1 findings, 2 a tool failed. `--ignore <id>` (or `<prefix>*`) drops a finding proven harmless: say why where you run it.
- **`web` only reads, and only the site you name**: GET and HEAD, one request at a time, at most 400 per site, no form is ever sent. Redirects, sitemap entries and links to another host are not followed (`--external` checks links to public sites only, never the local network). A sleeping free host (Render) is given two minutes to wake up. Run it on sites you own or are allowed to test.
- Lighthouse runs from your computer, which is not a neutral machine: use it to compare, then confirm the score from CI or PageSpeed Insights.

## What the scan does (`.github/workflows/scan.yml`)

| Check | Tool | Pinned version |
|---|---|---|
| Secrets in the whole git history | [gitleaks](https://github.com/gitleaks/gitleaks) (MIT), values redacted | 8.30.1, SHA-256 checked |
| Vulnerable dependencies (npm, Composer, pip, pub, Cargo, Gradle…) | [OSV-Scanner](https://github.com/google/osv-scanner) (Apache-2.0) | 2.7.1, SHA-256 checked |
| Code | [Semgrep Community Edition](https://github.com/semgrep/semgrep) (LGPL-2.1), rules `p/default`, `--metrics=off` | 1.187.0, image digest |
| Mobile app configuration (Android, iOS, Capacitor), when the repository holds an app | `kit.py mobile` of this repository | fetched at a pinned commit, SHA-256 checked |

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

## Check live sites every week (`.github/workflows/web.yml`)

`kit.py web` from a GitHub runner, on a schedule: only for sites you own or may test. Call it from a **private** repository: there the summary and the `website-report` artifact give the details. Called from a public repository, they give counts only.

```yaml
name: Live sites
on:
  schedule:
    - cron: "17 5 * * 1" # Mondays
  workflow_dispatch:
permissions:
  contents: read
jobs:
  sites:
    uses: ApollonASM8977/security-kit/.github/workflows/web.yml@<full commit SHA> # <tag>
    with:
      urls: >-
        https://example.org
        https://www.example.net
```

Optional inputs: `lighthouse` (default `true`), `max-pages` (default `20`), `fail-on` (default `haute`: a red run, and so an e-mail, when a site has a finding at that level or the check cannot run).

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

`.github/workflows/self-test.yml` scans this repository, whose `selftest-fixture/` holds a fake secret, an old dependency and an unsafe call on purpose, and checks that all three are found and that the secret's location is not published. Its `kit` job runs `kit.py --self-test` on Ubuntu, Windows and macOS (the mobile fixtures are in `selftest-fixture/mobile/`, the web checks run against a local test site), then a real `kit.py scan` of this repository, and checks that no secret value reaches the output.

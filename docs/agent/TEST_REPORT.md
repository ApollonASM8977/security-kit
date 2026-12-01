# TEST_REPORT — security-kit

## 2026-12-01

| Test | How | Result |
|---|---|---|
| Self-test of the workflow | `self-test.yml` on GitHub: the fixtures (fake secret, lodash 4.17.20, `subprocess` with `shell=True`) must each be found by the right tool, and the public report must not name the secret's file | Run 1 green but too loose (Semgrep found the Dependabot cooldown, not the fixture: `test/` is ignored by Semgrep); fixtures moved to `selftest-fixture/`, checks made exact; runs green at `2f645f9` and `68a988d` |
| Report script | `python security_report.py --self-test` (a public report holds counts only, a private one the details) | OK |
| Pilot, suivi-projets (private) | scan on `stg` | green; 0 secret, 0 dependency after proven false positives, 16 Semgrep findings to triage |
| Pilot, CipherLab (public) | scan on `stg`, CodeQL default setup | green; 66 dependency vulnerabilities; CodeQL 4 intended "weak algorithm" alerts |
| Pilot, ivologis (public) | scan on `stg`, CodeQL default setup | 1st run red as designed (2 gitleaks findings, location not published); both proven false positives with local gitleaks 8.30.1 (SHA-256 checked) and listed in `.gitleaksignore`; 2nd run green |
| Public reports leak nothing | `grep` of the committed public reports for the fixture file, the fake value, `REDACTED` | nothing found |
| Rollout, 16 more repositories | scan on each work branch | 13 green at once; HackerPortfolio red (2 MD5 hashes of the hash challenge, proven false positives, `.gitleaksignore`, then green); TaxiApp-Users red on 9 findings = 3 real Google API keys in the 2024 history (left red until revoked); twindesk not run (Actions off) |
| Public reports hold counts only | script check on the 14 public reports: the counts-only sentence present, no `## ` section, no `file:line` | OK |

Not tested: the Monday schedule and Dependabot (they only run from a default branch); the kit on PHP, Flutter, Rust and Docker projects; Semgrep on Windows (not needed: it only runs in CI).

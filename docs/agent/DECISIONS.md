# Decisions

## D-001 — One public kit repository, called by every project (2026-12-01, owner's OK: « Oui, choix recommandés »)
- **Decision**: the shared workflow lives in this public repository; each project calls it by commit SHA.
- **Why**: GitHub docs (reusing-workflow-configurations, read 2026-12-01): a public repository can only call public reusable workflows, and a private one can only call another private one of the same owner after an access setting. The private `agents-rules` would have served 3 repositories out of 19 and not the `Fiamc-ci` organisation.
- **Rejected**: the workflow in `agents-rules` (K2); a full copy in every repository refreshed by `sync-all` (K3: 18 copies to keep equal).

## D-002 — The report is written locally, never committed by a robot (2026-12-01, same OK)
- **Decision**: `security_report.py`, run by a session, writes `SECURITY_REPORT.md` in each project and the private overview in `agents-rules`; the session commits it with its traces.
- **Why**: no write token in CI, no robot commits that leave the other computers behind, and scheduled runs only happen on the default branch anyway (GitHub docs, `schedule` event).
- **Public repositories**: counts only in the committed report and in the run summary; the location of a secret is never written. Dependency and code findings stay in the run artifact (anyone can reproduce them from the public code).

## D-003 — No SARIF upload, no code scanning in the workflow (2026-12-01)
- **Why**: code scanning, SARIF upload and secret scanning are free on public repositories only (GitHub docs "About GitHub Advanced Security" and pricing, read 2026-12-01). The kit must run the same everywhere; on public repositories CodeQL is switched on separately through GitHub's default setup.

## D-004 — Fail only on secrets (and on a broken scanner) at first (2026-12-01, same OK)
- **Why**: a secret is always urgent; vulnerable dependencies and code findings are reported without blocking until the first reports are cleaned up.

## D-005 — `v1.0.0` on the commit the projects already use (2026-12-01, owner's OK "Kit v1.0.0 sur main")
- **Decision**: `main` fast-forwarded to `stg`; annotated tag `v1.0.0` on `68a988d`, not on `main`'s head.
- **Why**: every project pins `scan.yml@68a988d`, and `git diff 68a988d stg -- .github/` is empty: the workflow they run is exactly `v1.0.0`. Dependabot reads the version of a SHA pin from the tag on that commit, so it now sees them at `v1.0.0` and will propose later tags. Tagging `main`'s head instead would have meant 19 commits (and 19 scans) to change nothing.
- **Rejected**: a GitHub Release page (not needed: Dependabot reads tags; can be added later).

# HANDOFF — security-kit

Last update: 2026-12-01.

## Where we are

- `stg` holds the kit (scan.yml, self-test.yml, security_report.py), self-test green. `main` holds only the skeleton (README, AGENTS.md): merging `stg` into `main` and tagging `v1.0.0` waits for the owner's OK.
- Pilot (owner's OK "Oui, choix recommandés", 2026-12-01): suivi-projets, CipherLab and ivologis call `scan.yml@68a988d` from their `stg`. First results are in each project's `SECURITY_REPORT.md` and in the private `~/agents-rules/SECURITY_OVERVIEW.md`.
- Repository settings switched on for the pilot: Dependabot alerts (3 repositories), CodeQL default setup (CipherLab, ivologis). Dependabot security updates stay off (they open pull requests to the branch that deploys).

## Next

1. Owner's OK on the pilot, then the other projects, one commit each on their work branch (see the proposal: Personnel projects, then fiamc-portail on `feat/licence-core` without touching `ci/security-scan`; twindesk only after its Actions decision, T-014).
2. Before any project's `dependabot.yml` reaches its default branch: merge this repository's `stg` into `main`, tag `v1.0.0`, and pin the callers to that tag's commit. Otherwise Dependabot, which follows tags (or the default branch's latest commit for an untagged pin), would move the callers to a `main` without `scan.yml`.
3. Weekly passive ZAP baseline of the live sites from the private `agents-rules`, after proving on the FIAMC demo that no form is submitted (spider form options not confirmed yet).
4. Run `security_report.py` from `sync-all` (to add once the other session has finished changing `sync-all.ps1`).

## To watch

- gitleaks is in "security patches only" mode (its author moves to Betterleaks): re-check in 2027.
- Semgrep skips `test/` and `tests/` by default.
- OSV-Scanner reads `requirements.txt` on a best-effort basis (false positive pip 9.0.3 on suivi-projets).

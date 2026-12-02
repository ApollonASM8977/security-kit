# HANDOFF — security-kit

Last update: 2026-12-02.

## Where we are

- `main` = `stg` since 2026-12-01 (owner's OK "Kit v1.0.0 sur main", fast-forward). Tag `v1.0.0` = commit `68a988d`, the one every project pins: its workflow is identical to `main`'s (the later commits only touch the local report script and the docs), so no project had to be pinned again (D-005).
- Pilot (owner's OK "Oui, choix recommandés", 2026-12-01) then rollout ("Oui, déploie partout"): all 19 repositories call `scan.yml@68a988d` from their work branch (twindesk: file present, Actions off until its T-014). Results: each project's `SECURITY_REPORT.md`, the private `~/agents-rules/SECURITY_OVERVIEW.md` and the hand-written `~/agents-rules/SECURITY_TRIAGE.md`.
- Repository settings: Dependabot alerts on all 19; CodeQL default setup on 13 public repositories (not TaxiApp-Users: Dart is not supported and its Kotlin/Swift are Flutter boilerplate); secret scanning and push protection switched on for bank.atlas.bk and AtlasMoney (the other public repositories had them). Dependabot security updates stay off (they open pull requests to the branch that deploys).
- 2026-12-02, on `stg`: `kit.py`, the owner's own command (`scan`, `web`, `mobile`, `auto`, `setup`, `--self-test`), with mobile fixtures and a `kit` job in `self-test.yml` (Ubuntu, Windows, macOS). Decision D-006. `main` and the tag are unchanged: projects still pin `68a988d` (`v1.0.0`).

## Next

1. TaxiApp-Users stays red until the owner revokes the Google API keys of its public history (see SECURITY_TRIAGE.md).
0. Increment 2 of D-006, with the owner's OK: `scan.yml` runs `kit.py mobile` (`kit.py` fetched at a pinned commit, SHA-256 checked); a reusable `web.yml`; a weekly check of the live sites from `agents-rules`; then `main` fast-forwarded and tag `v1.1.0`.
2. Next kit change: commit on `stg`, self-test green, owner's OK, fast-forward `main`, tag `v1.0.1` (or `v1.1.0`). Each project's Dependabot (once its `dependabot.yml` is on its default branch) then proposes the new pin to its work branch.
3. Weekly passive ZAP baseline of the live sites from the private `agents-rules`, after proving on the FIAMC demo that no form is submitted (spider form options not confirmed yet).
4. Not in `sync-all` on purpose (it would leave every project with uncommitted files): the master rules (0B end, 3C) ask each session to refresh its project's report and commit it with the traces.

## To watch

- gitleaks is in "security patches only" mode (its author moves to Betterleaks): re-check in 2027.
- Semgrep skips `test/` and `tests/` by default.
- OSV-Scanner reads `requirements.txt` on a best-effort basis (false positive pip 9.0.3 on suivi-projets).
- `kit.py` and `scan.yml` pin the same tool versions: update both together.
- `kit.py web` depends on a few heuristics (soft 404, exposed files): a new false positive is fixed in the code with a fixture, never silenced alone.

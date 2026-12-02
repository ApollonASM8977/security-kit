# HANDOFF — security-kit

Last update: 2026-12-02.

## Where we are

- `main` = `stg` since 2026-12-01 (owner's OK "Kit v1.0.0 sur main", fast-forward). Tag `v1.0.0` = commit `68a988d`, the one every project pins: its workflow is identical to `main`'s (the later commits only touch the local report script and the docs), so no project had to be pinned again (D-005).
- Pilot (owner's OK "Oui, choix recommandés", 2026-12-01) then rollout ("Oui, déploie partout"): all 19 repositories call `scan.yml@68a988d` from their work branch (twindesk: file present, Actions off until its T-014). Results: each project's `SECURITY_REPORT.md`, the private `~/agents-rules/SECURITY_OVERVIEW.md` and the hand-written `~/agents-rules/SECURITY_TRIAGE.md`.
- Repository settings: Dependabot alerts on all 19; CodeQL default setup on 13 public repositories (not TaxiApp-Users: Dart is not supported and its Kotlin/Swift are Flutter boilerplate); secret scanning and push protection switched on for bank.atlas.bk and AtlasMoney (the other public repositories had them). Dependabot security updates stay off (they open pull requests to the branch that deploys).
- **v1.1.0 (2026-12-02, owner's OK « oui »)**: `main` = `stg`, annotated tag `v1.1.0` on `main`'s head.
  - New since v1.0.0: `kit.py`, the owner's own command (`scan`, `web`, `mobile`, `auto`, `setup`, `--self-test`).
  - `scan.yml` also checks the configuration of mobile apps (`kit.py mobile`, fetched at `KIT_COMMIT` and SHA-256 checked).
  - New reusable `web.yml`.
  - The self-test covers all of it on Ubuntu, Windows and macOS (decision D-006).
- Pins: TaxiApp-Users, MsuGlobalBuddy and Harp_chat pin `v1.1.0` on `stg`; the other 16 still pin `68a988d` (`v1.0.0`). That is enough: the new step only reports on apps.
- Live sites: `agents-rules/.github/workflows/sites.yml` calls `web.yml@v1.1.0` every Monday on the portfolio, suivi-projets, the FIAMC demo and IVOLOGIS (private repository: full details in the run summary).

## Next

- `v1.1.1` released 2026-12-02 (owner's OK « oui »): the Next.js false positive is fixed. The three mobile projects and `sites.yml` pin it, all green.
- `v1.2.0` released 2026-12-02 (owner's OK « oui »). The three mobile projects and `sites.yml` pin it, all green.
- `v1.3.0` released 2026-12-02 (owner's OK « oui ») = `3a42500`, CI green on all 7 jobs (run 46898667283). The three mobile projects pin it.
- `agents-rules/.github/workflows/sites.yml` still pins `v1.2.0`: the council session was committing in `agents-rules` at the same time (a local commit not yet pushed, files being edited). The new pin is `web.yml@3a42500c4d3da1bbdb007852a0012f78591d3b71 # v1.3.0`, to be set once that work is pushed, so that the two are not mixed.
- Next versions chosen by the council (D-008), one at a time:
  - O5, a watch on new versions of the pinned tools;
  - O6, `scan.yml` building its report through `kit.py`;
  - O7, a crawl per language;
  - O10, store compliance, after a check at the source.

1. TaxiApp-Users stays red until the owner revokes the Google API keys of its public history (see SECURITY_TRIAGE.md).
2. Next kit change: commit on `stg`, self-test green, owner's OK, fast-forward `main`, tag `v1.0.1` (or `v1.1.0`). Each project's Dependabot (once its `dependabot.yml` is on its default branch) then proposes the new pin to its work branch.
3. Weekly site check: done with `web.yml` (GET and HEAD only). A ZAP baseline stays optional (Docker in CI), after proving on the FIAMC demo that no form is submitted.
4. Not in `sync-all` on purpose (it would leave every project with uncommitted files): the master rules (0B end, 3C) ask each session to refresh its project's report and commit it with the traces.

## To watch

- gitleaks is in "security patches only" mode (its author moves to Betterleaks): re-check in 2027.
- Semgrep skips `test/` and `tests/` by default.
- OSV-Scanner reads `requirements.txt` on a best-effort basis (false positive pip 9.0.3 on suivi-projets).
- `kit.py` and `scan.yml` pin the same tool versions: update both together.
- `kit.py web` depends on a few heuristics (soft 404, exposed files): a new false positive is fixed in the code with a fixture, never silenced alone.

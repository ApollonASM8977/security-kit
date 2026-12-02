# AGENTS.md — security-kit

**Read first.** The owner's rules for every project (mandatory checklists, synchronisation at the start and end of every session, standing rules) are in `AGENTS-master.md`, in the owner's private repository `agents-rules`, cloned at `~/agents-rules` on each of the owner's computers and loaded automatically by the global `~/.claude/CLAUDE.md`. Apply them before anything else. If they are not in your context, read `~/agents-rules/AGENTS-master.md` first; if you cannot, ask the owner before working. This file only holds what is specific to this project.

## This project

- **What it is**: the security checks shared by every repository of the owner: the reusable workflow `.github/workflows/scan.yml` (gitleaks, OSV-Scanner, Semgrep CE), the owner's own command `kit.py` (the same scanners plus live-site and mobile checks, on Windows, macOS and Linux) and the local report script `security_report.py`. See `README.md`.
- **Category**: Personnel; public repository (it must be public so that public repositories and the `Fiamc-ci` organisation can call the workflow): nothing private may be written in it, and no scan result of another project.
- **Stack**: GitHub Actions YAML, Python 3 (standard library only) and the `gh` CLI.
- **Test**: `python kit.py --self-test` and `python security_report.py --self-test`; on GitHub, `self-test.yml` (workflow self-test, then `kit.py` on Ubuntu, Windows and macOS) runs on every push and must be green.
- **Branches**: work and test on `stg`; `main` receives validated work, merged from `stg` on the owner's OK, then tagged (`vX.Y.Z`). A push deploys nothing, but every project calls the workflow by commit SHA: a change reaches a project only when its own caller is updated (Dependabot proposes it).
- **Updating a tool**: new version + SHA-256 of the release asset (the GitHub API asset digest and the release checksums file must agree) or the Docker Hub image digest; never a moving tag. Record it in `docs/agent/RESOURCES.md`.
- **Folder**: mini-PC `D:\My Project\Personnel\security-kit`; on another computer, `~/agents-rules/sync-all.cmd` clones it in the same place under that computer's root.
- **Where we are**: `docs/agent/HANDOFF.md`.
- **Rules learned on this project**:
  - Never print or keep a secret: gitleaks runs with `--redact`, its raw JSON is deleted before the artifact is uploaded, and the Dependabot/secret scanning API value of a secret is never written.
  - A public repository's report holds counts only (the location of a secret, or the list of open flaws of a live site, would help an attacker). `kit.py` writes its reports outside every repository by default for the same reason.
  - `kit.py web` only sends GET and HEAD (the self-test proves it) and is run only on the owner's sites or authorised targets.
  - A tool pinned in `kit.py` (`TOOLS`) and in `scan.yml` must have the same version: update both together.
  - `scan.yml` and `web.yml` fetch `kit.py` at `KIT_COMMIT` and check `KIT_SHA256`. After a change to `kit.py`, commit it first, then set both values in both workflows (`git show <commit>:kit.py | sha256sum`) in the next commit.
  - `web.yml` is called only from a private repository for the owner's sites (`agents-rules`, `sites.yml`); the kit's own self-test calls it on the owner's portfolio and proves that a public caller publishes counts only.
  - A secret is never ignorable through `.security-kit.json` (only `web.js-secret.google`, a key restricted to its site). Keep that rule when the settings file changes.
  - The owner's guide is in French (`docs/GUIDE-fr.md`): update it with every change a user can see.
  - Lighthouse runs with `--before=LIGHTHOUSE_DEPS_BEFORE`: move that date forward together with `LIGHTHOUSE_VERSION`, a week or more after the release, never to today.

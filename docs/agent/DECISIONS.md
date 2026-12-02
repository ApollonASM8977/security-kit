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

## D-006 — `kit.py`: one local command for code, live sites and mobile apps (2026-12-02, owner's request: improve the kit so that it can be run by hand or automatically, on any repository, website or mobile app)
- **Council**: `dev` mode, experts Blue Team, Red Team, Qualité/test. Independent audit: À RENFORCER on 4 points (undated facts, an unknown listed as able to change the verdict, gitleaks `--redact` not stated, unsupported claims); all 4 corrected, no second audit. Gate G6 (fresh cross-reviewer): 9 real bugs found and fixed, see TEST_REPORT 2026-12-02.
- **Decision**: one Python script, standard library only (`kit.py`: `scan`, `web`, `mobile`, `auto`). Tools are downloaded on demand with the same versions and SHA-256 as `scan.yml`. Reports are in French and written outside every repository by default. `self-test.yml` tests it on Ubuntu, Windows and macOS.
- **Why**:
  - the kit only ran in CI and had no live-site or mobile check;
  - the owner's PC has Python and Node but no Docker (checked 2026-12-02);
  - gitleaks and OSV-Scanner publish binaries for the three systems, with digests that agree with their checksum files, and Semgrep publishes a Windows wheel (GitHub API, release checksum files and PyPI, 2026-12-02).
- **Rejected**:
  - separate PowerShell and bash scripts: two copies to keep equal;
  - Docker all-in-one tools (MobSF, ZAP, Trivy): no Docker on the owner's PC, and Trivy was compromised in March 2026;
  - a published pip or npm package: not needed yet.
- **Confidence**: 80 % (Haute) = 8 verified / 10 cited, no cap. Both supposed facts were then verified on 2026-12-02: Semgrep 1.187.0 runs natively on Windows, and Lighthouse 13.6.0 runs through Node without Docker.
- **Remaining disagreement**: there are now two report builders, `kit.py` and the Python inside `scan.yml`. Minority view: move `scan.yml` onto `kit.py` first. Deferred to increment 2, so the workflow every project pins is not touched now.
- **Increment 2** (needs the owner's OK):
  - `scan.yml` runs `kit.py mobile`, with `kit.py` fetched at a pinned commit and its SHA-256 checked;
  - a reusable `web.yml`;
  - a weekly check of the live sites from the private `agents-rules`;
  - tag `v1.1.0`.
- **Stop conditions**:
  - the self-test is red on one system;
  - a web check sends anything other than GET or HEAD;
  - a report is written inside a repository by default.
- **Review on**: 2027-01-02. **Observed result**: (to fill in)
- **Increment 2 done** (owner's OK « oui », 2026-12-02, to the question « étape 2 … puis passe le kit sur main en version 1.1.0 »):
  - `scan.yml` runs `kit.py mobile`;
  - `web.yml` was added;
  - the self-test covers both;
  - `main` fast-forwarded to `stg` and tagged `v1.1.0`;
  - the weekly check of the live sites runs from `agents-rules`;
  - the three mobile projects now pin `v1.1.0` on their work branch;
  - the other projects stay on `v1.0.0` (no change for them: the new step only reports on apps) until Dependabot or a later bump.

## D-007 — kit 1.2.0: what the owner's checklists ask and the kit did not check (2026-12-02, owner's request: improve the tool even more, and a guide to use it)
- **Council**: `rapide` (reversible: the work stays on `stg`, released only with the owner's OK), perspectives Contradicteur, Premier principe, Exécutant; then gate G6 (fresh cross-reviewer).
- **Decision**: add what checklists 1 and 2 ask that a machine can see from outside:
  - secrets in the JavaScript sent to browsers (checklist 2, point 1);
  - a Checklist 1 table per site;
  - privacy and legal links, consent tool, audience measurement, security.txt, image weight and format, public source maps;
  - per-project settings with a required reason for each ignore;
  - the comparison with the previous run;
  - a guide in French (`docs/GUIDE-fr.md`).
- **Contradicteur**: heuristics (privacy links, consent tools) are wrong on pages built by JavaScript. Answer: the table says "À vérifier" instead of guessing, a step that did not run is never "OK", and every ignore needs a reason and stays visible in the report.
- **Premier principe**: the owner must be able to prove a release gate. One row per checklist point gives that, and what a machine cannot judge is marked as such.
- **Rejected**:
  - an HTML report: Markdown already renders on GitHub and in editors;
  - an active ZAP scan: it sends forms;
  - APK analysis: it needs Android tools that are not installed.
- **Evidence**:
  - E1 VÉRIFIÉ: checklists 1 and 2 (AGENTS-master).
  - E2 VÉRIFIÉ: these checks were missing from `kit.py` 1.1.1 (code).
  - E3 VÉRIFIÉ: the four live sites give plausible tables (runs of 2026-12-02).
  - E4 VÉRIFIÉ: the false results on the JavaScript-built portfolio, seen in the first run and fixed.
  - E5 SUPPOSÉ: the consent and analytics patterns cover the tools the owner will use.
- **Confidence**: 80 % (Haute) = 4 verified / 5 cited, no cap.
- **G6**: 9 real bugs and 5 suggestions, all handled. Among them:
  - checklist rows marked OK when a step had not run, and the antivirus note failing point 4;
  - a settings file saved with a BOM rejected;
  - the settings file could ignore secrets, start Lighthouse, or point at an address that later resolves to the local network (DNS rebinding: re-checked at every request; the connection still resolves the name again, a residual risk noted in the code);
  - a crafted script that made the JWT search quadratic (now 0.2 s for 1.8 MB);
  - "critique" false positives on library constants (private key header, `xoxo-`, `-sk-`);
  - missed consent and analytics tools;
  - the comparison mixing commands.
- **Review on**: 2027-01-02. **Observed result**: (to fill in)

## D-008 — kit 1.3.0: what the kit still missed (2026-12-02, owner's request: put the kit before the council, find what it lacks, improve it)
- **Council**: `complet`, experts Red Team, Blue Team, Qualité/test, UX. Independent audit: À RENFORCER on 3 lines:
  - proofs for 3 facts;
  - the public "counts only" rule and the owner's OK for `main` not stated;
  - unproven claims.

  All corrected; confidence recomputed to 73 % (Moyenne) = 8 verified / 11 cited, no cap. No second audit.
- **Decision**: version 1.3.0 on `stg`:
  - O1, a Checklist 2 table per project;
  - O3, Lighthouse 13 audits mapped into Checklist 1;
  - O2a, GitHub Actions hygiene rules built into the kit;
  - O4, an HTML copy of every report.
- **Rules agreed**:
  - points 2–7 of Checklist 2 are never "OK" from a hint (only tests prove them);
  - the HTML is escaped, with no script and a CSP `default-src 'none'`;
  - a Lighthouse audit that is missing is "not measured";
  - Checklist 2 exists only in local reports, outside every repository.
- **Evidence**:
  - checklist 2 had only point 1 covered (AGENTS-master and `kit.py` 1.2.0);
  - Lighthouse 13.6.0 has `target-size`, `image-alt`, `color-contrast`, `third-party-cookies`, `image-delivery-insight` and no `content-width` (npx cache, 2026-12-02);
  - 18 of 19 repositories pin their actions by SHA and declare `permissions`, twindesk being the exception (grep, 2026-12-02);
  - the pinned tools are the latest releases (GitHub API, 2026-12-02);
  - Lighthouse already runs weekly (`sites.yml` run 46858988482).
- **Deferred, each to its own version**:
  - O5, a watch on new versions of the pinned tools;
  - O6, `scan.yml` building its report through `kit.py` (the D-006 minority view);
  - O7, a crawl per language;
  - O10, store compliance (Play target API, iOS privacy manifest), to be checked at the source first.
- **Rejected**:
  - zizmor: one more binary for a risk the repositories do not have today;
  - SPF/DMARC: the owner has no domain of their own;
  - axe-core: Lighthouse covers it.
- **Minority**: the Expansionniste wanted the tool-version watch (O5) now.
- **Stop conditions**:
  - a ✅ without tool proof on points 2–7;
  - a script running in the HTML report;
  - the self-test red on one system.
- **Review on**: 2027-01-02. **Observed result**: (to fill in)

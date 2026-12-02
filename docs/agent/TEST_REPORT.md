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

## 2026-12-02 — `kit.py`

| Test | How | Result |
|---|---|---|
| Self-test | `python kit.py --self-test`: good and bad headers; a local test site (missing headers, leaky `Server`, a cookie without flags, `.env` served, broken link, broken sitemap entry, soft 404, image without `alt`, no `lang` or viewport); mobile fixtures (debuggable, backups, cleartext, user certificates, exported provider and receiver, deep link, `READ_SMS`, debug-signed release without R8, iOS `NSAllowsArbitraryLoads`, Capacitor web debugging and `server.url`, committed `key.properties`); an XML entity declaration; `--ignore`; exit codes | 55/55 on Windows after the cross-review. Each check finds its fixture; the launcher activity is not flagged; the test server recorded every method it received, and they were only GET and HEAD |
| Tool downloads on Windows | `kit.py setup --semgrep`, then `kit.py scan` | gitleaks 8.30.1 and OSV-Scanner 2.7.1 downloaded, SHA-256 matched; Semgrep 1.187.0 installed in its own virtual environment and runs natively |
| No secret value printed | `kit.py scan .` on this repository; the fake value of `selftest-fixture/settings.py` searched in the JSON and Markdown output | found 1 secret (location only), lodash, and the value appears nowhere |
| Real projects of the owner | `scan` on a PHP repository, `mobile` on two Android projects and one Flutter project without native folders, `web` on three live sites (one with `--lighthouse`) | every tool ran without error. Two false positives were found and fixed in the code: Android library modules (backup policy and release build belong to the app), and the Laravel `XSRF-TOKEN` cookie (must be readable by JavaScript). A sleeping Render host answered 503: `web` now waits up to 2 minutes. The findings are not written here (public repository): they are in the owner's private traces |
| Semgrep on `kit.py` | `semgrep --config p/default kit.py` | 1 warning (`httpsconnection-detected`), a false positive: the default SSL context verifies the certificate and host name; silenced on that line with the reason |

| Cross-review (gate G6, fresh reviewer, attacker and maintainer) | read the whole diff, ran the self-test | 9 real bugs, all fixed, each with a self-test line: the CI job used the `runner` context where GitHub does not allow it (the whole workflow would have been rejected); network errors and malformed addresses could crash a run; redirects, `Sitemap:` and sitemap entries could reach another host (LAN, cloud metadata): the client now stays on the site checked, and `--external` only reaches public addresses; on Windows a `git.exe` planted in the scanned folder would run (the kit now works from `~/.security-kit`); the crawl ignored `--max-pages` and counted links past the request cap as broken; the robots.txt check read across groups (blocking one AI crawler looked like blocking the site); commented-out Capacitor settings; HTTP check on the HTTPS port; crashes on unusual plist or manifest files. Suggestions also applied: escape sequences removed from reports, UTF-16 XML refused, a per-request deadline, `flutter analyze --no-pub`. Real projects run again after the fixes: same results, the `XSRF-TOKEN` false positive is gone |

| `self-test.yml` on GitHub | run 46853389320 on `1eeea86` | green: `kit.py` self-test and real scan on ubuntu-24.04, windows-2025 and macos-15 (tools downloaded and SHA-256 checked on each, no secret value printed); the workflow self-test still finds its 3 fixtures |

Not tested yet: `kit.py` on the owner's own Mac (macOS is covered by CI); `flutter analyze` through the kit (Flutter is not installed on this PC); Lighthouse on a site behind a login.

## 2026-12-02 — increment 2 (mobile checks in `scan.yml`, `web.yml`), v1.1.0

| Test | How | Result |
|---|---|---|
| `scan.yml` mobile step | self-test run 46855908930: the `check` job reads `counts.json` and `mobile.json` | green: the app in `selftest-fixture/mobile/` is found (`mobile.app` true, more than 10 findings, `mobile.debug-signing` present); every tool step `success`; the fixture secret is still the only secret |
| `web.yml` from a public repository | same run: `web.yml` on the owner's portfolio, with Lighthouse from the runner; the `web-check` job reads the artifact | green: the site was checked with no failed step and Lighthouse ran; the artifact holds `targets`, `counts` and `tools` only, no `findings` and no `web.md` |
| `kit.py` pinned in both workflows | `git show <commit>:kit.py \| sha256sum` compared with the file served by raw.githubusercontent.com at that commit | equal (`1688a1d0…` at `1eeea86`, then `a687390a…` at `e80bc51`) |
| `security_report.py` | `--self-test`, plus a scan line with and without the new `mobile` counts | OK: the mobile count is shown only when the scan found an app || Weekly site check, first run | `agents-rules` `sites.yml` started by hand (run 46858988482), 4 sites, with Lighthouse | green, nothing at `haute`; the details stay in the private repository. One false positive: Next.js image URLs answer 400 to HEAD and 200 to GET, so 5 images were wrongly reported as broken. Fixed on `stg` (`fced328`: a link is broken only if GET fails too), with a self-test line; the 6th image really answers 404 |
| Fix `fced328` | self-test on Windows; run 46860542671 (`d8274b3`) | green on all 7 jobs |

## 2026-12-02 — kit 1.2.0 (on `stg`, not released)

| Test | How | Result |
|---|---|---|
| Self-test | `python kit.py --self-test`. The local site gains a script with a fake AWS key and a public source map, an inline script with Google Analytics and a fake Supabase `service_role` key, a legal-notice link, a form, a 600 kB image. Plus: settings files (BOM, missing reason, rules that would hide secrets, an unknown key), library constants that look like secrets, a crafted 1.8 MB script, checklist states when steps did not run, an incomplete history file | 79/79 on Windows; the fake secrets appear nowhere in the report or the JSON; the crafted script is searched in 0.2 s |
| v1.1.1 in use | the three mobile projects' scans and `agents-rules` `sites.yml` on `v1.1.1` | all green; the 5 Next.js false positives are gone; a FIAMC demo image reported once answered 200 again a minute later: links are now checked twice |
| Owner's sites | `kit.py web` on the four live sites | checklist tables plausible (details in the owner's private triage); no secret in their JavaScript; the JavaScript-built portfolio gets "À vérifier" instead of a false OK |
| Settings file | `kit.py <folder>` with a `.security-kit.json` (one site, two ignores) | the site is checked, both ignores appear with their reason, checklist point 7 says "écarté avec raison" |
| Comparison | two runs in a row on the same site | "0 nouveau(x), 0 corrigé(s)" |
| Cross-review G6 | fresh reviewer, attacker and maintainer | 9 real bugs and 5 suggestions, all handled (see D-007) |

## 2026-12-02 — kit 1.3.0 (on `stg`, not released) and v1.2.0 in use

| Test | How | Result |
|---|---|---|
| v1.2.0 in use | the three mobile projects' scans and `sites.yml` run 46872608236 on `v1.2.0` | all green; the weekly report now holds the Checklist 1 table of the four sites |
| Self-test | `python kit.py --self-test`. Added: Checklist 2 on fixture projects (every hole found; with the protections in place, points 2–7 stay "to check"; a library without a server is "nothing to prove"; an app on Firebase must prove its rules); the GitHub Actions checks (bad and good workflows); usual safe patterns (a secret piped to a file, PR numbers and SHAs); quoted Supabase schemas; crafted 200 kB workflow and code files; the HTML report with hostile strings | 101/101 on Windows; crafted inputs read in under 2 s |
| Real projects | Checklist 2 and the workflow checks on ten of the owner's repositories | plausible states, details in the owner's private triage. One false "other server" (Java algorithms, Android code) found and fixed (server stacks now come from their dependency files) |
| HTML report | full run on a PHP repository, page served on 127.0.0.1 and looked at in a browser | readable: colours by severity, both checklists, findings with their fix; no script in the page |
| Cross-review G6 | fresh reviewer, attacker and maintainer | real bugs, all fixed with a self-test line where they can be tested: regexes slow on crafted files (now linear); the HTML could overwrite a file next to `--out` (now written in the kit's own folder only); quoted Supabase schemas; frequent false "haute" (PR numbers and SHAs, a secret piped to a file, a user id passed as a function argument); hashed-name filter skipping real source files; Checklist 2 point 1 computed before the site and app checks; BOM in `package.json`; a project file that links to itself || Lighthouse in CI | `web.yml` run 46897510856, then 46897969390 | red twice: npm could not install Lighthouse. Cause found on an empty npm cache: `@sentry/core` 11.23.0, published two minutes before the run, was not served yet (404). Not an attack (the PC's cache had 11.22.0). Fix: one retry with the real error message, and dependencies frozen to a date (`--before`, see RESOURCES) |

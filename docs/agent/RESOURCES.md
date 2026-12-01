# Resources

Every third-party tool or action used by the kit, checked on 2026-12-01.

| Name | Source | Version / pin | Licence | Why | Vetting notes |
|---|---|---|---|---|---|
| gitleaks | https://github.com/gitleaks/gitleaks | v8.30.1 (2026-03-21), `gitleaks_8.30.1_linux_x64.tar.gz` SHA-256 `551f6fc8…f2470eb` | MIT | secrets in the git history | Release asset digest (GitHub API) and `gitleaks_8.30.1_checksums.txt` agree. Binary, no install script. The project says it is feature complete, security patches only. `gitleaks-action` NOT used: no longer MIT, and needs a licence key for organisation repositories. |
| OSV-Scanner | https://github.com/google/osv-scanner | v2.7.1 (2026-11-09), `osv-scanner_linux_amd64` SHA-256 `fb7dab19…2f6ee8` | Apache-2.0 | vulnerable dependencies of every stack | Asset digest and `osv-scanner_SHA256SUMS` agree. Sends package names and versions (no code) to api.osv.dev, like `npm audit` or `pip-audit` do with their registries. Exit codes: 0 none, 1 found, 128 no dependency file (docs/output.md). The official action is not used: it uploads SARIF, refused on private repositories. |
| Semgrep Community Edition | https://github.com/semgrep/semgrep, image `semgrep/semgrep` | 1.187.0 (2026-11-24), digest `sha256:0c8dfa7a…f4b3e062` | engine LGPL-2.1; registry rules: Semgrep Rules License v1.0 (internal use allowed) | code analysis | Run with `--metrics=off` (no data sent), as the runner's own user, source mounted read-only. |
| actions/checkout | https://github.com/actions/checkout | v7.0.1, commit `3d3c42e5aac5ba805825da76410c181273ba90b1` | MIT | checkout | GitHub official; tag resolves to this commit (API); `persist-credentials: false`. |
| actions/upload-artifact | https://github.com/actions/upload-artifact | v7.0.2, commit `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | MIT | report artifact | GitHub official; tag resolves to this commit (API). |
| actions/download-artifact | https://github.com/actions/download-artifact | v8.0.2, commit `9000827ccba6bdab643e8b6fd33ac0654aef8333` | MIT | self-test only | GitHub official; tag resolves to this commit (API). |

Not used on purpose: Trivy and its actions (supply-chain compromise of 2026-03-19/23, GHSA-69fq-xp46-6x23; OSV-Scanner and gitleaks cover what the kit needs), CodeQL in this workflow (free on public repositories only; switched on there through GitHub's default setup instead).

#!/usr/bin/env python3
"""Security report of the owner's projects (master rules, section 3C).

Reads GitHub with the gh CLI already signed in on this computer and changes nothing on GitHub. For each project of
~/agents-rules/projects.json it collects the last run of the shared scan (security.yml), the open Dependabot,
code scanning and secret scanning alerts, then writes:
  - <project>/docs/agent/SECURITY_REPORT.md (docs/audit/ when the project keeps its traces there). A PUBLIC
    repository gets counts only: the list of open flaws of a live site is never published.
  - ~/agents-rules/SECURITY_OVERVIEW.md with every detail (private repository).
Committing these files is left to the session (master section 0B).

Usage: python security_report.py [--only name1,name2] [--self-test]
"""
import argparse
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile

RULES = pathlib.Path.home() / "agents-rules"
SEVERITIES = ["critical", "high", "medium", "low", "warning", "note", "error", "unknown"]


def gh(*args):
    r = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8")
    return r.returncode, r.stdout


def alerts(repo, kind):
    """Open alerts of one kind, or None when the feature is off or not available for this repository."""
    code, out = gh("api", "--paginate", "--slurp", f"repos/{repo}/{kind}/alerts?state=open&per_page=100")
    if code:
        return None
    return [a for page in json.loads(out) for a in page]


def last_scan(repo, branch):
    """Report of the latest run of security.yml, on the work branch first."""
    for extra in (["-b", branch], []):
        code, out = gh("run", "list", "-R", repo, "--workflow", "security.yml", "-L", "1", *extra,
                       "--json", "databaseId,conclusion,status,createdAt,headBranch,url")
        runs = json.loads(out) if code == 0 and out.strip() else []
        if runs:
            break
    if not runs:
        return None
    run = runs[0]
    with tempfile.TemporaryDirectory() as d:
        code, _ = gh("run", "download", str(run["databaseId"]), "-R", repo, "-n", "security-report", "-D", d)
        folder = pathlib.Path(d)
        if code == 0 and (folder / "counts.json").exists():
            run["counts"] = json.loads((folder / "counts.json").read_text(encoding="utf-8"))
            run["report"] = (folder / "report.md").read_text(encoding="utf-8")
    return run


def severity_of(kind, a):
    if kind == "dependabot":
        return a.get("security_advisory", {}).get("severity") or "unknown"
    if kind == "code-scanning":
        rule = a.get("rule", {})
        return rule.get("security_severity_level") or rule.get("severity") or "unknown"
    return "high"  # every exposed secret is urgent


def detail_of(kind, a):
    """One line per alert. Never the secret itself (the secret scanning API returns it)."""
    if kind == "dependabot":
        dep = a.get("dependency", {})
        fixed = (a.get("security_vulnerability", {}).get("first_patched_version") or {}).get("identifier") or "-"
        return f"{dep.get('package', {}).get('name')} ({dep.get('manifest_path')}), corrigé en {fixed} : {a.get('html_url')}"
    if kind == "code-scanning":
        loc = a.get("most_recent_instance", {}).get("location", {})
        return f"{a.get('rule', {}).get('id')} ({loc.get('path')}:{loc.get('start_line')}) : {a.get('html_url')}"
    return f"{a.get('secret_type_display_name')} : {a.get('html_url')}"


def collect(p):
    repo = p["repo"]
    code, out = gh("api", f"repos/{repo}", "--jq", ".private")
    info = {"name": p["name"], "repo": repo, "private": out.strip() == "true" if code == 0 else False,
            "scan": last_scan(repo, p["work"]), "alerts": {}}
    for kind in ("dependabot", "code-scanning", "secret-scanning"):
        found = alerts(repo, kind)
        info["alerts"][kind] = None if found is None else [{"severity": severity_of(kind, a), "detail": detail_of(kind, a)} for a in found]
    return info


def spread(items):
    counts = {}
    for i in items:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    order = sorted(counts, key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else len(SEVERITIES))
    return ", ".join(f"{s} {counts[s]}" for s in order)


def scan_line(scan):
    if not scan:
        return "aucun passage (security.yml pas encore installé ou jamais lancé)"
    c = scan.get("counts")
    when = scan["createdAt"][:10]
    if not c:
        return f"{scan['conclusion'] or scan['status']} le {when}, rapport indisponible (expiré ?) : {scan['url']}"

    def n(v, unit):
        return "ERREUR" if v is None else f"{v} {unit}"

    deps = None if c["dependencies"] is None else c["dependencies"]["total"]
    code = None if c["code"] is None else c["code"]["total"]
    mob = c.get("mobile", {})  # absent before kit v1.1.0
    mobile = "" if mob == {} or (mob and not mob.get("app")) else f", {n(None if mob is None else mob['total'], 'constat(s) mobile(s)')}"
    return (f"{n(c['secrets'], 'secret(s)')}, {n(deps, 'dépendance(s) vulnérable(s)')}, {n(code, 'constat(s) de code')}{mobile} "
            f"({scan['conclusion'] or scan['status']}, `{c['ref']}` `{c['sha'][:7]}`, le {when}) : {scan['url']}")


ALERT_NAMES = {"dependabot": "Alertes Dependabot", "code-scanning": "Alertes CodeQL (code scanning)",
               "secret-scanning": "Alertes secret scanning de GitHub"}


def alert_line(items):
    if items is None:
        return "non activé (ou payant pour ce dépôt privé)"
    return f"{len(items)} ouverte(s)" + (f" : {spread(items)}" if items else "")


def render_project(info, details):
    """details=False for a public repository: counts only."""
    lines = ["# Rapport de sécurité", "",
             f"Généré le {datetime.date.today().isoformat()} par `security-kit/security_report.py` depuis GitHub "
             f"(`{info['repo']}`). Ne pas modifier à la main : relancer le script.", "",
             "| Contrôle | État |", "|---|---|",
             f"| Scan commun (gitleaks, OSV-Scanner, Semgrep) | {scan_line(info['scan'])} |"]
    lines += [f"| {ALERT_NAMES[k]} | {alert_line(v)} |" for k, v in info["alerts"].items()]
    if not details:
        lines += ["", "Dépôt public : ce fichier ne donne que des compteurs. Le détail est dans l'aperçu privé du "
                  "propriétaire (`agents-rules/SECURITY_OVERVIEW.md`) et dans l'onglet Security de GitHub."]
        return "\n".join(lines) + "\n"
    scan = info["scan"] or {}
    if scan.get("report"):
        body = scan["report"].split("\n")[1:]  # without its title
        while body and not body[0].strip():
            body.pop(0)
        lines += ["", "## Dernier scan commun", ""] + [("#" + l if l.startswith("#") else l) for l in body]
    for k, items in info["alerts"].items():
        if items:
            lines += ["", f"## {ALERT_NAMES[k]}", ""] + [f"- {i['severity']} : {i['detail']}" for i in items]
    return "\n".join(lines) + "\n"


def render_overview(infos, total=None):
    lines = ["# Aperçu sécurité des projets (privé)", "",
             f"Généré le {datetime.date.today().isoformat()} par `security-kit/security_report.py`, "
             f"{len(infos)} projet(s) lu(s) sur {total or len(infos)}. "
             "Contient le détail des failles ouvertes : ne jamais le copier dans un dépôt public.", "",
             "| Projet | Visibilité | Scan commun | Dependabot | CodeQL | Secret scanning |", "|---|---|---|---|---|---|"]
    for i in infos:
        a = i["alerts"]
        lines.append(f"| {i['name']} | {'privé' if i['private'] else 'public'} | {scan_line(i['scan'])} | "
                     f"{alert_line(a['dependabot'])} | {alert_line(a['code-scanning'])} | {alert_line(a['secret-scanning'])} |")
    for i in infos:
        lines += ["", "---", "", render_project(i, True).replace("# Rapport de sécurité", f"## {i['name']}", 1).replace("\n## ", "\n### ")]
    return "\n".join(lines) + "\n"


def report_path(project_dir):
    for sub in ("docs/agent", "docs/audit"):
        if (project_dir / sub).is_dir():
            return project_dir / sub / "SECURITY_REPORT.md"
    return project_dir / "docs/agent/SECURITY_REPORT.md"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")  # UTF-8 without BOM (master rule 0C.8)
    print(f"written: {path}")


def self_test():
    secret_marker, dep_marker = "SECRET-LOCATION-MARKER", "DEPENDENCY-DETAIL-MARKER"
    info = {"name": "demo", "repo": "o/demo", "private": False,
            "scan": {"createdAt": "2026-12-01T00:00:00Z", "conclusion": "failure", "status": "completed", "url": "u",
                     "counts": {"secrets": 1, "dependencies": {"total": 2}, "code": {"total": 0}, "ref": "stg", "sha": "abcdef0"},
                     "report": f"# Rapport\n\n| x | {secret_marker} |\n"},
            "alerts": {"dependabot": [{"severity": "high", "detail": dep_marker}], "code-scanning": None, "secret-scanning": []}}
    public = render_project(info, details=False)
    assert secret_marker not in public and dep_marker not in public, "a public report must hold counts only"
    assert "1 secret(s)" in public and "2 dépendance(s)" in public and "high 1" in public and "non activé" in public
    private = render_project(info, details=True)
    assert secret_marker in private and dep_marker in private, "a private report must hold the details"
    assert secret_marker in render_overview([info])
    print("self-test OK")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", help="comma-separated project names from projects.json")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    root = pathlib.Path((RULES / "local-root.txt").read_text(encoding="utf-8").strip())
    projects = json.loads((RULES / "projects.json").read_text(encoding="utf-8"))
    total = len(projects)
    if args.only:
        wanted = {n.strip() for n in args.only.split(",")}
        projects = [p for p in projects if p["name"] in wanted]
        if not projects:
            sys.exit(f"no project named {args.only} in projects.json")
    infos = []
    for p in projects:
        print(f"reading: {p['repo']}")
        info = collect(p)
        infos.append(info)
        folder = pathlib.Path(p["path"]).expanduser() if p["path"].startswith("~") else root / p["path"]
        # Only a project that calls the shared scan gets a report file (security-kit itself is tested by its self-test).
        if (folder / ".github/workflows/security.yml").is_file():
            write(report_path(folder), render_project(info, details=info["private"]))
    # The overview lists every project: a partial run (--only) must not overwrite it with a subset.
    if not args.only:
        write(RULES / "SECURITY_OVERVIEW.md", render_overview(infos, total))


if __name__ == "__main__":
    main()

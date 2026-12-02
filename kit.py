#!/usr/bin/env python3
"""security-kit: one command to check a project, a live website or a mobile app. Python 3.9+, standard library only.

  python kit.py [PATH] [--url URL]   auto: detect what PATH holds and run every check that applies (default: here)
  python kit.py scan [PATH]          secrets in the whole git history (gitleaks), vulnerable dependencies (OSV-Scanner),
                                     code (Semgrep, when installed)
  python kit.py web URL [URL ...]    passive checks of a live site you own: GET and HEAD only, no form is ever sent
  python kit.py mobile [PATH]        Android, iOS, Flutter and Capacitor configuration
  python kit.py setup [--semgrep]    download the pinned tools (SHA-256 checked) into ~/.security-kit
  python kit.py --self-test          prove that the checks still find what they must

Options: --out FILE (report path), --json (machine output on stdout), --fail-on LEVEL (default haute),
--ignore ID (a finding proven harmless; say why where you run it), --lighthouse, --external, --max-pages N.
The report is in French. By default it is written outside the project, in ~/.security-kit/reports, so that the
details of a public repository or of a live site are never committed by mistake. Secret values are never printed.
Exit code: 0 = nothing at or above --fail-on, 1 = findings, 2 = a tool failed.
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import html.parser
import http.client
import http.server
import io
import ipaddress
import json
import os
import pathlib
import platform
import plistlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
import zipfile

VERSION = "1.3.0"
HERE = pathlib.Path(__file__).resolve().parent
HOME = pathlib.Path(os.environ.get("SECURITY_KIT_HOME") or pathlib.Path.home() / ".security-kit").resolve()
UA = f"security-kit/{VERSION} (+https://github.com/ApollonASM8977/security-kit)"
WINDOWS = sys.platform == "win32"
LEVELS = ["critique", "haute", "moyenne", "basse", "info"]
SKIP_DIRS = {".git", "node_modules", "build", ".dart_tool", ".gradle", "Pods", "vendor", "dist", ".venv", "venv",
             "__pycache__", ".idea", "DerivedData", ".next", ".svelte-kit", "coverage", "graphify-out", ".symlinks"}

# Same versions and SHA-256 as .github/workflows/scan.yml (GitHub API asset digests, checked 2026-12-02).
# To update: new version + digests of every asset below, recorded in docs/agent/RESOURCES.md.
TOOLS = {
    "gitleaks": {
        "version": "8.30.1",
        "url": "https://github.com/gitleaks/gitleaks/releases/download/v{v}/{asset}",
        "assets": {
            ("windows", "amd64"): ("gitleaks_8.30.1_windows_x64.zip", "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"),
            ("windows", "arm64"): ("gitleaks_8.30.1_windows_arm64.zip", "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f"),
            ("darwin", "arm64"): ("gitleaks_8.30.1_darwin_arm64.tar.gz", "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"),
            ("darwin", "amd64"): ("gitleaks_8.30.1_darwin_x64.tar.gz", "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"),
            ("linux", "amd64"): ("gitleaks_8.30.1_linux_x64.tar.gz", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
            ("linux", "arm64"): ("gitleaks_8.30.1_linux_arm64.tar.gz", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"),
        },
    },
    "osv-scanner": {
        "version": "2.7.1",
        "url": "https://github.com/google/osv-scanner/releases/download/v{v}/{asset}",
        "assets": {
            ("windows", "amd64"): ("osv-scanner_windows_amd64.exe", "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800"),
            ("windows", "arm64"): ("osv-scanner_windows_arm64.exe", "5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7"),
            ("darwin", "arm64"): ("osv-scanner_darwin_arm64", "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3"),
            ("darwin", "amd64"): ("osv-scanner_darwin_amd64", "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b"),
            ("linux", "amd64"): ("osv-scanner_linux_amd64", "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"),
            ("linux", "arm64"): ("osv-scanner_linux_arm64", "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81"),
        },
    },
}
SEMGREP_VERSION = "1.187.0"
LIGHTHOUSE_VERSION = "13.6.0"  # npm, Apache-2.0, released 2026-10-27
# Its dependencies are resolved as they were on this day: a version published since (even a malicious one, even one npm
# does not serve yet) is never installed. Move it forward with LIGHTHOUSE_VERSION, a week or more after the release.
LIGHTHOUSE_DEPS_BEFORE = "2026-11-25"


# ---------------------------------------------------------------------------------------------------------- report

@dataclasses.dataclass
class Finding:
    area: str
    id: str  # stable id, used by --ignore
    sev: str  # critique, haute, moyenne, basse, info
    title: str
    where: str = ""
    fix: str = ""


class Report:
    def __init__(self, ignore=None):
        self.findings: list[Finding] = []
        self.passed: list[str] = []
        self.tools: dict[str, str] = {}
        self.errors: list[str] = []
        self.targets: list[str] = []
        # id (or prefix ending in *) -> reason; a finding proven harmless is dropped, never silently: the report lists it.
        self.ignore: dict[str, str] = dict(ignore or {})
        self.ignored: dict[str, int] = {}
        self.checklists: list[tuple[str, list[tuple[str, str, str]]]] = []  # (title, [(point, état, détail)])
        self.since: dict | None = None  # comparison with the previous report of the same target

    def _rule(self, id_):
        return next((i for i in self.ignore if id_ == i or (i.endswith("*") and id_.startswith(i[:-1]))), None)

    def add(self, area, id_, sev, title, where="", fix=""):
        rule = self._rule(id_)
        if rule:
            self.ignored[rule] = self.ignored.get(rule, 0) + 1
            return
        self.findings.append(Finding(area, id_, sev, title, where, fix))

    def ok(self, text):
        self.passed.append(text)

    def tool_error(self, name, err):
        self.tools[name] = f"ERREUR : {err}"
        self.errors.append(name)

    def ids(self):
        return {f.id for f in self.findings}

    def counts(self):
        return {lvl: sum(f.sev == lvl for f in self.findings) for lvl in LEVELS}

    def exit_code(self, fail_on):
        if self.errors:
            return 2
        if fail_on == "never":
            return 0
        limit = LEVELS.index(fail_on)
        return 1 if any(LEVELS.index(f.sev) <= limit for f in self.findings) else 0

    def to_json(self):
        return {"kit": VERSION, "date": now(), "targets": self.targets, "tools": self.tools, "counts": self.counts(),
                "ignored": {k: {"reason": v, "count": self.ignored.get(k, 0)} for k, v in self.ignore.items()},
                "findings": [dataclasses.asdict(f) for f in self.sorted()], "passed": self.passed,
                "checklists": [{"title": t, "rows": [{"point": p, "state": s, "detail": d} for p, s, d in rows]} for t, rows in self.checklists],
                "since_last": self.since}

    def sorted(self):
        return sorted(self.findings, key=lambda f: (LEVELS.index(f.sev), f.area, f.id, f.where))

    def markdown(self):
        c = self.counts()
        out = ["# Rapport security-kit", "",
               f"Cible : {', '.join(f'`{t}`' for t in self.targets)} — le {now()} — security-kit {VERSION}.", "",
               "| Gravité | Nombre |", "|---|---|"] + [f"| {lvl} | {c[lvl]} |" for lvl in LEVELS]
        if self.ignored:
            out.append(f"| ignorés (avec leur raison, voir plus bas) | {sum(self.ignored.values())} |")
        if self.since:
            s = self.since
            out += ["", f"## Depuis le dernier rapport ({s['date']})", "",
                    f"**{len(s['new'])} nouveau(x)**, **{len(s['fixed'])} corrigé(s)**."]
            out += [f"- nouveau : {cell(x, 200)}" for x in s["new"][:15]] + [f"- corrigé : {cell(x, 200)}" for x in s["fixed"][:15]]
        out += ["", "## Outils", "", "| Outil | État |", "|---|---|"] + [f"| {k} | {v} |" for k, v in self.tools.items()]
        for title, rows in self.checklists:
            out += ["", f"## {title}", "", "| Point | État | Détail |", "|---|---|---|"]
            out += [f"| {cell(p, 90)} | {s} | {cell(d, 220)} |" for p, s, d in rows]
        if self.findings:
            out += ["", "## Constats, du plus grave au moins grave", "", "| Gravité | Domaine | Contrôle | Où | Que faire |", "|---|---|---|---|---|"]
            out += [f"| {f.sev} | {f.area} | {cell(f.title)} (`{cell(f.id, 80)}`) | {cell(f.where) or '-'} | {cell(f.fix, 220) or '-'} |"
                    for f in self.sorted()]
        if self.ignore:
            out += ["", "## Ignorés (prouvés sans danger)", "", "| Contrôle | Raison | Constats écartés |", "|---|---|---|"]
            out += [f"| `{cell(k, 80)}` | {cell(v, 200)} | {self.ignored.get(k, 0)} |" for k, v in self.ignore.items()]
        if self.passed:
            out += ["", "## Contrôles réussis", ""] + [f"- {cell(p, 300)}" for p in self.passed]
        return "\n".join(out) + "\n"


HTML_CSS = """
:root{--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--card:#f6f8fa}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;--card:#151b23}}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:auto;padding:24px 16px 64px}h1{margin:0 0 4px;font-size:26px}h2{margin:32px 0 8px;font-size:19px}
.meta{color:var(--muted);margin:0 0 16px;word-break:break-all}
.counts{display:flex;flex-wrap:wrap;gap:8px}.count{flex:1 1 110px;border-radius:10px;padding:10px 14px;color:#fff}
.count b{display:block;font-size:26px}.critique{background:#7f1d1d}.haute{background:#c62828}.moyenne{background:#d9480f}
.basse{background:#946200}.info{background:#1f5fbf}
table{width:100%;border-collapse:collapse;margin:6px 0}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{background:var(--card);font-weight:600}td{overflow-wrap:anywhere}
.sev{display:inline-block;border-radius:999px;padding:1px 9px;color:#fff;font-size:12px;white-space:nowrap}
.ok{color:#1a7f37;font-weight:600}.bad{color:#cf222e;font-weight:600}.ask{color:#9a6700;font-weight:600}.na{color:var(--muted)}
td.ok,td.bad,td.ask,td.na{white-space:nowrap}
code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace;background:var(--card);padding:1px 4px;border-radius:4px}
details{margin-top:24px}summary{cursor:pointer;font-weight:600}
"""


def html_report(r):
    """The same data as the Markdown, for a browser: every text escaped, no script, a CSP that forbids loading anything."""
    e = lambda x: html.escape(str(x), quote=True)  # noqa: E731
    css_state = lambda s: "ok" if s.startswith("✅") else "bad" if s.startswith("⚠") else "ask" if s.startswith("❔") else "na"  # noqa: E731
    c = r.counts()
    out = ["<!doctype html><html lang='fr'><head><meta charset='utf-8'>",
           "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           "<meta name='viewport' content='width=device-width, initial-scale=1'><meta name='referrer' content='no-referrer'>",
           f"<title>Rapport security-kit</title><style>{HTML_CSS}</style></head><body><main>",
           "<h1>Rapport security-kit</h1>",
           f"<p class='meta'>{e(', '.join(r.targets))} — le {e(now())} — security-kit {e(VERSION)}</p>",
           "<div class='counts'>" + "".join(f"<div class='count {lvl}'><b>{c[lvl]}</b>{lvl}</div>" for lvl in LEVELS) + "</div>"]
    if r.since:
        s = r.since
        out.append(f"<h2>Depuis le dernier rapport ({e(s['date'])})</h2><p><b>{len(s['new'])} nouveau(x)</b>, <b>{len(s['fixed'])} corrigé(s)</b>.</p><ul>")
        out += [f"<li>nouveau : {e(x)}</li>" for x in s["new"][:15]] + [f"<li>corrigé : {e(x)}</li>" for x in s["fixed"][:15]]
        out.append("</ul>")
    for title, rows in r.checklists:
        out.append(f"<h2>{e(title)}</h2><table><tr><th>Point</th><th>État</th><th>Détail</th></tr>")
        out += [f"<tr><td>{e(pt)}</td><td class='{css_state(st)}'>{e(st)}</td><td>{e(d)}</td></tr>" for pt, st, d in rows]
        out.append("</table>")
    if r.findings:
        out.append("<h2>Constats, du plus grave au moins grave</h2><table><tr><th>Gravité</th><th>Contrôle</th><th>Où</th><th>Que faire</th></tr>")
        out += [f"<tr><td><span class='sev {e(f.sev)}'>{e(f.sev)}</span></td><td>{e(f.title)}<br><code>{e(f.id)}</code></td>"
                f"<td>{e(f.where) or '-'}</td><td>{e(f.fix) or '-'}</td></tr>" for f in r.sorted()]
        out.append("</table>")
    if r.ignore:
        out.append("<h2>Ignorés (prouvés sans danger)</h2><table><tr><th>Contrôle</th><th>Raison</th><th>Écartés</th></tr>")
        out += [f"<tr><td><code>{e(k)}</code></td><td>{e(v)}</td><td>{r.ignored.get(k, 0)}</td></tr>" for k, v in r.ignore.items()]
        out.append("</table>")
    out.append("<h2>Outils</h2><table>" + "".join(f"<tr><td>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in r.tools.items()) + "</table>")
    if r.passed:
        out.append(f"<details><summary>{len(r.passed)} contrôle(s) réussi(s)</summary><ul>" + "".join(f"<li>{e(x)}</li>" for x in r.passed) + "</ul></details>")
    out.append("</main></body></html>")
    return "\n".join(out) + "\n"


def compare(previous, rep):
    """New and fixed findings since the previous JSON report of the same target (key: control id and place)."""
    key = lambda f: f"{f.get('id')} — {f.get('where')}"  # noqa: E731
    before = {key(f) for f in previous.get("findings", []) if isinstance(f, dict)}
    now_ = {key(dataclasses.asdict(f)) for f in rep.findings}
    return {"date": previous.get("date", "?"), "new": sorted(now_ - before), "fixed": sorted(before - now_)}


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M")


def cell(text, size=160):
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(text))  # no terminal escape sequence from a page or a header
    return " ".join(text.split()).replace("|", "\\|")[:size]


# ----------------------------------------------------------------------------------------------------------- tools

def run(cmd, cwd=None, timeout=1800, env=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, env=env)


def last_line(text):
    lines = [x for x in (text or "").strip().splitlines() if x.strip()]
    return lines[-1][:300] if lines else "sans message"


def plat():
    os_name = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux")
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
    return os_name, arch


def download(url, sha256):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=180) as r:  # nosemgrep: dynamic-urllib-use-detected (pinned https URL)
        data = r.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise RuntimeError(f"SHA-256 inattendu pour {url} : fichier rejeté, rien n'a été exécuté")
    return data


def tool(name):
    """Path of a pinned tool, downloaded and checked on first use."""
    spec = TOOLS[name]
    key = plat()
    if key not in spec["assets"]:
        raise RuntimeError(f"pas de version de {name} pour {key[0]} {key[1]}")
    asset, sha = spec["assets"][key]
    exe = name + (".exe" if key[0] == "windows" else "")
    dest = HOME / "bin" / f"{name}-{spec['version']}" / exe
    if dest.exists():
        return dest
    data = download(spec["url"].format(v=spec["version"], asset=asset), sha)
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            blob = z.read(exe)  # only that member: no path from the archive is ever written
    elif asset.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            blob = t.extractfile(exe).read()
    else:
        blob = data
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.parent / (exe + ".part")
    part.write_bytes(blob)
    part.chmod(0o755)
    part.replace(dest)
    return dest


def semgrep_cmd():
    found = shutil.which("semgrep")
    if found:
        return found
    venv = HOME / "semgrep" / ("Scripts/semgrep.exe" if WINDOWS else "bin/semgrep")
    return str(venv) if venv.exists() else None


def setup(with_semgrep):
    for name in TOOLS:
        print(f"{name} {TOOLS[name]['version']} : {tool(name)}")
    if with_semgrep:
        venv = HOME / "semgrep"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        py = venv / ("Scripts/python.exe" if WINDOWS else "bin/python")
        # shortcut: only semgrep itself is pinned, pip resolves its dependencies; pin them all if this venv ever runs in CI.
        subprocess.run([str(py), "-m", "pip", "install", "--disable-pip-version-check", "--only-binary", ":all:",
                        f"semgrep=={SEMGREP_VERSION}"], check=True)
        print(f"semgrep {SEMGREP_VERSION} : {semgrep_cmd()}")


# ------------------------------------------------------------------------------------------------------------ scan

def rel(path, root):
    try:
        return pathlib.Path(path).resolve().relative_to(pathlib.Path(root).resolve()).as_posix()
    except (ValueError, OSError, RuntimeError):
        return str(path)


def is_git(root):
    try:
        return run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"], timeout=30).stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def cvss_level(score):
    try:
        x = float(score)
    except (TypeError, ValueError):
        return None
    return "critique" if x >= 9 else "haute" if x >= 7 else "moyenne" if x >= 4 else "basse"


def scan(root: pathlib.Path, rep: Report):
    git = is_git(root)
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp)
        # Secrets. --redact: a secret's value never reaches the report, the terminal or the JSON.
        try:
            exe = tool("gitleaks")
            mode = "git" if git else "dir"
            r = run([str(exe), mode, "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json",
                     "--report-path", str(out / "gitleaks.json"), str(root)])
            if r.returncode:
                raise RuntimeError(last_line(r.stderr))
            leaks = json.loads((out / "gitleaks.json").read_text(encoding="utf-8") or "[]")
            rep.tools["gitleaks"] = f"{TOOLS['gitleaks']['version']}, " + ("tout l'historique git" if git else "fichiers (pas un dépôt git)")
            for l in leaks:
                where = f"{l.get('File')}:{l.get('StartLine')}" + (f", commit {str(l.get('Commit'))[:7]}" if l.get("Commit") else "")
                rep.add("secrets", f"secret.{l.get('RuleID')}", "critique", f"Secret possible ({l.get('RuleID')})", where,
                        "Révoquer et remplacer le secret, puis le retirer de l'historique. Faux positif prouvé : "
                        "sa ligne dans .gitleaksignore, avec la raison au-dessus.")
            if not leaks:
                rep.ok("Secrets : aucun trouvé par gitleaks" + (" dans tout l'historique" if git else ""))
        except Exception as e:  # noqa: BLE001 - every failure is reported, never hidden
            rep.tool_error("gitleaks", e)
        # Dependencies.
        try:
            exe = tool("osv-scanner")
            r = run([str(exe), "scan", "source", "--recursive", "--format", "json", "--output-file", str(out / "osv.json"), str(root)])
            if r.returncode not in (0, 1, 128):  # 0 none, 1 found, 128 no dependency file
                raise RuntimeError(last_line(r.stderr))
            rep.tools["osv-scanner"] = TOOLS["osv-scanner"]["version"] + (", aucun fichier de dépendances" if r.returncode == 128 else "")
            p = out / "osv.json"
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() and p.stat().st_size else {}
            n = osv_findings(data, root, rep)
            if not n:
                rep.ok("Dépendances : aucune vulnérabilité connue (OSV)")
        except Exception as e:  # noqa: BLE001
            rep.tool_error("osv-scanner", e)
    # Code.
    sg = semgrep_cmd()
    if not sg:
        rep.tools["semgrep"] = "non installé : `python kit.py setup --semgrep` pour l'ajouter"
        return
    with tempfile.TemporaryDirectory() as tmp:
        try:
            outp = pathlib.Path(tmp) / "semgrep.json"
            env = {**os.environ, "PYTHONUTF8": "1"}
            r = run([sg, "scan", "--metrics=off", "--config", "p/default", "--json", "--output", str(outp), "--quiet", str(root)], env=env)
            if r.returncode not in (0, 1) or not outp.exists():
                raise RuntimeError(last_line(r.stderr))
            res = json.loads(outp.read_text(encoding="utf-8")).get("results", [])
            rep.tools["semgrep"] = f"{SEMGREP_VERSION}, règles p/default"
            sev = {"ERROR": "haute", "WARNING": "moyenne", "INFO": "basse"}
            for x in res:
                rule = str(x.get("check_id", "")).rsplit(".", 1)[-1]
                rep.add("code", f"code.{rule}", sev.get(str(x.get("extra", {}).get("severity")).upper(), "moyenne"),
                        cell(x.get("extra", {}).get("message", rule), 160), f"{rel(x.get('path'), root)}:{x.get('start', {}).get('line')}",
                        "Corriger, ou prouver le faux positif puis `# nosemgrep: <règle>` sur la ligne avec la raison.")
            if not res:
                rep.ok("Code : aucun constat Semgrep")
        except Exception as e:  # noqa: BLE001
            rep.tool_error("semgrep", e)


def osv_findings(data, root, rep):
    n = 0
    words = {"CRITICAL": "critique", "HIGH": "haute", "MODERATE": "moyenne", "MEDIUM": "moyenne", "LOW": "basse"}
    for res in data.get("results", []):
        src = rel(res.get("source", {}).get("path") or root, root)
        for p in res.get("packages", []):
            pkg = p.get("package", {})
            vulns = {v.get("id"): v for v in p.get("vulnerabilities", [])}
            for g in p.get("groups") or [{"ids": [i]} for i in vulns]:
                ids = g.get("ids") or []
                first = vulns.get(ids[0], {}) if ids else {}
                sev = cvss_level(g.get("max_severity")) or words.get(str(first.get("database_specific", {}).get("severity", "")).upper(), "moyenne")
                fixed = sorted({e["fixed"] for i in ids for a in vulns.get(i, {}).get("affected", [])
                                if a.get("package", {}).get("name") == pkg.get("name")
                                for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e})
                rep.add("dépendances", f"dep.{pkg.get('name')}", sev,
                        f"{pkg.get('name')} {pkg.get('version')} vulnérable ({', '.join(ids[:3])}) : {cell(first.get('summary', ''), 90)}",
                        src, f"Mettre à jour vers {', '.join(fixed[-3:])} ou plus" if fixed else "Aucune version corrigée connue : remplacer ou isoler")
                n += 1
    return n


# ------------------------------------------------------------------------------------------------------------- web

@dataclasses.dataclass
class Resp:
    status: int
    headers: object  # http.client.HTTPMessage: .get(), .get_all()
    body: bytes
    url: str

    def text(self):
        return self.body.decode("utf-8", "replace")

    def is_html(self):
        return "html" in (self.headers.get("Content-Type") or "").lower()


NET_ERRORS = (OSError, http.client.HTTPException, RuntimeError, ValueError)


def public_host(host):
    """True when every address of host is public: never the LAN, localhost or a cloud metadata address."""
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, None)}
    except OSError:
        return False
    return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)


class Web:
    """Polite client: GET and HEAD only, one request at a time, a cap per site, and only the site being checked
    (plus public sites with --external): a redirect or a link can never send it to the LAN or to another host."""

    def __init__(self, delay=0.15, cap=600, public_only=False):
        self.delay, self.cap, self.count, self.hosts, self.public_only = delay, cap, 0, set(), public_only

    def scope(self, url):
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        bare = host[4:] if host.startswith("www.") else host
        self.hosts |= {bare, "www." + bare}

    def in_scope(self, url):
        try:
            return (urllib.parse.urlsplit(url).hostname or "").lower() in self.hosts
        except ValueError:
            return False

    def fetch(self, url, method="GET", limit=2_000_000, external=False, accept=None):
        if method not in ("GET", "HEAD"):
            raise ValueError("security-kit only sends GET and HEAD")
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"adresse refusée : {cell(url, 80)}")
        if not self.in_scope(url) and not (external and public_host(u.hostname)):
            raise ValueError(f"hors du site contrôlé : {u.hostname}")
        # shortcut: checked before connecting, the connection resolves the name again; pin the address if this ever matters.
        if self.public_only and not public_host(u.hostname):
            raise ValueError(f"{u.hostname} ne pointe plus vers une adresse publique")
        if self.count >= self.cap:
            raise RuntimeError("plafond de requêtes atteint")
        self.count += 1
        time.sleep(self.delay)
        port = u.port  # ValueError on a bad port
        if u.scheme == "https":
            # nosemgrep: httpsconnection-detected (the default context verifies the certificate and the host name)
            conn = http.client.HTTPSConnection(u.hostname, port, timeout=20, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(u.hostname, port, timeout=20)
        try:
            conn.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""),
                         headers={"User-Agent": UA, "Accept": accept or "text/html,application/xhtml+xml,*/*;q=0.8"})
            r = conn.getresponse()
            parts, size, deadline = [], 0, time.monotonic() + 60  # a server that trickles bytes cannot hold the run
            while method == "GET" and size < limit and time.monotonic() < deadline:
                chunk = r.read1(min(65536, limit - size))
                if not chunk:
                    break
                parts.append(chunk)
                size += len(chunk)
            return Resp(r.status, r.msg, b"".join(parts), url)
        finally:
            conn.close()

    def follow(self, url, hops=6):
        for _ in range(hops):
            r = self.fetch(url)
            loc = r.headers.get("Location")
            if r.status in (301, 302, 303, 307, 308) and loc:
                url = urllib.parse.urljoin(url, loc)  # fetch() refuses it if it leaves the site
                continue
            return r
        raise RuntimeError("trop de redirections")

    def status(self, url, external=False):
        """HTTP status, a text when unreachable, None when the request cap stopped the check."""
        if self.count >= self.cap:
            return None
        try:
            r = self.fetch(url, "HEAD", external=external)
            if r.status >= 400:  # many servers mishandle HEAD (Next.js images answer 400): only a GET error counts
                r = self.fetch(url, limit=1, external=external)
            return r.status
        except RuntimeError:
            return None
        except (OSError, http.client.HTTPException, ValueError) as e:
            return f"injoignable ({type(e).__name__})"


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.resources, self.icons, self.meta = [], [], [], {}
        self.scripts, self.images, self.anchors, self.hreflangs, self.inline_js = [], [], [], [], []
        self.img_no_alt, self.lang, self.title, self.forms = 0, None, False, 0
        self._in = None  # "a" or "script" while inside one

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
            self.anchors.append([a["href"], ""])
            self._in = "a"
        elif tag == "img":
            self.img_no_alt += "alt" not in a
            if a.get("src"):
                self.resources.append(a["src"])
                self.images.append(a["src"])
        elif tag == "script":
            if a.get("src"):
                self.resources.append(a["src"])
                self.scripts.append(a["src"])
            else:
                self._in = "script"
        elif tag in ("iframe", "source", "video", "audio", "embed") and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "link" and a.get("href"):
            rel_ = a.get("rel", "").lower().split()
            if "icon" in rel_ or "apple-touch-icon" in rel_:
                self.icons.append((rel_, a["href"]))
            if "alternate" in rel_ and a.get("hreflang"):
                self.hreflangs.append(a["hreflang"])
            if set(rel_) & {"stylesheet", "icon", "apple-touch-icon", "manifest", "preload"}:
                self.resources.append(a["href"])
        elif tag == "meta" and a.get("name"):
            self.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "title":
            self.title = True
        elif tag == "form":
            self.forms += 1

    def handle_endtag(self, tag):
        if tag in ("a", "script"):
            self._in = None

    def handle_data(self, data):
        if self._in == "a" and self.anchors:
            if len(self.anchors[-1][1]) < 300:
                self.anchors[-1][1] += data[:300]
        elif self._in == "script" and sum(map(len, self.inline_js)) < 2_000_000:
            self.inline_js.append(data)


def parse(resp):
    p = Page()
    try:
        p.feed(resp.text())
    except Exception:  # noqa: BLE001 - broken HTML must not stop the checks
        pass
    return p


READABLE_COOKIES = {"XSRF-TOKEN", "CSRFTOKEN", "CSRF_TOKEN", "_CSRF"}  # double-submit CSRF cookies: JavaScript must read them


def header_checks(h, https, rep, where):
    """Security headers of one response (h: .get / .get_all)."""
    if https:
        hsts = h.get("Strict-Transport-Security") or ""
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if not hsts:
            rep.add("web", "web.hsts", "moyenne", "HSTS absent : le navigateur peut encore tenter HTTP", where,
                    "Envoyer `Strict-Transport-Security: max-age=31536000; includeSubDomains`.")
        elif not m or int(m.group(1)) < 15552000:
            rep.add("web", "web.hsts-short", "basse", "HSTS trop court (moins de 180 jours)", where, "max-age=31536000 (un an).")
        else:
            rep.ok(f"HSTS présent ({hsts})")
    csp = h.get("Content-Security-Policy") or ""
    if not csp:
        ro = " (seulement en Report-Only)" if h.get("Content-Security-Policy-Report-Only") else ""
        rep.add("web", "web.csp", "moyenne", f"Pas de Content-Security-Policy{ro} : rien ne limite un script injecté (XSS)", where,
                "Définir une CSP (default-src 'self', script-src sans 'unsafe-inline', frame-ancestors 'none').")
    else:
        script = re.search(r"script-src([^;]*)", csp) or re.search(r"default-src([^;]*)", csp)
        if script and ("'unsafe-inline'" in script.group(1) or "'unsafe-eval'" in script.group(1)):
            rep.add("web", "web.csp-unsafe", "basse", "La CSP autorise 'unsafe-inline' ou 'unsafe-eval' pour les scripts", where,
                    "Remplacer par des nonces ou des empreintes (hashes).")
        else:
            rep.ok("Content-Security-Policy présente")
    if (h.get("X-Content-Type-Options") or "").lower().strip() != "nosniff":
        rep.add("web", "web.nosniff", "basse", "X-Content-Type-Options: nosniff absent", where, "Ajouter `X-Content-Type-Options: nosniff`.")
    if not re.search(r"frame-ancestors", csp) and (h.get("X-Frame-Options") or "").upper() not in ("DENY", "SAMEORIGIN"):
        rep.add("web", "web.clickjacking", "moyenne", "La page peut être affichée dans le cadre d'un autre site (clickjacking)", where,
                "CSP `frame-ancestors 'none'` (ou 'self'), ou `X-Frame-Options: DENY`.")
    if not h.get("Referrer-Policy"):
        rep.add("web", "web.referrer", "info", "Referrer-Policy absente (le navigateur applique strict-origin-when-cross-origin)", where,
                "`Referrer-Policy: strict-origin-when-cross-origin` pour le rendre explicite.")
    for name in ("Server", "X-Powered-By"):
        v = h.get(name) or ""
        if re.search(r"\d", v) or (name == "X-Powered-By" and v):
            rep.add("web", "web.server-leak", "basse", f"L'en-tête {name} révèle la technologie ou sa version ({cell(v, 40)})", where,
                    "Retirer la version (ex. `expose_php = Off`, `server_tokens off`, `app.disable('x-powered-by')`).")
    for c in h.get_all("Set-Cookie") or []:
        name, low = c.split("=", 1)[0].strip(), c.lower()
        if https and "secure" not in [x.strip() for x in low.split(";")]:
            rep.add("web", "web.cookie-secure", "moyenne", f"Cookie `{name}` sans l'attribut Secure", where, "Ajouter `Secure`.")
        if "httponly" not in low and name.upper() not in READABLE_COOKIES:
            rep.add("web", "web.cookie-httponly", "basse", f"Cookie `{name}` lisible par JavaScript (pas HttpOnly)", where,
                    "Ajouter `HttpOnly` si le JavaScript n'a pas besoin de le lire (cookie de session : obligatoire).")
        if "samesite" not in low:
            rep.add("web", "web.cookie-samesite", "basse", f"Cookie `{name}` sans SameSite", where, "Ajouter `SameSite=Lax` (ou Strict).")


EXPOSED = {  # path -> test that the body is really that file, not a page answering every URL
    "/.env": lambda b: re.search(rb"^[A-Z][A-Z0-9_]*=", b, re.M) is not None and b"<html" not in b[:500].lower(),
    "/.git/HEAD": lambda b: b.startswith(b"ref: ") or re.fullmatch(rb"[0-9a-f]{40}\s*", b) is not None,
    "/.git/config": lambda b: b"[core]" in b,
    "/.DS_Store": lambda b: b[4:8] == b"Bud1",
    "/phpinfo.php": lambda b: b"phpinfo()" in b or b"PHP Version" in b,
    "/server-status": lambda b: b"Apache Server Status" in b,
}
AV_ISSUERS = ("norton", "avast", "avg", "gen digital", "kaspersky", "eset", "bitdefender", "sophos", "fortinet", "zscaler")


def web(url, rep: Report, max_pages=20, external=False, lighthouse=False, client=None, wake=120):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        rep.tool_error("web", f"adresse invalide : {url}")
        return
    rep.targets.append(url)
    w = client or Web()
    w.scope(url)
    start, ignored_before, errors_before = len(rep.findings), dict(rep.ignored), len(rep.errors)
    try:
        home = w.follow(url)
        waited = 0
        while home.status in (502, 503, 504) and waited < wake:  # free hosting (Render…) sleeps: 503 while it wakes up
            time.sleep(15)
            waited += 15
            home = w.follow(url)
        if waited:
            rep.ok(f"Le site dormait : réveillé en {waited} s environ (hébergement gratuit)" if home.status < 500
                   else f"Toujours {home.status} après {waited} s d'attente")
    except ssl.SSLError as e:
        rep.add("web", "web.tls-invalid", "haute", f"Certificat ou TLS refusé : {cell(e, 120)}", url, "Renouveler ou corriger le certificat.")
        return
    except ValueError as e:
        rep.add("web", "web.redirect-offsite", "info", f"La page redirige hors du site ({cell(e, 80)}) : contrôle arrêté", url,
                "Relancer le kit sur l'adresse finale si ce site vous appartient.")
        return
    except NET_ERRORS as e:
        rep.tool_error("web", f"{url} injoignable : {cell(e, 120)}")
        return

    def phase(name, fn, *args):
        try:
            fn(*args)
        except NET_ERRORS as e:  # a firewall that bans the client, a timeout…: keep what was found, say what stopped
            rep.tool_error(f"web ({name})", f"interrompu : {cell(e, 120)}")

    final = urllib.parse.urlsplit(home.url)
    https = final.scheme == "https"
    if not https:
        rep.add("web", "web.no-https", "haute", "Le site est servi en HTTP, sans chiffrement", home.url, "Activer HTTPS et rediriger tout HTTP vers HTTPS.")
    else:
        phase("HTTP vers HTTPS", http_redirect, w, final, rep)
        tls_check(final.hostname, final.port or 443, rep)
    if home.status >= 400:
        rep.add("web", "web.home-error", "haute", f"La page d'accueil répond {home.status}", home.url, "Corriger le serveur.")
        return
    header_checks(home.headers, https, rep, home.url)
    site = {"home": home.url, "origin": f"{final.scheme}://{final.netloc}", "html": [], "inline_js": [], "js_text": [],
            "scripts": set(), "images": set(), "anchors": [], "hreflangs": set(), "forms": 0, "spa": False, "lang": None,
            "trackers": [], "cookieless": [], "consent": False, "captcha": False, "privacy": False, "terms": False}
    phase("fichiers exposés", exposed_files, w, home, rep)
    phase("robots, sitemap, 404, icônes", seo_checks, w, home, rep)
    phase("liens", crawl, w, home, rep, max_pages, external, site)
    phase("JavaScript", js_checks, w, site, rep)
    phase("images", image_checks, w, site, rep)
    compliance_checks(site, rep)
    lh = run_lighthouse(home.url, rep) if lighthouse else None
    ignored_now = [k for k, n in rep.ignored.items() if n > ignored_before.get(k, 0)]
    checklist1(site, rep.findings[start:], ignored_now, lighthouse, rep, rep.errors[errors_before:], lh or {})


def http_redirect(w, final, rep):
    """HTTP must answer with a permanent redirect to HTTPS (on the default port: the HTTPS port is not HTTP's)."""
    host = f"[{final.hostname}]" if ":" in final.hostname else final.hostname
    try:
        r = w.fetch(f"http://{host}/")
    except (OSError, http.client.HTTPException):
        rep.ok("Port HTTP fermé (rien n'est servi sans chiffrement)")
        return
    loc = r.headers.get("Location") or ""
    if r.status in (301, 308) and loc.startswith("https://"):
        rep.ok(f"HTTP redirige vers HTTPS ({r.status})")
    elif r.status in (302, 303, 307) and loc.startswith("https://"):
        rep.add("web", "web.redirect-temporary", "basse", f"HTTP redirige vers HTTPS en temporaire ({r.status})", f"http://{host}/", "Redirection permanente 301 ou 308.")
    else:
        rep.add("web", "web.http-open", "haute", f"HTTP répond sans rediriger vers HTTPS ({r.status})", f"http://{host}/", "Rediriger tout HTTP vers HTTPS (301).")


def exposed_files(w, home, rep):
    for path, real in EXPOSED.items():
        r = w.fetch(urllib.parse.urljoin(home.url, path), limit=20000)
        if r.status == 200 and real(r.body):
            rep.add("web", "web.exposed-file", "haute", f"Fichier sensible public : {path}", r.url,
                    "Le retirer du dossier publié ou bloquer son accès ; si c'est .env ou .git, changer les secrets qu'il contient.")


def tls_check(host, port, rep):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            cert, version = t.getpeercert(), t.version()
    except (OSError, ssl.SSLError) as e:
        rep.add("web", "web.tls-invalid", "haute", f"Certificat ou TLS refusé : {cell(e, 120)}", f"{host}:{port}", "Renouveler ou corriger le certificat.")
        return
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    issuer = " ".join(v for part in cert.get("issuer", ()) for k, v in part if k in ("organizationName", "commonName"))
    if any(a in issuer.lower() for a in AV_ISSUERS):
        rep.add("web", "web.tls-intercepted", "info", f"Certificat vu à travers l'antivirus ou le proxy de ce PC ({cell(issuer, 60)}) : expiration non vérifiable ici",
                host, "Refaire ce contrôle depuis une autre machine ou la CI.")
    elif days < 7:
        rep.add("web", "web.tls-expiry", "haute", f"Le certificat expire dans {days} jour(s)", host, "Le renouveler maintenant et vérifier le renouvellement automatique.")
    elif days < 21:
        rep.add("web", "web.tls-expiry", "moyenne", f"Le certificat expire dans {days} jours", host, "Vérifier le renouvellement automatique.")
    else:
        rep.ok(f"Certificat valide encore {days} jours ({version}, {issuer})")


def robots_blocks_all(txt):
    """True when the group for every robot (User-agent: *) disallows the whole site. Groups are read one by one:
    blocking only some robots (AI crawlers…) is not blocking the site."""
    groups, agents, rules, in_agents = [], [], [], False
    for line in txt.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (x.strip() for x in line.split(":", 1))
        if key.lower() == "user-agent":
            if not in_agents and agents:
                groups.append((agents, rules))
                agents, rules = [], []
            agents.append(value)
            in_agents = True
        else:
            in_agents = False
            if key.lower() in ("allow", "disallow"):
                rules.append((key.lower(), value))
    if agents:
        groups.append((agents, rules))
    return any("*" in a and ("disallow", "/") in r for a, r in groups)


def seo_checks(w, home, rep):
    base = home.url
    page = parse(home)
    robots = w.fetch(urllib.parse.urljoin(base, "/robots.txt"), limit=200000)
    sitemaps = []
    if robots.status == 200 and not robots.is_html():
        rep.ok("robots.txt présent")
        txt = robots.text()
        sitemaps = [urllib.parse.urljoin(base, s) for s in re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", txt)]
        if robots_blocks_all(txt):
            rep.add("web", "web.robots-blocks-all", "moyenne", "robots.txt interdit tout le site aux moteurs de recherche", robots.url,
                    "Normal pour une démo ou une préproduction ; sinon retirer `Disallow: /`.")
    else:
        rep.add("web", "web.robots", "basse", "robots.txt absent", urllib.parse.urljoin(base, "/robots.txt"),
                "Publier un robots.txt qui indique le sitemap et cache les pages privées.")
    sm = w.fetch(next((s for s in sitemaps if w.in_scope(s)), urllib.parse.urljoin(base, "/sitemap.xml")))
    if sm.status == 200 and re.search(rb"<(urlset|sitemapindex)\b", sm.body[:5000]):
        locs = [x for x in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm.text()) if w.in_scope(x)][:30]
        bad = [(x, s) for x in locs if (s := w.status(x)) not in (200, None)]
        if bad:
            rep.add("web", "web.sitemap-broken", "moyenne", f"{len(bad)} adresse(s) du sitemap ne répondent pas 200",
                    "; ".join(f"{x} → {s}" for x, s in bad[:5]), "Retirer ou corriger ces adresses du sitemap.")
        else:
            rep.ok(f"sitemap valide ({len(locs)} adresse(s) vérifiée(s))")
    else:
        rep.add("web", "web.sitemap", "basse", "sitemap.xml absent ou invalide", sm.url, "Publier un sitemap.xml et le citer dans robots.txt.")
    # 404: an address that cannot exist must answer 404.
    r = w.fetch(urllib.parse.urljoin(base, "/security-kit-404-test"))  # the same address each run: reports stay comparable
    if r.status == 404:
        rep.ok("Une page inexistante répond 404")
    elif r.status == 200:
        rep.add("web", "web.soft-404", "moyenne", "Une page inexistante répond 200 au lieu de 404", r.url,
                "Renvoyer un vrai statut 404 avec une page 404 personnalisée (dans chaque langue).")
    st = w.fetch(urllib.parse.urljoin(base, "/.well-known/security.txt"), limit=20000)
    if st.status == 200 and not st.is_html() and re.search(rb"(?im)^contact:", st.body):
        rep.ok("security.txt présent")
    else:
        rep.add("web", "web.security-txt", "info", "Pas de /.well-known/security.txt : un chercheur ne sait pas où signaler une faille", base,
                "Publier un security.txt (Contact et Expires au minimum, RFC 9116).")
    # Icons, viewport, language, title.
    icons = [h for rel_, h in page.icons if "icon" in rel_]
    if not icons and w.status(urllib.parse.urljoin(base, "/favicon.ico")) not in (200, None):
        rep.add("web", "web.favicon", "basse", "Pas de favicon", base, "Ajouter une icône (`<link rel=\"icon\">`).")
    if not any("apple-touch-icon" in rel_ for rel_, _ in page.icons):
        rep.add("web", "web.touch-icon", "basse", "Pas d'icône pour l'écran d'accueil des téléphones", base, "Ajouter `<link rel=\"apple-touch-icon\">` et un manifest.")
    if "viewport" not in page.meta:
        rep.add("web", "web.viewport", "moyenne", "Pas de balise viewport : le site ne s'adapte pas aux téléphones", base,
                "`<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">`.")
    if not page.lang:
        rep.add("web", "web.html-lang", "basse", "La langue de la page n'est pas déclarée (`<html lang>`)", base, "Ajouter `lang=\"fr\"` (ou la langue de la page).")
    if not page.title:
        rep.add("web", "web.title", "basse", "Pas de balise <title>", base, "Ajouter un titre.")
    if "description" not in page.meta:
        rep.add("web", "web.description", "info", "Pas de meta description", base, "Ajouter une description courte pour les moteurs de recherche.")


def crawl(w, home, rep, max_pages, external, site):
    seen_pages, queue, checked, skipped, pages = {home.url}, [home], {}, 0, 0
    https = home.url.startswith("https://")
    while queue:
        resp = queue.pop(0)
        pages += 1
        p = parse(resp)
        where = resp.url
        # What the later steps read: the site's own scripts and images, forms, languages, the home page's links.
        if resp is home:
            site["anchors"], site["lang"] = p.anchors, p.lang
            site["spa"] = len(p.anchors) < 3 and bool(p.scripts)  # a page built by JavaScript: its links are not in the HTML
        if len(site["html"]) < 5:
            site["html"].append(resp.text()[:500_000])
        if sum(map(len, site["inline_js"])) < 4_000_000:
            site["inline_js"].extend(p.inline_js)
        site["forms"] += p.forms
        site["hreflangs"].update(p.hreflangs)
        for kind, items in (("scripts", p.scripts), ("images", p.images)):
            for x in items:
                try:
                    u = urllib.parse.urldefrag(urllib.parse.urljoin(resp.url, x))[0]
                except ValueError:
                    continue
                if w.in_scope(u) and urllib.parse.urlsplit(u).scheme in ("http", "https"):
                    site[kind].add(u)
        if p.img_no_alt:
            rep.add("web", "web.img-alt", "basse", f"{p.img_no_alt} image(s) sans attribut alt", where,
                    "Ajouter un `alt` qui décrit l'image (`alt=\"\"` si elle est décorative).")
        if https:
            mixed = [x for x in p.resources if x.startswith("http://")]
            if mixed:
                rep.add("web", "web.mixed-content", "moyenne", f"{len(mixed)} ressource(s) chargée(s) en HTTP sur une page HTTPS", where, "Passer ces adresses en https://.")
        for link in p.links + p.resources:
            if link.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
                continue
            try:
                target = urllib.parse.urldefrag(urllib.parse.urljoin(resp.url, link))[0]
                scheme = urllib.parse.urlsplit(target).scheme
            except ValueError:  # a malformed address in the page
                continue
            internal = w.in_scope(target)
            if scheme not in ("http", "https") or (not internal and not external) or target in checked:
                continue
            s = w.status(target, external=not internal)
            if s is None:
                skipped += 1
                continue
            checked[target] = (s, where, internal)
            if internal and s == 200 and link in p.links and target not in seen_pages and len(seen_pages) < max_pages:
                seen_pages.add(target)
                r = w.fetch(target)
                if r.status == 200 and r.is_html():
                    queue.append(r)
    broken = [(t, s, wh, internal) for t, (s, wh, internal) in checked.items()
              if (not isinstance(s, int) or s >= 400) and (internal or s not in (401, 403, 429))]
    if broken:  # a host that restarts or wakes up fails for a moment: only a link that fails twice is broken
        time.sleep(3 if w.delay else 0)
        broken = [(t, s, wh, internal) for t, s, wh, internal in broken if (s2 := w.status(t, external=not internal)) is None
                  or not isinstance(s2, int) or (s2 >= 400 and (internal or s2 not in (401, 403, 429)))]
    for t, s, wh, internal in broken[:25]:
        rep.add("web", "web.broken-link" if internal else "web.broken-external", "moyenne" if internal else "basse",
                f"Lien ou ressource cassé ({s})", f"{t} (sur {wh})", "Corriger ou retirer le lien.")
    if len(broken) > 25:
        rep.add("web", "web.broken-link", "moyenne", f"… et {len(broken) - 25} autre(s) lien(s) cassé(s)", home.url, "Relancer après correction.")
    if skipped:
        rep.add("web", "web.links-not-checked", "info", f"{skipped} adresse(s) non vérifiée(s) : plafond de requêtes atteint", home.url,
                "Relancer avec moins de pages (--max-pages) ou vérifier ces liens à part.")
    if not broken:
        rep.ok(f"Liens : aucun lien cassé ({len(checked)} adresse(s) sur {pages} page(s){', liens externes compris' if external else ''})")


# Secrets that must never reach a browser (checklist 2, point 1). Values are never printed: only their first characters.
# Each pattern starts where a token cannot continue (no \b: it also matches after "-") and has an upper bound, so a
# crafted script cannot make the search slow; each one also needs the real token's shape, not a library's constant.
_START = rb"(?<![A-Za-z0-9_-])"
FRONT_SECRETS = [
    ("aws", "critique", "clé d'accès AWS", _START + rb"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"),
    ("stripe", "critique", "clé secrète Stripe", _START + rb"[rs]k_live_[0-9A-Za-z]{20,200}"),
    ("private-key", "critique", "clé privée",
     rb"-{5}BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-{5}(?:\\[rn]|\s){1,8}[A-Za-z0-9+/]{60}"),
    ("github", "critique", "jeton GitHub", _START + rb"(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{60,255})"),
    ("slack", "critique", "jeton Slack", _START + rb"xox[abposr]-[0-9]{6,20}-[0-9A-Za-z-]{10,200}"),
    ("anthropic", "critique", "clé Anthropic", _START + rb"sk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{40,200}"),
    ("openai", "critique", "clé OpenAI", _START + rb"(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,200}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
    ("supabase-secret", "critique", "clé secrète Supabase", _START + rb"sb_secret_[A-Za-z0-9_-]{20,200}"),
    ("sendgrid", "critique", "clé SendGrid", _START + rb"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
    ("google", "basse", "clé Google API (normale dans un navigateur si elle est restreinte)", _START + rb"AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
]
JWT = re.compile(_START + rb"eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,1000}")
TRACKERS = {"Google Analytics / Tag Manager": r"googletagmanager\.com|google-analytics\.com|\bgtag\(", "Meta Pixel": r"connect\.facebook\.net|\bfbq\(",
            "Hotjar": r"static\.hotjar\.com", "Microsoft Clarity": r"clarity\.ms", "PostHog": r"posthog", "Mixpanel": r"mixpanel",
            "Amplitude": r"cdn\.amplitude\.com|api2?\.amplitude\.com", "TikTok Pixel": r"analytics\.tiktok\.com",
            "LinkedIn Insight": r"snap\.licdn\.com", "Google Ads": r"doubleclick\.net|googleadservices\.com", "Vidéo YouTube": r"youtube\.com/embed"}
MEASUREMENT = {"Google Analytics / Tag Manager", "Hotjar", "Microsoft Clarity", "PostHog", "Mixpanel", "Amplitude"}  # trackers that also measure the audience
COOKIELESS = {"Plausible": r"plausible\.io", "Umami": r"umami\.(?:is|js)|data-website-id", "Vercel Analytics": r"/_vercel/insights|va\.vercel-scripts\.com",
              "Cloudflare Web Analytics": r"static\.cloudflareinsights\.com", "GoatCounter": r"goatcounter", "Simple Analytics": r"simpleanalytics",
              "Matomo": r"matomo|piwik", "Fathom": r"usefathom"}
CONSENT = (r"tarteaucitron|axeptio|didomi|onetrust|cookielaw|optanon|cookiebot|cookieyes|klaro|cookie[-_ ]?consent|iubenda|complianz|usercentrics"
           r"|quantcast|cookie[-_]?banner|gtag\(\s*['\"]consent['\"]")
CAPTCHA = r"hcaptcha|recaptcha|turnstile|friendlycaptcha|altcha"
PRIVACY = r"confidentialit|privacy|donn[ée]es[- ]personnelles|\brgpd\b|\bgdpr\b|datenschutz"
TERMS = r"\bcg[uv]\b|conditions|terms|mentions[- ]l[ée]gales|\blegal\b|imprint|impressum"


def redact(value):
    return value[:4] + "…" + f" ({len(value)} caractères)"


def front_secrets(blob, where, seen, rep):
    for name, sev, label, rx in FRONT_SECRETS:
        for m in re.finditer(rx, blob):
            v = m.group(0).decode("ascii", "replace")
            if v in seen:
                continue
            seen.add(v)
            google = name == "google"
            rep.add("web", f"web.js-secret.{name}", sev, f"{label} dans le code envoyé au navigateur ({redact(v)})", where,
                    "Vérifier dans Google Cloud qu'elle est limitée à votre domaine et à ses API ; sinon la restreindre."
                    if google else "La révoquer tout de suite, puis la garder derrière une route serveur : rien de secret dans NEXT_PUBLIC_*, VITE_*…")
    for m in JWT.finditer(blob):
        v = m.group(0).decode("ascii", "replace")
        try:
            part = v.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        except (ValueError, IndexError, RecursionError):  # not a JWT, or a payload built to break the decoder
            continue
        if isinstance(claims, dict) and claims.get("role") == "service_role" and v not in seen:
            seen.add(v)
            rep.add("web", "web.js-secret.supabase-service-role", "critique",
                    f"clé service_role Supabase dans le code envoyé au navigateur ({redact(v)}) : elle donne tous les droits sur la base", where,
                    "La changer tout de suite dans Supabase, et n'utiliser côté navigateur que la clé anon avec RLS activé.")


def js_checks(w, site, rep):
    """Reads the site's own JavaScript (inline and files): secrets, trackers, public source maps."""
    seen, maps, read = set(), [], 0
    for js in site["inline_js"]:
        front_secrets(js.encode("utf-8", "replace"), f"script intégré à {site['home']}", seen, rep)
    todo = sorted(site["scripts"])[:15]
    for url in todo:
        if w.count >= w.cap:
            break
        try:  # one script that fails must not stop the others
            r = w.fetch(url, limit=5_000_000)
            if r.status != 200:
                continue
            read += 1
            front_secrets(r.body, url, seen, rep)
            site["js_text"].append((r.body[-50_000:] + b"\n" + r.body[:200_000]).decode("utf-8", "replace").lower())
            m = re.search(r"sourceMappingURL=([^\s'\"*]+)", r.body[-2000:].decode("utf-8", "replace"))
            candidate = urllib.parse.urljoin(url, m.group(1)) if m and not m.group(1).startswith("data:") else (url + ".map" if read <= 3 else None)
            if candidate and w.in_scope(candidate) and w.count < w.cap:
                sm = w.fetch(candidate, limit=4096)
                head = sm.body.lstrip()
                if sm.status == 200 and head.startswith(b"{") and (b'"sources"' in head or b'"mappings"' in head):
                    maps.append(candidate)
        except NET_ERRORS:
            continue
    site["scripts_read"], site["scripts_total"] = read, len(todo)
    if maps:
        rep.add("web", "web.source-map", "basse", f"{len(maps)} source map(s) publique(s) : le code source du site se lit en clair",
                "; ".join(maps[:3]), "Ne pas publier les fichiers .map en production (ex. `productionBrowserSourceMaps: false`, `build.sourcemap: false`).")


def image_checks(w, site, rep):
    heavy, formats, checked = [], {}, 0
    for url in sorted(site["images"])[:30]:
        if w.count >= w.cap:
            break
        try:
            r = w.fetch(url, "HEAD", accept="image/avif,image/webp,image/*,*/*;q=0.8")
            if r.status >= 400:  # an image server that refuses HEAD
                r = w.fetch(url, limit=1, accept="image/avif,image/webp,image/*,*/*;q=0.8")
        except NET_ERRORS:
            continue
        if r.status != 200:
            continue
        checked += 1
        ctype = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        formats[ctype] = formats.get(ctype, 0) + 1
        size = int(r.headers.get("Content-Length") or 0) if (r.headers.get("Content-Length") or "").isdigit() else 0
        if size > 500_000:
            heavy.append(f"{url} ({size // 1000} Ko)")
    site["images_checked"] = checked
    if heavy:
        rep.add("web", "web.image-heavy", "basse", f"{len(heavy)} image(s) de plus de 500 Ko", "; ".join(heavy[:5]),
                "Les réduire aux dimensions affichées et les convertir en WebP ou AVIF.")
    old = formats.get("image/jpeg", 0) + formats.get("image/png", 0)
    if old >= 3 and not (formats.get("image/webp") or formats.get("image/avif")):
        rep.add("web", "web.image-format", "info", f"{old} image(s) en JPEG ou PNG, aucune en WebP ou AVIF", site["home"],
                "WebP ou AVIF sont 25 à 50 % plus légers à qualité égale.")


def compliance_checks(site, rep):
    """Privacy policy, terms, cookie consent, audience measurement, anti-spam: what the HTML and JavaScript show."""
    blob = "\n".join(site["html"] + site["inline_js"] + site["js_text"]).lower()
    found = lambda table: [k for k, rx in table.items() if re.search(rx, blob)]  # noqa: E731
    site["trackers"], site["cookieless"] = found(TRACKERS), found(COOKIELESS)
    site["consent"] = bool(re.search(CONSENT, blob))
    site["captcha"] = bool(re.search(CAPTCHA, blob))
    anchors = " ".join(f"{h} {t}" for h, t in site["anchors"]).lower()
    site["privacy"] = bool(re.search(PRIVACY, anchors))
    site["terms"] = bool(re.search(TERMS, anchors))
    note = " (la page est construite en JavaScript : le lien peut exister sans être visible ici)" if site["spa"] else ""
    if not site["privacy"]:
        rep.add("web", "web.privacy-link", "basse", "Pas de lien vers une politique de confidentialité sur l'accueil" + note, site["home"],
                "Publier la politique (données, finalités, cookies, durée, droits, contact) et la lier en pied de page.")
    if not site["terms"]:
        rep.add("web", "web.terms-link", "basse", "Pas de lien vers les mentions légales ou les CGU sur l'accueil" + note, site["home"],
                "Publier mentions légales et CGU (CGV s'il y a des paiements) et les lier en pied de page.")
    real = [t for t in site["trackers"] if t != "Vidéo YouTube" or not re.search(r"youtube-nocookie", blob)]
    if real and not site["consent"]:
        rep.add("web", "web.cookie-consent", "moyenne", f"Traceurs chargés sans outil de consentement reconnu : {', '.join(real)}", site["home"],
                "Ajouter un bandeau de consentement (refuser aussi simple qu'accepter) ou passer à une mesure sans cookie.")
    site["measurement"] = site["cookieless"] + [t for t in site["trackers"] if t in MEASUREMENT]
    if not site["measurement"]:
        rep.add("web", "web.analytics", "basse", "Aucun outil de mesure d'audience détecté", site["home"],
                "Installer une mesure sans cookie (Plausible, Umami, Vercel Analytics…) : pas de bandeau nécessaire.")


def checklist1(site, findings, ignored, lighthouse, rep, errors=(), lh=None):
    """Checklist 1 of the owner's rules, point by point, from what this run saw. A step that did not run is never 'OK'."""
    OK, BAD, ASK, NA = "✅ OK", "⚠️ À corriger", "❔ À vérifier", "➖ Non mesuré"

    def state(bad, ok_detail, bad_detail):
        hit = sorted(i for i in ids if any(i == b or (b.endswith("*") and i.startswith(b[:-1])) for b in bad))
        skipped = sorted(i for i in ignored if any(i == b or (b.endswith("*") and i.startswith(b[:-1])) for b in bad))
        if hit:
            return BAD, f"{bad_detail} ({', '.join(hit)})"
        return OK, ok_detail + (f" ; écarté avec raison : {', '.join(skipped)}" if skipped else "")

    lh = lh or {}
    ids = {f.id for f in findings}
    critical_js = any(f.id.startswith("web.js-secret.") and f.sev == "critique" for f in findings)
    lh_ran = lighthouse and str(rep.tools.get("lighthouse", "")).startswith(LIGHTHOUSE_VERSION)
    failed = lambda step: f"web ({step})" in errors  # noqa: E731
    js_partial = failed("JavaScript") or site.get("scripts_read", 0) < site.get("scripts_total", 0)
    rows = [
        ("1. Politique de confidentialité",) + (state(["web.privacy-link"], "lien trouvé sur l'accueil", "aucun lien sur l'accueil")
                                                 if not site["spa"] or site["privacy"] else (ASK, "page construite en JavaScript : vérifier le pied de page à l'œil")),
        ("2. CGU, mentions légales",) + (state(["web.terms-link"], "lien trouvé sur l'accueil", "aucun lien sur l'accueil")
                                         if not site["spa"] or site["terms"] else (ASK, "page construite en JavaScript : vérifier le pied de page à l'œil")),
        ("3. Aucune clé secrète envoyée au navigateur", BAD if critical_js else ASK if js_partial else OK,
         "clé secrète trouvée, voir les constats" if critical_js
         else f"JavaScript lu en partie seulement ({site.get('scripts_read', 0)} fichier(s) sur {site.get('scripts_total', 0)})" if js_partial
         else f"{site.get('scripts_read', 0)} fichier(s) JavaScript et les scripts intégrés lus"),
        ("4. HTTPS forcé et HSTS",) + state(["web.no-https", "web.http-open", "web.hsts", "web.hsts-short", "web.tls-invalid", "web.tls-expiry"],
                                           "redirection et HSTS en place", "à corriger"),
        ("5. Bandeau cookies si traceurs",) + state(["web.cookie-consent", "web.third-party-cookies"],
                                                    ("outil de consentement détecté : vérifier que refuser est aussi simple qu'accepter" if site["trackers"] and site["consent"]
                                                     else "aucun traceur détecté") + (" ; aucun cookie tiers au chargement (Lighthouse)" if lh.get("third-party-cookies") == 1 else ""),
                                                    "traceurs ou cookies tiers sans consentement"),
        ("6. Favicon et icônes",) + state(["web.favicon", "web.touch-icon"], "favicon et icône téléphone présents", "icône manquante"),
        ("7. sitemap.xml et robots.txt",) + state(["web.sitemap", "web.robots", "web.sitemap-broken", "web.robots-blocks-all"], "présents et cohérents", "à revoir"),
        ("8. Texte alternatif des images",) + (state(["web.img-alt"], "toutes les images ont un alt" + (" (aussi vérifié par Lighthouse)" if lh.get("image-alt") == 1 else ""), "images sans alt")
                                               if site["images"] or not site["spa"] or "image-alt" in lh
                                               else (ASK, "aucune image dans le HTML (page construite en JavaScript) : relancer avec --lighthouse")),
        ("9. Images légères et au bon format",) + (state(["web.image-heavy", "web.image-format", "web.lighthouse-images"],
                                                         f"{site.get('images_checked', 0)} image(s) vérifiée(s)" + ("; livraison des images validée par Lighthouse" if "image-delivery-insight" in lh
                                                                                                                 else " (chargement différé non vérifié)"), "à optimiser")
                                                   if site.get("images_checked") or "image-delivery-insight" in lh
                                                   else (ASK, "aucune image vue dans le HTML : relancer avec --lighthouse")),
        ("10. Lighthouse mobile ≥ 96",) + ((NA, "Lighthouse n'a pas tourné (--lighthouse, Node.js et Chrome)") if not lh_ran
                                          else state(["web.lighthouse-performance"], "score atteint", "score insuffisant")),
        ("11. Contraste WCAG AA",) + ((NA, "Lighthouse n'a pas tourné (--lighthouse, Node.js et Chrome)") if not lh_ran
                                     else state(["web.contrast", "web.lighthouse-accessibility"], "aucun défaut signalé par Lighthouse", "défauts signalés")),
        ("12. Adapté au mobile",) + state(["web.viewport", "web.touch-targets"], "viewport présent" + ("; cibles tactiles validées par Lighthouse" if lh.get("target-size") == 1 else "")
                                          + " (défilement horizontal de 360 à 412 px à vérifier à l'œil)", "à corriger"),
        ("13. Page 404 personnalisée",) + state(["web.soft-404"], "une adresse inexistante répond 404", "répond 200"),
        ("14. Aucun lien cassé",) + ((ASK, "contrôle des liens incomplet (plafond de requêtes)") if "web.links-not-checked" in ids and not
                                     {"web.broken-link", "web.sitemap-broken"} & ids else
                                     state(["web.broken-link", "web.sitemap-broken"], "aucun lien interne cassé" + (" (liens du HTML seulement : page construite en JavaScript)" if site["spa"] else ""), "liens cassés")),
        ("15. Formulaires validés (navigateur et serveur)", ASK if site["forms"] else OK,
         f"{site['forms']} formulaire(s) : la validation serveur se teste à la main (le kit n'envoie rien)" if site["forms"] else "aucun formulaire vu"),
        ("16. Anti-spam des formulaires", (OK if site["captcha"] else ASK) if site["forms"] else OK,
         ("captcha détecté" if site["captcha"] else "aucun captcha vu : vérifier le champ piège et la limite de débit") if site["forms"] else "aucun formulaire vu"),
        ("17. Mesure d'audience",) + state(["web.analytics"], ", ".join(site.get("measurement", [])) or "détectée", "aucune détectée"),
        ("18. Un seul appel à l'action principal par page", ASK, "à juger à l'œil"),
        ("19. Toutes les langues", ASK if site["hreflangs"] else NA,
         f"langues annoncées : {', '.join(sorted(site['hreflangs']))} ; vérifier chaque page dans chaque langue" if site["hreflangs"]
         else f"une seule langue annoncée ({site.get('lang') or 'inconnue'})"),
    ]
    # A step that stopped (firewall, timeout…) leaves its points unmeasured, never "OK".
    steps = {"6.": "robots, sitemap, 404, icônes", "7.": "robots, sitemap, 404, icônes", "13.": "robots, sitemap, 404, icônes",
             "8.": "liens", "14.": "liens", "9.": "images", "3.": "JavaScript"}
    rows = [(p, s, d) if not (s == OK and any(p.startswith(k) and failed(v) for k, v in steps.items()))
            else (p, NA, f"l'étape « {next(v for k, v in steps.items() if p.startswith(k))} » s'est arrêtée : relancer") for p, s, d in rows]
    rep.checklists.append((cell(f"Checklist 1 — {site['origin']}", 120), rows))


def run_lighthouse(url, rep):
    node = shutil.which("node")
    npx_cli = pathlib.Path(node).resolve().parent / "node_modules" / "npm" / "bin" / "npx-cli.js" if node else None
    if not node or not npx_cli.exists():
        npx = shutil.which("npx")
        if not npx or WINDOWS:  # npx.cmd would pass the URL through cmd.exe: refused
            rep.tools["lighthouse"] = "non lancé : Node.js introuvable"
            return
        cmd = [npx]
    else:
        cmd = [node, str(npx_cli)]
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "lh.json"
        for _ in range(2):  # Chrome sometimes fails its first start on a fresh machine: one more try
            try:
                r = run(cmd + [f"--before={LIGHTHOUSE_DEPS_BEFORE}", "--yes", f"lighthouse@{LIGHTHOUSE_VERSION}", url, "--output=json",
                               f"--output-path={out}", "--quiet",
                               "--chrome-flags=--headless=new", "--only-categories=performance,accessibility,best-practices,seo"], timeout=900)
            except (OSError, subprocess.SubprocessError) as e:
                rep.tool_error("lighthouse", e)
                return None
            if r.returncode == 0 and out.exists():
                break
        else:
            rep.tool_error("lighthouse", f"code {r.returncode} : {last_line(r.stderr or r.stdout)}")
            return None
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            rep.tool_error("lighthouse", e)
            return None
    where = "un serveur GitHub Actions" if os.environ.get("GITHUB_ACTIONS") == "true" else "ce PC (pas une machine neutre)"
    rep.tools["lighthouse"] = f"{LIGHTHOUSE_VERSION}, mobile, mesuré depuis {where}"
    limits = {"performance": (96, "moyenne"), "accessibility": (90, "moyenne"), "best-practices": (90, "basse"), "seo": (90, "basse")}
    for cat, (limit, sev) in limits.items():
        score = data.get("categories", {}).get(cat, {}).get("score")
        if score is None:
            continue
        s = round(score * 100)
        if s < limit:
            rep.add("web", f"web.lighthouse-{cat}", sev, f"Lighthouse {cat} : {s}/100 (objectif {limit})", url, "Voir le rapport Lighthouse détaillé (npx lighthouse --view).")
        else:
            rep.ok(f"Lighthouse {cat} : {s}/100")
    audits = data.get("audits", {})
    # Audits of Lighthouse 13 that answer checklist 1. One that is missing (renamed in a later version) stays "not measured".
    lh = {k: audits[k].get("score") for k in ("color-contrast", "target-size", "image-alt", "image-delivery-insight", "third-party-cookies")
          if k in audits and isinstance(audits[k], dict)}
    if lh.get("color-contrast") == 0:
        rep.add("web", "web.contrast", "moyenne", "Contraste des couleurs insuffisant (WCAG AA)", url, "Corriger les couleurs signalées par Lighthouse.")
    if lh.get("target-size") == 0:
        rep.add("web", "web.touch-targets", "moyenne", "Cibles tactiles trop petites ou trop serrées sur téléphone (Lighthouse)", url,
                "Au moins 24 × 24 px et un espace entre les boutons et les liens.")
    if lh.get("image-alt") == 0:
        rep.add("web", "web.img-alt", "basse", "Images sans texte alternatif, vues par Lighthouse dans la page affichée", url,
                "Ajouter un `alt` qui décrit l'image (`alt=\"\"` si elle est décorative).")
    if isinstance(lh.get("image-delivery-insight"), (int, float)) and lh["image-delivery-insight"] < 0.9:
        rep.add("web", "web.lighthouse-images", "basse", "Images à mieux livrer : format, compression ou dimensions (Lighthouse)", url,
                "Voir « Improve image delivery » dans le rapport Lighthouse.")
    if lh.get("third-party-cookies") == 0:
        rep.add("web", "web.third-party-cookies", "moyenne", "Des cookies tiers sont déposés au chargement de la page (Lighthouse)", url,
                "Ne les déposer qu'après consentement, ou retirer le service qui les dépose.")
    return lh


# -------------------------------------------------------------------------------------------- project: checklist 2

CODE_EXT = {".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".sql", ".rb", ".go", ".dart", ".vue", ".svelte", ".rules", ".csproj"}
MANIFESTS = {"package.json", "composer.json", "requirements.txt", "pyproject.toml", "Pipfile", "pubspec.yaml", "database.rules.json",
             "Gemfile", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts"}
BAAS = re.compile(r"cloud_firestore|firebase_database|firebase_auth|firebase/firestore|firebase/database|@react-native-firebase")
# Servers the kit has no hint for (Rails, Sinatra, Go web frameworks, Spring, ASP.NET): "to check", never "nothing to prove".
OTHER_SERVER = re.compile(r"\b(?:rails|sinatra|gin-gonic|labstack/echo|gofiber|gorilla/mux|go-chi|spring-boot|Microsoft\.AspNetCore|Microsoft\.NET\.Sdk\.Web)\b")
PUBLIC_ENV_SECRET = re.compile(r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD)[A-Z0-9_]*")
SERVER_PACKAGES = {"express", "fastify", "koa", "hono", "@nestjs/core", "next", "nuxt", "@sveltejs/kit", "@remix-run/node", "@hapi/hapi", "firebase-admin"}
RATE_LIMIT = re.compile(r"express-rate-limit|rate-limiter-flexible|@upstash/ratelimit|express-slow-down|@nestjs/throttler|throttle:|RateLimiter::|throttleApi|"
                        r"django[-_]ratelimit|@ratelimit|throttle_classes|DEFAULT_THROTTLE|slowapi|flask[-_]limiter|failed_?logins|locked_?until|"
                        r"too_?many_?attempts|lockout", re.I)
AUTH = re.compile(r"['\"/](?:login|signin|sign-in|register|signup|sign-up|forgot[-_]?password|reset[-_]?password|password/reset|connexion|inscription)(?:\.php)?['\"/?]", re.I)
USER_ID_FROM_REQUEST = re.compile(r"(?:user_?id|userId|owner_?id|ownerId)['\"]?[ \t]*[:=][ \t]*(?:req\.(?:body|query)|request\.(?:data|POST|GET|json|form|args)|"
                                  r"\$request->(?:input|get|post)\(\s*['\"](?:user_?id|owner_?id)|\$_(?:POST|GET|REQUEST)\[['\"](?:user_?id|owner_?id))")
MASS = [(r"protected\s+\$guarded\s*=\s*\[\s*\]", "Laravel : `$guarded = []`, tous les champs sont modifiables"),
        (r"(?:::|->)(?:create|update|fill|forceCreate|forceFill)\(\s*\$request->all\(\)", "Laravel : `create($request->all())`"),
        (r"fields\s*=\s*['\"]__all__['\"]", "Django : `fields = '__all__'`"),
        (r"\.(?:create|update|updateOne|updateMany|findByIdAndUpdate|insert|upsert)\(\s*req\.body\s*[,)]", "Node : `create(req.body)`"),
        (r"new\s+\w+\(\s*req\.body\s*\)", "Node : `new Model(req.body)`"),
        (r"Object\.assign\(\s*[\w.]+\s*,\s*req\.body\s*\)", "Node : `Object.assign(x, req.body)`"),
        (r"\(\s*\*\*\s*request\.(?:json|form|data)\b", "Python : `Model(**request.json)`")]
PAYMENTS = re.compile(r"\"stripe\"|stripe/stripe-php|^[ \t]*stripe\b|paypal|cinetpay|paydunya|fedapay|kkiapay|flutterwave|paystack|lemonsqueezy|paddle", re.I | re.M)
STRIPE_SIGNATURE = re.compile(r"constructEvent|construct_event|verifyHeader|verify_header")
CLIENT_PRICE = re.compile(r"(?:unit_amount|amount|price)[ \t]*[:=][ \t]*(?:req\.body|request\.(?:data|json|POST|form)|\$request->(?:input|get|post)\(|\$_POST)")
OWNERSHIP_TEST = re.compile(r"(?:403|404|forbidden|not.?found|unauthori[sz]ed).{0,400}?(?:other|another|autre|second|user[ _-]?b|attacker|intruder|stranger)|"
                            r"(?:other|another|autre|second|user[ _-]?b|attacker|intruder|stranger).{0,400}?(?:403|404|forbidden|not.?found|unauthori[sz]ed)|"
                            r"\bidor\b|cross[-_ ]?user|other[-_ ]user|another[-_ ]user|autre[-_ ]utilisateur|someone[-_ ]else|\bvictim", re.I | re.S)
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|e2e)(?:/|$)|(?:_test|\.test|\.spec|Test)\.[a-z]+$|(?:^|/)(?:tests?\.py|test_[^/]+\.py)$")


def project_files(root, limit=6000):
    """The project's own source: compiled bundles (minified, hashed names, web assets copied into an app) are skipped."""
    files, budget = [], 60_000_000
    for f in walk(root):
        if f.suffix.lower() in CODE_EXT or f.name in MANIFESTS:
            path = rel(f, root)
            if (f.is_symlink() or "/assets/public/" in f"/{path}" or "/site-packages/" in f"/{path}" or ".min." in f.name
                    or re.search(r"[-.](?=[A-Za-z0-9_]*\d)[A-Za-z0-9_]{8,}\.(?:js|mjs|css)$", f.name)):
                continue
            try:
                text = read_small(f, 1_000_000).decode("utf-8", "replace")
            except (OSError, ValueError):
                continue
            if f.suffix.lower() in (".js", ".mjs", ".cjs") and any(len(line) > 3000 for line in text.splitlines()):
                continue  # minified
            files.append((path, text))
            budget -= len(text)
            if len(files) >= limit or budget <= 0:  # shortcut: very big repositories are read in part only
                break
    return files


def has_server(files):
    """A server of its own: from the dependency files and the imports, never from words found anywhere in the code."""
    for path, text in files:
        name = path.rsplit("/", 1)[-1]
        if name == "package.json":
            try:
                deps = json.loads(text.lstrip("\ufeff")).get("dependencies")  # a BOM, as PowerShell 5.1 writes
            except (ValueError, AttributeError):
                continue
            if isinstance(deps, dict) and set(deps) & SERVER_PACKAGES:
                return True
        elif name == "composer.json" and "laravel/framework" in text or path.endswith(".php"):
            return True
        elif name in ("requirements.txt", "pyproject.toml", "Pipfile") and re.search(r"(?im)^[ \t]*[\"']?(?:django|fastapi|flask|starlette|aiohttp|tornado)\b", text):
            return True
        elif path.endswith(".py") and re.search(r"(?m)^[ \t]*(?:from|import)[ \t]+(?:flask|fastapi|django|starlette|aiohttp)\b", text):
            return True
    return False


def first_lines(files, rx, n=3):
    """`file:line` of the first matches, for the report."""
    out = []
    for path, text in files:
        for m in re.finditer(rx, text):
            out.append(f"{path}:{text.count(chr(10), 0, m.start()) + 1}")
            if len(out) >= n:
                return out
    return out


def checklist2(root, rep):
    """Checklist 2 (security before shipping), point by point. Points 2 to 7 can only be proven by tests: a hint gives
    "À vérifier", a hole found gives "À corriger", never "OK" (decision D-008)."""
    OK, BAD, ASK, NA = "✅ OK", "⚠️ À corriger", "❔ À vérifier", "➖ Sans objet"
    files = project_files(root)
    code = [(p, t) for p, t in files if not TEST_PATH.search(p)]
    tests = [(p, t) for p, t in files if TEST_PATH.search(p)]
    blob = "\n".join(t for _, t in code)
    server = has_server(code)
    supabase = "supabase" in blob.lower()
    firebase_rules = [(p, t) for p, t in files if p.endswith((".rules", "database.rules.json"))]
    rows = []

    # 1. Secrets: proven by the scanners.
    leaked = first_lines(code, PUBLIC_ENV_SECRET)
    if leaked:
        rep.add("projet", "project.public-env-secret", "haute", "Une variable envoyée au navigateur porte un nom de secret (NEXT_PUBLIC_…SECRET, VITE_…PRIVATE…)",
                ", ".join(leaked), "Tout ce qui commence par NEXT_PUBLIC_, VITE_, REACT_APP_… est public : garder le secret côté serveur seulement.")
    secrets = any(f.id.startswith(("secret.", "web.js-secret.")) and f.sev == "critique" or f.id == "mobile.tracked-signing" for f in rep.findings)
    hidden = [k for k, n in rep.ignored.items() if n and touches_secrets(k)]
    gl = str(rep.tools.get("gitleaks", ""))
    if secrets or leaked:
        rows.append(("1. Aucun secret dans le code ni envoyé au navigateur", BAD, "secret ou variable publique au nom secret : voir les constats"))
    elif hidden:
        rows.append(("1. Aucun secret dans le code ni envoyé au navigateur", ASK, f"des secrets ont été écartés ({', '.join(hidden)}) : à justifier"))
    elif gl.startswith(TOOLS["gitleaks"]["version"]):
        rows.append(("1. Aucun secret dans le code ni envoyé au navigateur", OK, f"gitleaks : aucun secret ({gl}) ; aucune variable publique au nom secret"))
    else:
        rows.append(("1. Aucun secret dans le code ni envoyé au navigateur", NA, "gitleaks n'a pas tourné"))
    if not server and not supabase and not firebase_rules:
        manifests = "\n".join(t for p, t in code if p.rsplit("/", 1)[-1] in MANIFESTS or p.endswith(".csproj"))
        baas = BAAS.search(blob) or OTHER_SERVER.search(manifests)
        for label in ("2. Chaque route vérifie le propriétaire", "3. Règles d'accès à la base (RLS)", "4. Schéma strict (affectation de masse)",
                      "5. Paiements vérifiés côté serveur", "6. Limites de débit", "7. Test « A contre B »"):
            rows.append((label, ASK, f"le serveur est un service ({baas.group(0)}) : prouver ses règles d'accès depuis sa console, avec deux comptes")
                         if baas else (label, NA, "pas de serveur ni de base de données dans ce projet"))
        rep.checklists.append((cell(f"Checklist 2 — {root.name}", 120), rows))
        return

    # 2. Ownership: a user id taken from the request is a hole; otherwise only a test proves it.
    trusted = first_lines(code, USER_ID_FROM_REQUEST)
    if trusted:
        rep.add("projet", "project.user-id-from-request", "moyenne", "Un identifiant d'utilisateur semble lu dans la requête au lieu de la session (à vérifier)",
                ", ".join(trusted), "Prendre l'utilisateur de la session (auth()->id(), request.user, req.user), jamais du corps ou de l'URL.")
    rows.append(("2. Chaque route vérifie le propriétaire", BAD if trusted else ASK,
                 "identifiant d'utilisateur lu dans la requête : voir les constats" if trusted
                 else "à prouver par le test du point 7 (le kit ne peut pas suivre chaque route)"))

    # 3. Database access rules.
    sql = "\n".join(t for p, t in code if p.endswith(".sql"))
    tables = {x.lower() for x in re.findall(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?\w+\"?\.)?\"?(\w+)\"?", sql, re.I)}
    rls = {x.lower() for x in re.findall(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?\w+\"?\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", sql, re.I)}
    open_rules = first_lines(firebase_rules, r"allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true|\"\.(?:read|write)\"\s*:\s*true")
    if open_rules:
        rep.add("projet", "project.firebase-open-rules", "critique", "Règles Firebase ouvertes à tous (if true / \".read\": true)", ", ".join(open_rules),
                "Limiter chaque règle à l'utilisateur connecté et à ses propres données (request.auth.uid).")
        rows.append(("3. Règles d'accès à la base (RLS)", BAD, "règles Firebase ouvertes : voir les constats"))
    elif supabase and tables - rls:
        missing = sorted(tables - rls)
        rep.add("projet", "project.rls-missing", "haute", f"{len(missing)} table(s) Supabase sans RLS dans les migrations : {', '.join(missing[:8])}", "migrations SQL",
                "`alter table … enable row level security;` puis des règles limitées à auth.uid().")
        rows.append(("3. Règles d'accès à la base (RLS)", BAD, "tables sans RLS : voir les constats"))
    elif supabase and tables:
        rows.append(("3. Règles d'accès à la base (RLS)", ASK, f"RLS activé sur les {len(tables)} table(s) des migrations : le prouver par une requête d'un autre utilisateur"))
    else:
        rows.append(("3. Règles d'accès à la base (RLS)", ASK, "pas de RLS lisible dans le dépôt : montrer où chaque requête est limitée au propriétaire, et le prouver"))

    # 4. Mass assignment.
    holes = [(label, first_lines(code, rx, 2)) for rx, label in MASS]
    holes = [(label, where) for label, where in holes if where]
    for label, where in holes:
        rep.add("projet", "project.mass-assignment", "moyenne", f"Affectation de masse possible : {label}", ", ".join(where),
                "Valider chaque corps de requête avec un schéma strict qui refuse les champs inconnus ($fillable, serializer avec fields explicites, zod.strict()).")
    rows.append(("4. Schéma strict (affectation de masse)", BAD if holes else ASK,
                 "motif dangereux trouvé : voir les constats" if holes else "aucun motif dangereux connu : montrer le schéma strict de chaque route"))

    # 5. Payments.
    if PAYMENTS.search(blob):
        stripe = re.search(r"\"stripe\"|stripe/stripe-php|^[ \t]*stripe\b", blob, re.I | re.M)
        unsigned = stripe and re.search(r"webhook", blob, re.I) and not STRIPE_SIGNATURE.search(blob)
        price = first_lines(code, CLIENT_PRICE)
        if unsigned:
            rep.add("projet", "project.stripe-webhook-unsigned", "haute", "Webhook Stripe sans vérification de signature visible", "code serveur",
                    "stripe.webhooks.constructEvent(corps brut, en-tête Stripe-Signature, secret du webhook) avant toute action.")
        if price:
            rep.add("projet", "project.client-price", "haute", "Un montant ou un prix semble venir de la requête du client", ", ".join(price),
                    "Chercher le prix sur le serveur à partir de l'identifiant du produit, jamais depuis le navigateur.")
        rows.append(("5. Paiements vérifiés côté serveur", BAD if unsigned or price else ASK,
                     "voir les constats" if unsigned or price else "signature et prix côté serveur à prouver (Mobile Money : vérifier aussi la notification du fournisseur)"))
    else:
        rows.append(("5. Paiements vérifiés côté serveur", NA, "aucun paiement détecté"))

    # 6. Rate limits.
    limiter = RATE_LIMIT.search(blob)
    if limiter:
        rows.append(("6. Limites de débit", ASK, f"limite trouvée ({limiter.group(0)}) : vérifier qu'elle couvre connexion, inscription, mot de passe oublié et les API payantes"))
    elif AUTH.search(blob):
        rep.add("projet", "project.no-rate-limit", "moyenne", "Connexion ou inscription sans limite de débit visible", "code serveur",
                "Limiter connexion, inscription, mot de passe oublié et chaque route qui appelle une API payante (et renvoyer 429).")
        rows.append(("6. Limites de débit", BAD, "aucune limite trouvée : voir les constats"))
    else:
        rows.append(("6. Limites de débit", ASK, "pas de connexion vue : limiter au moins les routes qui appellent une API payante"))

    # 7. The "user A against user B" test.
    proof = [p for p, t in tests if OWNERSHIP_TEST.search(t)]
    if not proof and not AUTH.search(blob):
        rows.append(("7. Test « A contre B »", ASK, "pas de connexion vue : sans comptes, ce test est sans objet ; sinon l'écrire"))
    elif proof:
        rows.append(("7. Test « A contre B »", ASK, f"test probable : {', '.join(proof[:3])} ; le lancer et garder la sortie"))
    else:
        rep.add("projet", "project.no-ownership-test", "moyenne", "Aucun test où un utilisateur B essaie de lire, modifier ou supprimer les données de A",
                "tests", "Écrire ce test : chaque tentative doit répondre 403 ou 404.")
        rows.append(("7. Test « A contre B »", BAD, "aucun test trouvé"))
    rep.checklists.append((cell(f"Checklist 2 — {root.name}", 120), rows))


# ------------------------------------------------------------------------------------------------ GitHub Actions

# Only the fields a stranger writes (titles, bodies, branch names, labels, commit messages, names), not numbers or SHAs.
UNTRUSTED = re.compile(r"\$\{\{[ \t]*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)"
                       r"(?:\.[\w-]+|\[\d+\])*?\.(?:title|body|ref|label|message|name|email|page_name)|head_ref)[ \t]*\}\}")


def injection_lines(text):
    """Lines of `run:` scripts that paste text a stranger controls (titles, branch names…) into the shell."""
    hits, run_indent = [], None
    for line in text.splitlines():
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if run_indent is not None and stripped and indent <= run_indent:
            run_indent = None
        m = re.match(r"-?\s*run\s*:\s*(.*)$", stripped)
        if m:
            run_indent = indent if m.group(1).strip() in ("|", ">", "|-", ">-", "|+", ">+", "") else None
            if (u := UNTRUSTED.search(m.group(1))):
                hits.append(u.group(0))
        elif run_indent is not None and (u := UNTRUSTED.search(line)):
            hits.append(u.group(0))
    return hits


def workflow_checks(root, rep):
    folder = root / ".github" / "workflows"
    if not folder.is_dir():
        return
    count = 0
    for f in sorted(folder.glob("*.y*ml")):
        try:
            text = read_small(f, 1_000_000).decode("utf-8", "replace")
        except (OSError, ValueError):
            continue
        count += 1
        where = rel(f, root)
        unpinned = [m.group(1) for m in re.finditer(r"(?m)^[ \t]*(?:-[ \t]*)?uses:[ \t]*['\"]?([^\s'\"#]+@[^\s'\"#]+)", text)
                    if not re.search(r"@[0-9a-f]{40}$", m.group(1)) and not m.group(1).startswith(("./", "docker://"))]
        if unpinned:
            rep.add("ci", "ci.unpinned-action", "moyenne", f"{len(unpinned)} action(s) épinglée(s) par étiquette et non par commit : {', '.join(unpinned[:3])}", where,
                    "Épingler chaque action sur son SHA complet, avec la version en commentaire (Dependabot les met à jour).")
        if not re.search(r"(?m)^permissions\s*:", text):
            rep.add("ci", "ci.no-permissions", "basse", "Pas de `permissions:` en tête : le jeton du workflow garde les droits par défaut", where,
                    "Ajouter `permissions:` puis `contents: read` en tête, et élargir seulement dans le job qui en a besoin.")
        if re.search(r"permissions\s*:\s*write-all", text):
            rep.add("ci", "ci.write-all", "moyenne", "`permissions: write-all` : le jeton peut tout modifier", where, "Donner seulement les droits nécessaires.")
        if "pull_request_target" in text:
            checkout_pr = bool(re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref", text))
            rep.add("ci", "ci.pull-request-target", "haute" if checkout_pr else "info",
                    "pull_request_target qui récupère le code de la PR : une PR venue d'ailleurs peut lire les secrets" if checkout_pr
                    else "pull_request_target : ne jamais récupérer ni lancer le code de la PR dans ce workflow", where,
                    "Utiliser `pull_request`, ou séparer : un workflow sans secrets pour le code, un autre pour les droits.")
        inj = injection_lines(text)
        if inj:
            rep.add("ci", "ci.script-injection", "haute", f"Texte contrôlé par un tiers collé dans un script ({inj[0]})", where,
                    "Passer la valeur par `env:` (TITLE: ${{ github.event… }}) puis utiliser \"$TITLE\" dans le script.")
        # echo of a secret, line by line; a secret piped to a tool or redirected to a file (base64 -d > key.json) is the usual way.
        if any(re.search(r"\becho\b", line) and (m := re.search(r"\$\{\{[ \t]*secrets\.[^}]*\}\}", line)) and not re.search(r"[|>]", line[m.end():])
               for line in text.splitlines()):
            rep.add("ci", "ci.secret-echo", "haute", "Un secret est écrit dans le journal du workflow (echo)", where,
                    "Ne jamais afficher un secret : GitHub ne masque que la valeur exacte, pas ses transformations.")
    if count:
        rep.tools["workflows"] = f"{count} workflow(s) GitHub Actions relu(s)"


# ---------------------------------------------------------------------------------------------------------- mobile

A = "{http://schemas.android.com/apk/res/android}"
SENSITIVE_PERMS = {"READ_SMS", "SEND_SMS", "RECEIVE_SMS", "QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES",
                   "ACCESS_BACKGROUND_LOCATION", "MANAGE_EXTERNAL_STORAGE", "READ_CALL_LOG", "SYSTEM_ALERT_WINDOW"}


def walk(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            yield pathlib.Path(d) / f


def safe_xml(path):
    data = read_small(path)
    if b"<!ENTITY" in data or b"<!DOCTYPE" in data or b"\x00" in data:  # never needed in Android XML (XXE, entity bombs, UTF-16)
        raise ValueError("DOCTYPE ou ENTITY refusé")
    return ET.fromstring(data)


def is_mobile(root):
    return any(f.name in ("AndroidManifest.xml", "Info.plist", "pubspec.yaml") or f.name.startswith("capacitor.config.") for f in walk(root))


def mobile(root: pathlib.Path, rep: Report):
    files = list(walk(root))
    manifests = [f for f in files if f.name == "AndroidManifest.xml" and "src/main" in f.as_posix()]
    for m in manifests:
        build = next((m.parents[2] / n for n in ("build.gradle", "build.gradle.kts") if (m.parents[2] / n).exists()), None)
        text = build.read_text(encoding="utf-8", errors="replace") if build else ""
        # A library module (generated plugins, SDKs) has no release build or backup policy of its own: only the app has.
        app_module = not build or "com.android.application" in text
        android_manifest(m, root, rep, app_module)
        if build and app_module:
            gradle(build, root, rep)
    for f in files:
        if f.name == "Info.plist":
            ios_plist(f, root, rep)
        elif f.name == "capacitor.config.json" or f.name in ("capacitor.config.ts", "capacitor.config.js"):
            capacitor(f, root, rep)
    tracked_secrets(root, rep)
    if (root / "pubspec.yaml").exists():
        flutter(root, rep)
    if not (manifests or any(f.name == "Info.plist" for f in files)):
        rep.ok("Mobile : aucun projet Android ou iOS trouvé")


def android_manifest(path, root, rep, app_module=True):
    where = rel(path, root)
    try:
        doc = safe_xml(path)
    except (OSError, ET.ParseError, ValueError) as e:
        rep.add("mobile", "mobile.manifest-unreadable", "basse", f"Manifest illisible : {e}", where)
        return
    app = doc.find("application")
    if app is not None:
        g = lambda k: (app.get(A + k) or "").lower()  # noqa: E731
        if g("debuggable") == "true":
            rep.add("mobile", "mobile.debuggable", "haute", "L'application est débogable en production (android:debuggable)", where,
                    "Retirer `android:debuggable` du manifest : Gradle le met seulement en debug.")
        if g("allowBackup") == "true":
            rep.add("mobile", "mobile.allow-backup", "moyenne", "Sauvegarde des données de l'app autorisée (android:allowBackup=\"true\")", where,
                    "`android:allowBackup=\"false\"`, ou des règles `dataExtractionRules` qui excluent les données sensibles.")
        elif app_module and not g("allowBackup") and not g("dataExtractionRules") and not g("fullBackupContent"):
            rep.add("mobile", "mobile.allow-backup-default", "basse", "allowBackup non défini (vaut true par défaut)", where,
                    "Le fixer explicitement (`false` ou des règles d'exclusion).")
        if g("usesCleartextTraffic") == "true":
            rep.add("mobile", "mobile.cleartext", "haute", "Trafic HTTP non chiffré autorisé (usesCleartextTraffic)", where,
                    "Le retirer ; si un domaine précis l'exige, le limiter dans network_security_config.")
        nsc = app.get(A + "networkSecurityConfig")
        if nsc and nsc.startswith("@xml/"):
            network_config(path.parent / "res" / "xml" / (nsc[5:] + ".xml"), root, rep)
        for comp in app:
            kind = comp.tag
            if kind not in ("activity", "activity-alias", "service", "receiver", "provider"):
                continue
            name = comp.get(A + "name") or "?"
            exported = (comp.get(A + "exported") or "").lower() == "true"
            launcher = any(c.get(A + "name") == "android.intent.category.LAUNCHER" for c in comp.iter("category"))
            browsable = any(c.get(A + "name") == "android.intent.category.BROWSABLE" for c in comp.iter("category"))
            if not exported or comp.get(A + "permission"):
                continue
            if kind == "provider":
                rep.add("mobile", "mobile.exported-provider", "haute", f"ContentProvider `{name}` ouvert aux autres apps sans permission", where,
                        "`android:exported=\"false\"`, ou une permission de niveau signature.")
            elif kind in ("service", "receiver"):
                rep.add("mobile", f"mobile.exported-{kind}", "moyenne", f"{kind} `{name}` ouvert aux autres apps sans permission", where,
                        "`android:exported=\"false\"` ou `android:permission`.")
            elif browsable:
                rep.add("mobile", "mobile.deep-link", "basse", f"Lien profond vers `{name}` : toute app ou page web peut l'ouvrir", where,
                        "Valider chaque paramètre reçu ; préférer les App Links vérifiés (`autoVerify`).")
            elif not launcher:
                rep.add("mobile", "mobile.exported-activity", "basse", f"Activité `{name}` ouverte aux autres apps", where,
                        "`android:exported=\"false\"` si elle n'a pas à être lancée de l'extérieur.")
    perms = sorted({(p.get(A + "name") or "").rsplit(".", 1)[-1] for p in doc.iter("uses-permission")} & SENSITIVE_PERMS)
    if perms:
        rep.add("mobile", "mobile.sensitive-permissions", "moyenne", f"Permissions sensibles : {', '.join(perms)}", where,
                "Garder seulement celles qui sont indispensables : Google Play exige de les justifier.")


def network_config(path, root, rep):
    where = rel(path, root)
    try:
        doc = safe_xml(path)
    except (OSError, ET.ParseError, ValueError):
        return
    base = doc.find("base-config")
    if base is not None:
        if (base.get("cleartextTrafficPermitted") or "").lower() == "true":
            rep.add("mobile", "mobile.cleartext", "haute", "HTTP non chiffré autorisé pour tous les domaines", where, "`cleartextTrafficPermitted=\"false\"`.")
        if any(c.get("src") == "user" for c in base.iter("certificates")):
            rep.add("mobile", "mobile.user-certs", "moyenne", "L'app fait confiance aux certificats installés par l'utilisateur (interception facile)", where,
                    "Les réserver à `<debug-overrides>`.")
    for d in doc.iter("domain-config"):
        if (d.get("cleartextTrafficPermitted") or "").lower() == "true":
            doms = ", ".join(x.text or "" for x in d.iter("domain"))
            rep.add("mobile", "mobile.cleartext-domain", "basse", f"HTTP non chiffré autorisé pour : {cell(doms, 80)}", where, "Passer ces domaines en HTTPS.")


def block(text, name):
    m = re.search(name + r"\s*(?:\(\s*\))?\s*\{", text)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        i += 1
    return text[m.end():i - 1]


def gradle(path, root, rep):
    where = rel(path, root)
    try:
        text = read_small(path).decode("utf-8", "replace")
    except (OSError, ValueError):
        return
    text = re.sub(r"(?m)^\s*//.*$", "", text)  # a commented-out line is not configuration (URLs keep their //)
    types = block(text, r"buildTypes")
    rel_block = block(types, r"(?:getByName\(\s*\"release\"\s*\)|release)") if types else None
    if rel_block is None:
        rep.add("mobile", "mobile.no-release-config", "basse", "Pas de configuration `release` dans buildTypes", where,
                "Définir la signature et l'obfuscation (R8) de la version publiée.")
        return
    if re.search(r"signingConfig\s*=?\s*signingConfigs\s*\.\s*(debug|getByName\(\s*\"debug\"\s*\))", rel_block):
        rep.add("mobile", "mobile.debug-signing", "moyenne", "La version release est signée avec la clé de debug", where,
                "Créer une clé d'upload, la garder hors du dépôt (key.properties ignoré) et l'utiliser pour release.")
    if re.search(r"(isDebuggable\s*=\s*true|debuggable\s*=?\s*true)", rel_block):
        rep.add("mobile", "mobile.debuggable", "haute", "La version release est débogable", where, "Retirer `debuggable true`.")
    if not re.search(r"(isMinifyEnabled\s*=\s*true|minifyEnabled\s*=?\s*true)", rel_block):
        rep.add("mobile", "mobile.no-minify", "basse", "Code de la version release non réduit ni obfusqué (R8 désactivé)", where,
                "`minifyEnabled true` et `shrinkResources true` en release (avec les règles ProGuard nécessaires).")


def ios_plist(path, root, rep):
    where = rel(path, root)
    try:
        data = plistlib.loads(read_small(path))  # plistlib refuses entity declarations
    except Exception:  # noqa: BLE001
        return
    ats = data.get("NSAppTransportSecurity") if isinstance(data, dict) else None
    if not isinstance(ats, dict):
        return
    if ats.get("NSAllowsArbitraryLoads") is True:
        rep.add("mobile", "mobile.ats-arbitrary", "haute", "iOS : HTTP non chiffré autorisé partout (NSAllowsArbitraryLoads)", where,
                "Le retirer ; ajouter seulement des exceptions par domaine si c'est indispensable.")
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        rep.add("mobile", "mobile.ats-webcontent", "moyenne", "iOS : HTTP autorisé dans les vues web", where, "Le retirer.")
    for dom, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
            rep.add("mobile", "mobile.ats-domain", "basse", f"iOS : HTTP autorisé pour {dom}", where, "Passer ce domaine en HTTPS.")


def capacitor(path, root, rep):
    where = rel(path, root)
    try:
        text = read_small(path).decode("utf-8", "replace")
    except (OSError, ValueError):
        return
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)  # commented-out configuration is not configuration
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    if path.suffix == ".json":
        try:
            cfg = json.loads(text)
        except ValueError:
            return
        server, android = cfg.get("server") or {}, cfg.get("android") or {}
        flags = {"webdebug": android.get("webContentsDebuggingEnabled") is True, "cleartext": server.get("cleartext") is True,
                 "mixed": android.get("allowMixedContent") is True, "server-url": bool(server.get("url"))}
    else:
        flags = {"webdebug": bool(re.search(r"webContentsDebuggingEnabled\s*:\s*true", text)),
                 "cleartext": bool(re.search(r"cleartext\s*:\s*true", text)),
                 "mixed": bool(re.search(r"allowMixedContent\s*:\s*true", text)),
                 "server-url": bool(re.search(r"\burl\s*:\s*['\"]https?://", text))}
    msgs = {"webdebug": ("haute", "Capacitor : inspection de la vue web activée (webContentsDebuggingEnabled)", "Le mettre à false pour la version publiée."),
            "cleartext": ("moyenne", "Capacitor : HTTP non chiffré autorisé (server.cleartext)", "Le retirer."),
            "mixed": ("moyenne", "Capacitor : contenu mixte HTTP dans HTTPS autorisé", "Le retirer."),
            "server-url": ("haute", "Capacitor : l'app charge un serveur distant (server.url), souvent le serveur de développement", "Le retirer avant de publier.")}
    for k, on in flags.items():
        if on:
            sev, title, fix = msgs[k]
            rep.add("mobile", f"mobile.capacitor-{k}", sev, title, where, fix)


def tracked_secrets(root, rep):
    if not is_git(root):
        return
    files = run(["git", "-C", str(root), "ls-files"], timeout=60).stdout.splitlines()
    for f in files:
        name = f.rsplit("/", 1)[-1]
        if name.endswith((".jks", ".keystore", ".p12", ".mobileprovision")) or name == "key.properties":
            rep.add("mobile", "mobile.tracked-signing", "haute", f"Fichier de signature versionné : {name}", f,
                    "Le retirer du dépôt (git rm --cached), l'ajouter à .gitignore ; si le dépôt est public, changer la clé.")
        elif name == "local.properties":
            rep.add("mobile", "mobile.tracked-local-properties", "moyenne", "local.properties est versionné (il garde souvent des clés)", f,
                    "Le retirer du dépôt et l'ajouter à .gitignore.")
        elif name in ("google-services.json", "GoogleService-Info.plist"):
            rep.add("mobile", "mobile.tracked-firebase", "basse", f"{name} est versionné", f,
                    "Le garder hors du dépôt (modèle .example à la place) et restreindre ses clés dans la console Google.")


def flutter(root, rep):
    exe = shutil.which("flutter")
    if not exe:
        rep.tools["flutter analyze"] = "non lancé : Flutter n'est pas installé"
        return
    try:
        if not (root / ".dart_tool").exists():
            rep.tools["flutter analyze"] = "non lancé : faire `flutter pub get` d'abord (le kit ne télécharge pas les paquets du projet)"
            return
        # --no-pub: nothing is downloaded; the analyzer still runs the project's own analyzer plugins, if it has any.
        r = run([exe, "analyze", "--no-pub", "--no-fatal-infos", "--no-fatal-warnings"], cwd=str(root), timeout=900)
    except (OSError, subprocess.SubprocessError) as e:
        rep.tool_error("flutter analyze", e)
        return
    errors = len(re.findall(r"^\s*error\s+[•-]", r.stdout, re.M))
    rep.tools["flutter analyze"] = last_line(r.stdout)
    if errors:
        rep.add("mobile", "mobile.flutter-errors", "moyenne", f"flutter analyze : {errors} erreur(s)", rel(root, root) or ".", "Corriger les erreurs signalées.")
    else:
        rep.ok("flutter analyze : aucune erreur")


# ------------------------------------------------------------------------------------------------------- self-test

def self_test():
    fails = []

    def check(cond, label):
        print(("PASS " if cond else "FAIL ") + label)
        if not cond:
            fails.append(label)

    # 1. Headers of a good and a bad response.
    import email.message

    def hdrs(pairs):
        m = email.message.Message()
        for k, v in pairs:
            m[k] = v
        return m

    good = hdrs([("Strict-Transport-Security", "max-age=31536000"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                 ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
                 ("Set-Cookie", "XSRF-TOKEN=1; Secure; SameSite=Lax")])
    r = Report()
    header_checks(good, True, r, "good")
    check(not r.findings, "good headers give no finding")
    bad = hdrs([("Server", "Apache/2.4.1"), ("X-Powered-By", "PHP/8.1"), ("Set-Cookie", "sid=1"),
                ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")])
    r = Report()
    header_checks(bad, True, r, "bad")
    for i in ("web.hsts", "web.csp-unsafe", "web.nosniff", "web.clickjacking", "web.server-leak", "web.cookie-secure", "web.cookie-httponly", "web.cookie-samesite"):
        check(i in r.ids(), f"bad headers: {i}")

    # 2. A local site: every check runs against it; the server records every method it receives.
    methods = []
    # Fake secrets, assembled at run time so that no scanner finds them in this file.
    fake_aws = "AKIA" + "SELFTEST" + "0" * 8
    b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    fake_jwt = ".".join([b64({"alg": "HS256", "typ": "JWT"}), b64({"iss": "supabase", "role": "service_role"}), "selftest" * 3])

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="text/html"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Server", "Apache/2.4.1")
            self.send_header("Set-Cookie", "sid=1")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body.encode())

        def parse_request(self):  # records every method, including the ones the handler does not implement
            ok = super().parse_request()
            if ok:
                methods.append(self.command)
            return ok

        def do_HEAD(self):
            if self.path.startswith("/_next/image"):  # like Next.js: HEAD refused, GET served
                self.send(400, "")
            else:
                self.do_GET()

        def do_GET(self):
            port = self.server.server_address[1]
            if self.path == "/big.jpg":  # 600 kB: an image too heavy for a web page
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", "600000")
                self.end_headers()
                if self.command == "GET":
                    self.wfile.write(b"0" * 600000)
                return
            pages = {
                "/": "<html><head><title>t</title><link rel='icon' href='/favicon.ico'><script src='/app.js'></script>"
                     f"<script>gtag('config', 'G-SELFTEST'); var supabase = '{fake_jwt}';</script></head><body><a href='/ok'>ok</a>"
                     "<a href='/missing'>x</a><a href='http://[x'>malformed</a><a href='/away'>away</a><a href='/mentions-legales'>Mentions légales</a>"
                     "<form action='/contact'><input name='email'></form><img src='/big.jpg' alt='big'>"
                     "<img src='/favicon.ico'><img src='/_next/image?url=%2Flogo.png&w=64&q=75' alt='logo'></body></html>",
                "/app.js": f"const key = '{fake_aws}';\n//# sourceMappingURL=app.js.map\n",
                "/app.js.map": '{"version": 3, "sources": ["src/app.ts"]}',
                "/ok": "<html lang='fr'><body>ok</body></html>",
                "/favicon.ico": "icon",
                "/robots.txt": "User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nDisallow: /\nSitemap: /sitemap.xml\n",
                "/sitemap.xml": f"<urlset><url><loc>http://127.0.0.1:{port}/ok</loc></url><url><loc>http://127.0.0.1:{port}/gone</loc></url>"
                                "<url><loc>http://169.254.169.254/latest/meta-data/</loc></url></urlset>",
                "/.env": "APP_ENV=selftest\nDEBUG=true\n",
            }
            if self.path == "/away":  # an open redirect towards a cloud metadata address
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
            elif self.path in ("/missing", "/gone"):
                self.send(404, "not found")
            elif self.path in pages:
                ctype = ("text/plain" if self.path in ("/robots.txt", "/.env", "/favicon.ico") else "application/xml" if self.path.endswith(".xml")
                         else "application/javascript" if ".js" in self.path else "text/html")
                self.send(200, pages[self.path], ctype)
            else:
                self.send(200, pages["/"])  # answers every address: a soft 404

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        r = Report()
        web(site + "/", r, client=Web(delay=0))
        away = Report()
        web(site + "/away", away, client=Web(delay=0))
    finally:
        srv.shutdown()
    for i in ("web.no-https", "web.csp", "web.server-leak", "web.cookie-httponly", "web.exposed-file", "web.sitemap-broken",
              "web.soft-404", "web.broken-link", "web.img-alt", "web.html-lang", "web.viewport", "web.touch-icon"):
        check(i in r.ids(), f"local site: {i}")
    check("web.robots" not in r.ids() and "web.favicon" not in r.ids(), "local site: robots.txt (relative Sitemap:) and favicon found")
    check("web.robots-blocks-all" not in r.ids(), "local site: blocking one robot is not blocking the site")
    check(not r.errors, f"local site: no step crashed, even on a malformed link ({r.tools})")
    check(set(methods) <= {"GET", "HEAD"} and methods, f"local site: only GET and HEAD were sent ({sorted(set(methods))})")
    check(not any("/missing" in f.where and f.sev != "moyenne" for f in r.findings), "local site: a broken internal link is 'moyenne'")
    check(not any("169.254" in f.where for f in r.findings), "local site: a sitemap entry on another host is never requested")
    check(not any("_next/image" in f.where for f in r.findings), "local site: an image that refuses HEAD but serves GET is not broken")
    for i in ("web.js-secret.aws", "web.js-secret.supabase-service-role", "web.source-map", "web.cookie-consent", "web.privacy-link",
              "web.image-heavy", "web.security-txt"):
        check(i in r.ids(), f"local site: {i}")
    check("web.terms-link" not in r.ids() and "web.analytics" not in r.ids(), "local site: the legal notice link and Google Analytics are seen")
    text = r.markdown() + json.dumps(r.to_json())
    check(fake_aws not in text and fake_jwt not in text, "local site: a secret found in JavaScript is never printed")
    rows = {p.split(".")[0]: s for p, s, _ in (r.checklists[0][1] if r.checklists else [])}
    check(len(rows) == 19 and rows["3"].startswith("⚠️") and rows["10"].startswith("➖") and rows["15"].startswith("❔") and rows["13"].startswith("⚠️"),
          f"local site: checklist 1 has its 19 points with the right states ({rows.get('3')}, {rows.get('10')}, {rows.get('15')})")
    check("web.redirect-offsite" in away.ids() and not away.errors, "a redirect to another host stops the check, nothing is sent there")
    w = Web(delay=0)
    w.scope(site)
    for target, ext in (("http://169.254.169.254/", False), ("http://10.0.0.1/", True), ("ftp://127.0.0.1/", False)):
        try:
            w.fetch(target, external=ext)
            refused = False
        except ValueError:
            refused = True
        check(refused, f"refused without any connection: {target} (external={ext})")
    check(Web(cap=0).status(site) is None, "a link past the request cap is 'not checked', never 'broken'")
    check(robots_blocks_all("User-agent: *\nDisallow: /\n") and not robots_blocks_all("User-agent: *\nDisallow: /admin\n"),
          "robots.txt parser: whole site versus one folder")
    check("\x1b" not in cell("evil\x1b[2Jheader"), "terminal escape sequences are removed from the report")

    # 3. Mobile fixtures.
    fx = HERE / "selftest-fixture" / "mobile"
    r = Report()
    mobile(fx, r)
    for i in ("mobile.debuggable", "mobile.allow-backup", "mobile.cleartext", "mobile.user-certs", "mobile.exported-provider",
              "mobile.exported-receiver", "mobile.deep-link", "mobile.sensitive-permissions", "mobile.debug-signing", "mobile.no-minify",
              "mobile.ats-arbitrary", "mobile.capacitor-webdebug", "mobile.capacitor-server-url"):
        check(i in r.ids(), f"mobile fixture: {i}")
    check(not any("MainActivity" in f.title for f in r.findings), "mobile fixture: the launcher activity is not flagged")
    if is_git(HERE):
        check("mobile.tracked-signing" in r.ids(), "mobile fixture: tracked key.properties found")
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        bomb = d / "AndroidManifest.xml"
        for label, data in (("an XML entity declaration", '<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "aaaa">]><manifest>&a;</manifest>'.encode()),
                            ("a UTF-16 manifest (hides its DOCTYPE)", '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE m><manifest/>'.encode("utf-16"))):
            bomb.write_bytes(data)
            r = Report()
            android_manifest(bomb, d, r)
            check("mobile.manifest-unreadable" in r.ids(), f"{label} is refused")
        (d / "capacitor.config.ts").write_text("const config = {\n  appId: 'x',\n  // server: { url: 'http://192.168.1.10:5173', cleartext: true },\n"
                                               "  /* android: { webContentsDebuggingEnabled: true } */\n};\nexport default config;\n", encoding="utf-8")
        (d / "Info.plist").write_bytes(plistlib.dumps(["not", "a", "dict"]))
        r = Report()
        capacitor(d / "capacitor.config.ts", d, r)
        ios_plist(d / "Info.plist", d, r)
        check(not r.findings, "commented-out Capacitor settings and an unusual Info.plist give no finding and no crash")

    # 4. --ignore, exit codes, report.
    r = Report(ignore={"web.csp": "self-test reason", "mobile.*": "self-test reason"})
    r.add("web", "web.csp", "moyenne", "x")
    r.add("mobile", "mobile.debuggable", "haute", "x")
    r.add("web", "web.hsts", "basse", "x")
    check(r.ids() == {"web.hsts"} and sum(r.ignored.values()) == 2 and "self-test reason" in r.markdown(),
          "ignored findings: exact ids and prefixes ending in *, listed with their reason")
    prev = {"date": "2026-01-01 00:00", "findings": [{"id": "web.hsts", "where": ""}, {"id": "web.csp", "where": "x"}]}
    r.since = compare(prev, r)
    check(r.since["new"] == [] and r.since["fixed"] == ["web.csp — x"] and "1 corrigé(s)" in r.markdown(), "comparison with the previous report")
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        # Written with a BOM, as PowerShell 5.1 does.
        (d / CONFIG).write_bytes(b"\xef\xbb\xbf" + json.dumps({"urls": ["http://192.168.1.10/"], "ignore": {"mobile.debuggable": "fixture app",
                                                                                                     "web.js-secret.google": "key restricted to the site"}}).encode())
        rc = Report()
        cfg = load_config(d, rc)
        check(rc.ignore == {"mobile.debuggable": "fixture app", "web.js-secret.google": "key restricted to the site"} and not rc.errors,
              "settings file: ignores with their reason, even with a BOM")
        check(config_urls(cfg, rc) == [] and "web.config-url-refused" in rc.ids(), "settings file: a local-network address is never checked")
        for bad in ({"ignore": {"web.csp": " "}}, {"ignore": {"*": "everything"}}, {"ignore": {"secret.generic-api-key": "x"}},
                    {"ignore": {"web.*": "x"}}, {"ignore": {"web.js-secret.aws": "x"}}, {"lighthouse": True}):
            (d / CONFIG).write_text(json.dumps(bad), encoding="utf-8")
            rc = Report()
            load_config(d, rc)
            check(rc.errors == ["réglages"] and not rc.ignore, f"settings file refused: {json.dumps(bad)}")
    check(r.exit_code("haute") == 0 and r.exit_code("basse") == 1, "exit code follows --fail-on")
    check("| basse | 1 |" in r.markdown() and json.dumps(r.to_json()), "report renders in Markdown and JSON")
    # 5. Secret patterns: library constants are not secrets, and a crafted script cannot make the search slow.
    r = Report()
    begin = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5
    front_secrets((f"var h = '{begin}\\n' + body; var s = 'xoxo-hugs-and-kisses-to-everyone';"
                   " var x = 'the-sk-" + "a" * 60 + "';").encode(), "lib.js", set(), r)
    check(not r.findings, f"no secret found in library constants ({sorted(r.ids())})")
    t0 = time.monotonic()
    front_secrets(b"-eyJ" * 250_000 + b"x" * 1000 + b"-sk-ant-" * 100_000, "crafted.js", set(), r)
    check(time.monotonic() - t0 < 5, f"a crafted 1.8 MB script is searched quickly ({time.monotonic() - t0:.1f} s)")
    # 6. Checklist 1 never says OK for a step that did not run, and the antivirus note does not fail point 4.
    site = {"home": "https://x.test/", "origin": "https://x.test", "html": [], "inline_js": [], "js_text": [], "scripts": {"https://x.test/a.js"},
            "images": set(), "anchors": [], "hreflangs": set(), "forms": 0, "spa": False, "lang": "fr", "trackers": [], "cookieless": [],
            "consent": False, "captcha": False, "privacy": True, "terms": True, "measurement": ["Plausible"], "scripts_read": 0, "scripts_total": 1}
    r = Report()
    r.tools["lighthouse"] = "non lancé : Node.js introuvable"
    note = Finding("web", "web.tls-intercepted", "info", "antivirus")
    checklist1(site, [note], [], True, r, ["web (images)"])
    rows = {p.split(".")[0]: s for p, s, _ in r.checklists[0][1]}
    check(rows["4"].startswith("✅") and rows["10"].startswith("➖") and rows["3"].startswith("❔") and rows["9"].startswith("❔"),
          f"checklist 1: antivirus note, Lighthouse not run, JavaScript not read ({rows['4']}, {rows['10']}, {rows['3']}, {rows['9']})")
    check(compare({"findings": [{"id": "x"}, "junk"]}, Report())["fixed"] == ["x — None"], "comparison tolerates an incomplete history file")
    # 7. Checklist 2 on small projects: a hole is "À corriger", a hint is "À vérifier", never "OK" for points 2 to 7.
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / "package.json").write_text('{"dependencies": {"express": "5.0.0", "stripe": "17.0.0"}}', encoding="utf-8")
        (d / "server.js").write_text("app.post('/login', login);\napp.post('/webhook', (req, res) => handle(req.body));\n"
                                     "const userId = req.body.userId;\nOrder.create(req.body);\nstripe.charges.create({ amount: req.body.amount });\n"
                                     "const key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n", encoding="utf-8")
        (d / "migrations").mkdir()
        (d / "migrations" / "001.sql").write_text("create table profiles (id uuid);\ncreate table todos (id uuid);\n"
                                                  "alter table profiles enable row level security;\n", encoding="utf-8")
        r = Report()
        r.tools["gitleaks"] = TOOLS["gitleaks"]["version"] + ", tout l'historique git"
        checklist2(d, r)
        rows = {pt.split(".")[0]: s for pt, s, _ in r.checklists[0][1]}
        check(all(rows[k].startswith("⚠") for k in "1234567"), f"checklist 2: every hole of the fixture project is found ({rows})")
        for i in ("project.public-env-secret", "project.user-id-from-request", "project.rls-missing", "project.mass-assignment",
                  "project.stripe-webhook-unsigned", "project.client-price", "project.no-rate-limit", "project.no-ownership-test"):
            check(i in r.ids(), f"checklist 2: {i}")
        (d / "server.js").write_text("const limiter = require('express-rate-limit');\napp.post('/login', limiter, login);\n"
                                     "stripe.webhooks.constructEvent(raw, sig, secret);\n", encoding="utf-8")
        (d / "migrations" / "002.sql").write_text("alter table todos enable row level security;\n", encoding="utf-8")
        (d / "tests").mkdir()
        (d / "tests" / "ownership.test.js").write_text("test('user B cannot read the todo of user A', async () => { expect(res.status).toBe(404) })",
                                                       encoding="utf-8")
        r = Report()
        r.tools["gitleaks"] = TOOLS["gitleaks"]["version"] + ", tout l'historique git"
        checklist2(d, r)
        rows = {pt.split(".")[0]: s for pt, s, _ in r.checklists[0][1]}
        check(rows["1"].startswith("✅") and all(rows[k].startswith("❔") for k in "234567"),
              f"checklist 2: with the protections in place, points 2 to 7 stay 'À vérifier', never 'OK' ({rows})")
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / "sort.py").write_text("def bubble(a):\n    return sorted(a)\n", encoding="utf-8")
        r = Report()
        checklist2(d, r)
        check(all(s.startswith("➖") for _, s, _ in r.checklists[0][1][1:]), "checklist 2: a library without a server has nothing to prove")
        (d / "pubspec.yaml").write_text("dependencies:\n  cloud_firestore: ^5.0.0\n", encoding="utf-8")
        r = Report()
        checklist2(d, r)
        check(all(s.startswith("❔") for _, s, _ in r.checklists[0][1][1:]), "checklist 2: an app on Firebase must prove its rules")
    # 8. GitHub Actions workflows.
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / ".github" / "workflows").mkdir(parents=True)
        (d / ".github" / "workflows" / "bad.yml").write_text(
            "on: pull_request_target\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: |\n          echo \"${{ github.event.pull_request.title }}\"\n"
            "      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n", encoding="utf-8")
        (d / ".github" / "workflows" / "good.yml").write_text(
            "on: push\npermissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-latest\n    env:\n      TITLE: ${{ github.event.head_commit.message }}\n"
            "    steps:\n      - uses: actions/checkout@" + "a" * 40 + " # v5\n      - run: echo \"$TITLE\"\n", encoding="utf-8")
        r = Report()
        workflow_checks(d, r)
        for i in ("ci.unpinned-action", "ci.no-permissions", "ci.pull-request-target", "ci.script-injection", "ci.secret-echo"):
            check(any(f.id == i and f.where.endswith("bad.yml") for f in r.findings), f"workflows: {i}")
        check(not any(f.where.endswith("good.yml") for f in r.findings), "workflows: a pinned workflow that passes text through env is clean")
    # 8b. Crafted inputs stay fast, and the usual safe patterns are not flagged.
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / ".github" / "workflows").mkdir(parents=True)
        (d / ".github" / "workflows" / "crafted.yml").write_text("\n" * 200_000 + " " * 50_000 + "uses", encoding="utf-8")
        (d / ".github" / "workflows" / "usual.yml").write_text(
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo \"${{ secrets.GOOGLE_SERVICES }}\" | base64 -d > android/app/google-services.json\n"
            "      - run: echo \"PR ${{ github.event.pull_request.number }} at ${{ github.event.pull_request.head.sha }}\"\n", encoding="utf-8")
        (d / "requirements.txt").write_text("\n" * 200_000 + " " * 50_000 + "x", encoding="utf-8")
        (d / "app.py").write_text("\n" * 200_000 + " " * 50_000 + "x", encoding="utf-8")
        (d / "db.sql").write_text('create table "public"."profiles" (id uuid);\nalter table "public"."profiles" enable row level security;\n'
                                  "-- supabase\n", encoding="utf-8")
        r = Report()
        t0 = time.monotonic()
        workflow_checks(d, r)
        checklist2(d, r)
        check(time.monotonic() - t0 < 5, f"crafted workflow and code files are read quickly ({time.monotonic() - t0:.1f} s)")
        check(not any(f.where.endswith("usual.yml") for f in r.findings), "a secret piped to a file and PR numbers or SHAs are not flagged")
        check("project.rls-missing" not in r.ids(), "Supabase tables with a quoted schema are matched with their RLS")
    # 9. The HTML report escapes everything and runs nothing.
    r = Report()
    r.targets.append("https://x.test/<script>alert(1)</script>")
    r.add("web", "web.csp", "moyenne", "<img src=x onerror=alert(1)>", "<script>alert(2)</script>", "fix")
    r.checklists.append(("Checklist 1 — <b>x</b>", [("1. <i>p</i>", "✅ OK", "<svg onload=alert(3)>")]))
    page = html_report(r)
    check("<script" not in page and "onerror=" not in page.replace("onerror=alert(1)&gt;", "") and "&lt;img src=x" in page
          and "default-src 'none'" in page, "HTML report: every text is escaped and the page may load nothing")
    print(f"\n{'OK' if not fails else 'ÉCHEC'} : {len(fails)} échec(s).")
    return 1 if fails else 0


# ------------------------------------------------------------------------------------------------------------ main

COMMANDS = ("auto", "scan", "web", "mobile", "setup")


CONFIG = ".security-kit.json"
SECRET_IDS = ("secret.", "web.js-secret.")


def read_small(path, limit=5_000_000):
    """A file of the scanned project, refused if it is a link (a link to /dev/zero would hang the run) or too big."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError(f"fichier refusé (lien, pas un fichier ou plus de {limit // 1_000_000} Mo) : {path.name}")
    return path.read_bytes()


def touches_secrets(rule):
    """True when an ignore rule could hide a secret. A real secret is revoked, never ignored; only a Google key restricted
    to its site and API may be accepted in a browser, with its reason."""
    if rule == "web.js-secret.google":
        return False
    prefix = rule[:-1] if rule.endswith("*") else rule
    return any(s.startswith(prefix) or prefix.startswith(s) for s in SECRET_IDS)


def load_config(root, rep):
    """The project's own settings: its live sites and the findings proven harmless, each with its reason.
    {"urls": ["https://example.org"], "ignore": {"web.robots-blocks-all": "demo site, not to be indexed"}}"""
    p = root / CONFIG
    if not p.exists() and not p.is_symlink():
        return {}
    try:
        cfg = json.loads(read_small(p, 100_000).decode("utf-8-sig"))  # utf-8-sig: PowerShell 5.1 writes a BOM
        if not isinstance(cfg, dict):
            raise ValueError("le fichier doit contenir un objet JSON")
        unknown = set(cfg) - {"urls", "ignore"}
        if unknown:
            raise ValueError(f"clé inconnue : {', '.join(sorted(unknown))} (attendu : urls, ignore)")
        ign, urls = cfg.get("ignore", {}), cfg.get("urls", [])
        if not isinstance(ign, dict) or not all(isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip() for k, v in ign.items()):
            raise ValueError("`ignore` associe chaque contrôle à sa raison, un texte non vide")
        hidden = [k for k in ign if touches_secrets(k)]
        if hidden:
            raise ValueError(f"un secret ne s'écarte pas, il se révoque : {', '.join(hidden)}")
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            raise ValueError("`urls` est une liste d'adresses")
    except (OSError, ValueError) as e:
        rep.tool_error("réglages", f"{CONFIG} invalide : {cell(e, 200)}")
        return {}
    rep.ignore.update(ign)
    rep.tools["réglages"] = f"{CONFIG} : {len(urls)} site(s), {len(ign)} contrôle(s) écarté(s) avec leur raison"
    return cfg


def config_urls(cfg, rep):
    """A settings file is part of the repository: it may only point the kit at public sites, never at the local network."""
    keep = []
    for u in cfg.get("urls", []):
        try:
            host = urllib.parse.urlsplit(u).hostname if u.startswith(("http://", "https://")) else None
        except ValueError:
            host = None
        if host and public_host(host):
            keep.append(u)
        else:
            rep.add("web", "web.config-url-refused", "info", f"Adresse de {CONFIG} non contrôlée (pas une adresse publique) : {cell(u, 80)}", CONFIG,
                    "Pour un site local, passer l'adresse avec --url.")
    return keep


def default_out(targets, cmd="auto"):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{cmd}-{targets[0] if targets else 'rapport'}").strip("-")[-60:]
    return HOME / "reports" / f"{slug}-{datetime.datetime.now():%Y%m%d-%H%M%S}.md"


def previous_report(out):
    """The latest earlier JSON report of the same command and target, in the default report folder."""
    if out.parent != HOME / "reports":
        return None
    slug = out.stem[:-16]  # without -YYYYmmdd-HHMMSS; the slug only holds [A-Za-z0-9._-], safe in a glob
    earlier = sorted(p for p in out.parent.glob(f"{slug}-*.json") if p.stem[:-16] == slug and p.stem < out.stem)
    try:
        data = json.loads(earlier[-1].read_text(encoding="utf-8")) if earlier else None
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None



def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
    if argv[:1] == ["--version"]:
        print(f"security-kit {VERSION}")
        return 0
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help")):
        argv.insert(0, "auto")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--out", help="report file (default: ~/.security-kit/reports/…)")
    common.add_argument("--json", action="store_true", help="print the report as JSON on stdout")
    common.add_argument("--fail-on", default="haute", choices=LEVELS + ["never"], help="lowest level that fails (exit 1)")
    common.add_argument("--ignore", action="append", default=[], help="finding id proven harmless (prefix* allowed)")
    common.add_argument("--max-pages", type=int, default=20, help="pages crawled per site")
    common.add_argument("--external", action="store_true", help="also check links to other sites")
    common.add_argument("--lighthouse", action="store_true", help="also run Lighthouse (Node.js and Chrome needed)")
    common.add_argument("--open", action="store_true", help="open the HTML report in the browser")
    ap = argparse.ArgumentParser(prog="kit.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("auto", parents=[common], help="detect and run everything that applies")
    a.add_argument("path", nargs="?", default=".")
    a.add_argument("--url", action="append", default=[], help="live site of this project (repeatable)")
    sub.add_parser("scan", parents=[common]).add_argument("path", nargs="?", default=".")
    sub.add_parser("mobile", parents=[common]).add_argument("path", nargs="?", default=".")
    sub.add_parser("web", parents=[common]).add_argument("urls", nargs="+")
    s = sub.add_parser("setup")
    s.add_argument("--semgrep", action="store_true", help="also install Semgrep in its own virtual environment")
    args = ap.parse_args(argv)
    if args.cmd == "setup":
        setup(args.semgrep)
        return 0
    hidden = [i for i in args.ignore if touches_secrets(i)]
    if hidden:
        ap.error(f"un secret ne s'écarte pas, il se révoque : {', '.join(hidden)}")
    rep = Report({i: "--ignore (ligne de commande)" for i in args.ignore})
    out = pathlib.Path(args.out).resolve() if args.out else None
    root = pathlib.Path(getattr(args, "path", ".")).resolve()
    HOME.mkdir(parents=True, exist_ok=True)
    os.chdir(HOME)  # Windows runs a program found in the current folder before PATH: never from the scanned project
    urls, lighthouse, from_config = list(getattr(args, "urls", None) or getattr(args, "url", None) or []), args.lighthouse, []
    if args.cmd in ("auto", "scan", "mobile"):
        if not root.is_dir():
            ap.error(f"dossier introuvable : {root}")
        rep.targets.append(str(root))
        cfg = load_config(root, rep)
        if args.cmd == "auto":
            from_config = [u for u in config_urls(cfg, rep) if u not in urls]
        if args.cmd in ("auto", "scan"):
            scan(root, rep)
            workflow_checks(root, rep)
        if args.cmd == "mobile" or (args.cmd == "auto" and is_mobile(root)):
            mobile(root, rep)
    for url in urls:
        web(url, rep, args.max_pages, args.external, lighthouse)
    for url in from_config:  # from a file of the repository: every request re-checks that the address is still public
        web(url, rep, args.max_pages, args.external, lighthouse, client=Web(public_only=True))
    if args.cmd in ("auto", "scan"):
        checklist2(root, rep)  # last: point 1 also counts the secrets found in the sites' JavaScript and the app
    out = out or default_out(rep.targets, args.cmd)
    previous = previous_report(out)
    if previous:
        rep.since = compare(previous, rep)
    md = rep.markdown()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    page = None
    if not args.out:  # HTML and history in the kit's own folder only: --out is the caller's place, nothing else is written there
        page = out.with_suffix(".html")
        page.write_text(html_report(rep), encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(rep.to_json(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(rep.to_json(), indent=2, ensure_ascii=False))
    else:
        print(md)
        print(f"Rapport écrit dans {out}" + (f"\nVersion à lire dans le navigateur : {page}" if page else ""))
    if args.open and page:
        webbrowser.open(page.as_uri())
    if args.out and is_git(out.parent):
        print("Attention : ce rapport est dans un dépôt git. Ne le commitez pas si le dépôt est public (il donne des emplacements).",
              file=sys.stderr)
    return rep.exit_code(args.fail_on)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

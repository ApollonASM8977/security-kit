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
import xml.etree.ElementTree as ET
import zipfile

VERSION = "1.1.0"
HERE = pathlib.Path(__file__).resolve().parent
HOME = pathlib.Path(os.environ.get("SECURITY_KIT_HOME") or pathlib.Path.home() / ".security-kit")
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
    def __init__(self, ignore=()):
        self.findings: list[Finding] = []
        self.passed: list[str] = []
        self.tools: dict[str, str] = {}
        self.errors: list[str] = []
        self.targets: list[str] = []
        self.ignore = [i for i in ignore if i]
        self.ignored = 0

    def add(self, area, id_, sev, title, where="", fix=""):
        if any(id_ == i or id_.startswith(i.rstrip("*")) and i.endswith("*") for i in self.ignore):
            self.ignored += 1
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
                "ignored": self.ignored, "findings": [dataclasses.asdict(f) for f in self.sorted()], "passed": self.passed}

    def sorted(self):
        return sorted(self.findings, key=lambda f: (LEVELS.index(f.sev), f.area, f.id, f.where))

    def markdown(self):
        c = self.counts()
        out = ["# Rapport security-kit", "",
               f"Cible : {', '.join(f'`{t}`' for t in self.targets)} — le {now()} — security-kit {VERSION}.", "",
               "| Gravité | Nombre |", "|---|---|"] + [f"| {lvl} | {c[lvl]} |" for lvl in LEVELS]
        if self.ignored:
            out.append(f"| ignorés (--ignore) | {self.ignored} |")
        out += ["", "## Outils", "", "| Outil | État |", "|---|---|"] + [f"| {k} | {v} |" for k, v in self.tools.items()]
        if self.findings:
            out += ["", "## Constats, du plus grave au moins grave", "", "| Gravité | Domaine | Contrôle | Où | Que faire |", "|---|---|---|---|---|"]
            out += [f"| {f.sev} | {f.area} | {cell(f.title)} (`{cell(f.id, 80)}`) | {cell(f.where) or '-'} | {cell(f.fix, 220) or '-'} |"
                    for f in self.sorted()]
        if self.passed:
            out += ["", "## Contrôles réussis", ""] + [f"- {p}" for p in self.passed]
        return "\n".join(out) + "\n"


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
    except (ValueError, OSError):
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

    def __init__(self, delay=0.15, cap=400):
        self.delay, self.cap, self.count, self.hosts = delay, cap, 0, set()

    def scope(self, url):
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        bare = host[4:] if host.startswith("www.") else host
        self.hosts |= {bare, "www." + bare}

    def in_scope(self, url):
        try:
            return (urllib.parse.urlsplit(url).hostname or "").lower() in self.hosts
        except ValueError:
            return False

    def fetch(self, url, method="GET", limit=2_000_000, external=False):
        if method not in ("GET", "HEAD"):
            raise ValueError("security-kit only sends GET and HEAD")
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"adresse refusée : {cell(url, 80)}")
        if not self.in_scope(url) and not (external and public_host(u.hostname)):
            raise ValueError(f"hors du site contrôlé : {u.hostname}")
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
                         headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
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
        self.img_no_alt, self.lang, self.title = 0, None, False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "img":
            self.img_no_alt += "alt" not in a
            if a.get("src"):
                self.resources.append(a["src"])
        elif tag in ("script", "iframe", "source", "video", "audio", "embed") and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "link" and a.get("href"):
            rel_ = a.get("rel", "").lower().split()
            if "icon" in rel_ or "apple-touch-icon" in rel_:
                self.icons.append((rel_, a["href"]))
            if set(rel_) & {"stylesheet", "icon", "apple-touch-icon", "manifest", "preload"}:
                self.resources.append(a["href"])
        elif tag == "meta" and a.get("name"):
            self.meta[a["name"].lower()] = a.get("content", "")
        elif tag == "title":
            self.title = True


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
    phase("fichiers exposés", exposed_files, w, home, rep)
    phase("robots, sitemap, 404, icônes", seo_checks, w, home, rep)
    phase("liens", crawl, w, home, rep, max_pages, external)
    if lighthouse:
        run_lighthouse(home.url, rep)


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
    r = w.fetch(urllib.parse.urljoin(base, f"/security-kit-404-{int(time.time())}"))
    if r.status == 404:
        rep.ok("Une page inexistante répond 404")
    elif r.status == 200:
        rep.add("web", "web.soft-404", "moyenne", "Une page inexistante répond 200 au lieu de 404", r.url,
                "Renvoyer un vrai statut 404 avec une page 404 personnalisée (dans chaque langue).")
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


def crawl(w, home, rep, max_pages, external):
    seen_pages, queue, checked, skipped, pages = {home.url}, [home], {}, 0, 0
    https = home.url.startswith("https://")
    while queue:
        resp = queue.pop(0)
        pages += 1
        p = parse(resp)
        where = resp.url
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
        try:
            r = run(cmd + ["--yes", f"lighthouse@{LIGHTHOUSE_VERSION}", url, "--output=json", f"--output-path={out}", "--quiet",
                           "--chrome-flags=--headless=new", "--only-categories=performance,accessibility,best-practices,seo"], timeout=900)
            data = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            rep.tool_error("lighthouse", e)
            return
    if r.returncode:
        rep.tool_error("lighthouse", last_line(r.stderr))
        return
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
    if data.get("audits", {}).get("color-contrast", {}).get("score") == 0:
        rep.add("web", "web.contrast", "moyenne", "Contraste des couleurs insuffisant (WCAG AA)", url, "Corriger les couleurs signalées par Lighthouse.")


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
    data = path.read_bytes()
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
    text = path.read_text(encoding="utf-8", errors="replace")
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
        with open(path, "rb") as f:
            data = plistlib.load(f)  # plistlib refuses entity declarations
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
    text = path.read_text(encoding="utf-8", errors="replace")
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
            pages = {
                "/": "<html><head><title>t</title><link rel='icon' href='/favicon.ico'></head><body><a href='/ok'>ok</a>"
                     "<a href='/missing'>x</a><a href='http://[x'>malformed</a><a href='/away'>away</a>"
                     "<img src='/favicon.ico'><img src='/_next/image?url=%2Flogo.png&w=64&q=75' alt='logo'></body></html>",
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
                ctype = "text/plain" if self.path in ("/robots.txt", "/.env", "/favicon.ico") else "application/xml" if self.path.endswith(".xml") else "text/html"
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
    r = Report(ignore=["web.csp", "mobile.*"])
    r.add("web", "web.csp", "moyenne", "x")
    r.add("mobile", "mobile.debuggable", "haute", "x")
    r.add("web", "web.hsts", "basse", "x")
    check(r.ids() == {"web.hsts"} and r.ignored == 2, "--ignore drops exact ids and prefixes ending in *")
    check(r.exit_code("haute") == 0 and r.exit_code("basse") == 1, "exit code follows --fail-on")
    check("| basse | 1 |" in r.markdown() and json.dumps(r.to_json()), "report renders in Markdown and JSON")
    print(f"\n{'OK' if not fails else 'ÉCHEC'} : {len(fails)} échec(s).")
    return 1 if fails else 0


# ------------------------------------------------------------------------------------------------------------ main

COMMANDS = ("auto", "scan", "web", "mobile", "setup")


def default_out(targets):
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", targets[0] if targets else "rapport").strip("-")[-60:]
    return HOME / "reports" / f"{slug}-{datetime.datetime.now():%Y%m%d-%H%M%S}.md"


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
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
    rep = Report(args.ignore)
    out = pathlib.Path(args.out).resolve() if args.out else None
    root = pathlib.Path(getattr(args, "path", ".")).resolve()
    HOME.mkdir(parents=True, exist_ok=True)
    os.chdir(HOME)  # Windows runs a program found in the current folder before PATH: never from the scanned project
    if args.cmd in ("auto", "scan", "mobile"):
        if not root.is_dir():
            ap.error(f"dossier introuvable : {root}")
        rep.targets.append(str(root))
        if args.cmd in ("auto", "scan"):
            scan(root, rep)
        if args.cmd == "mobile" or (args.cmd == "auto" and is_mobile(root)):
            mobile(root, rep)
    for url in getattr(args, "urls", None) or getattr(args, "url", None) or []:
        web(url, rep, args.max_pages, args.external, args.lighthouse)
    md = rep.markdown()
    out = out or default_out(rep.targets)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    if args.json:
        print(json.dumps(rep.to_json(), indent=2, ensure_ascii=False))
    else:
        print(md)
        print(f"Rapport écrit dans {out}")
    if args.out and is_git(out.parent):
        print("Attention : ce rapport est dans un dépôt git. Ne le commitez pas si le dépôt est public (il donne des emplacements).",
              file=sys.stderr)
    return rep.exit_code(args.fail_on)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

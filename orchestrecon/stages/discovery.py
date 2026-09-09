"""M3 recon-expansion stages: tech-detect, subdomain-takeover, crawl,
content-discovery, JS/secret analysis, parameter discovery.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from colorama import Fore, Style

from ..context import Context
from ..findings import Finding
from ..scope import host_of
from . import Stage, StageOutcome

_JS_URL = re.compile(r"https?://[^\s\"'<>()]+\.js\b")
_ENDPOINT = re.compile(r"""["'`](/[A-Za-z0-9_./-]{2,}(?:\?[A-Za-z0-9_=&%.-]*)?)["'`]""")


def _read_lines(p: Path) -> list[str]:
    return [ln.strip() for ln in p.read_text().splitlines() if ln.strip()] if p.exists() else []


# --------------------------------------------------------------------------- #
class TechDetectStage(Stage):
    name = "tech_detect"
    deps = ("livehosts",)

    def run(self, ctx: Context) -> StageOutcome:
        details = ctx.assets.get("live_details") or []
        if not details:
            return StageOutcome("skipped", {"reason": "no httpx details"})

        risk = ctx.data.scoring("tech_risk").get("weights", {})
        risk_lc = {k.lower(): v for k, v in risk.items()}
        per_host, findings = {}, []
        for row in details:
            url = row.get("url", "")
            techs = row.get("tech") or row.get("technologies") or []
            if isinstance(techs, str):
                techs = [techs]
            entry = {"tech": techs, "webserver": row.get("webserver", ""),
                     "cdn": row.get("cdn_name") or row.get("cdn", ""),
                     "title": row.get("title", ""), "status": row.get("status_code")}
            per_host[url] = entry
            for t in techs:
                w = risk_lc.get(str(t).lower())
                if w and w >= 6.0:
                    findings.append(Finding(
                        name=f"High-risk technology exposed: {t}",
                        severity="medium" if w < 8 else "high",
                        category="tech-exposure", host=host_of(url) or url, url=url,
                        confidence="firm", evidence={"technology": t, "risk_weight": w},
                        source_skill="implementing-attack-surface-management", stage=self.name,
                    ))
        out = ctx.recon_dir / "tech.json"
        out.write_text(json.dumps(per_host, indent=2, sort_keys=True))
        ctx.assets["tech"] = per_host
        return StageOutcome("done", {"hosts": len(per_host), "high_risk": len(findings)},
                            findings=findings, outputs=[ctx.rel(out)])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "tech.json"
        if f.exists():
            ctx.assets["tech"] = json.loads(f.read_text())
        return []


# --------------------------------------------------------------------------- #
class TakeoverStage(Stage):
    name = "takeover"
    deps = ("subdomain",)

    def _cname(self, host: str) -> str:
        if shutil.which("dig"):
            try:
                out = subprocess.run(["dig", "+short", "CNAME", host], capture_output=True,
                                     text=True, timeout=10)
                line = out.stdout.strip().splitlines()
                if line:
                    return line[0].rstrip(".").lower()
            except (subprocess.SubprocessError, OSError):
                pass
        try:
            _, aliases, _ = socket.gethostbyname_ex(host)
            return (aliases[0].rstrip(".").lower() if aliases else "")
        except (socket.herror, socket.gaierror, OSError):
            return ""

    def _resolves(self, host: str) -> bool:
        try:
            socket.getaddrinfo(host, None)
            return True
        except (socket.gaierror, OSError):
            return False

    def run(self, ctx: Context) -> StageOutcome:
        subs = ctx.assets.get("subdomains") or _read_lines(ctx.recon_dir / "subdomains.txt")
        if not subs:
            return StageOutcome("skipped", {"reason": "no subdomains"})
        fps = ctx.data.signatures("takeover_cnames")
        if not fps:
            return StageOutcome("skipped", {"reason": "no takeover fingerprints in data/"})

        findings, hits = [], []
        for host in subs[:500]:
            cname = self._cname(host)
            if not cname:
                continue
            for fp in fps:
                needle = fp.get("cname", "").lower()
                if needle and needle in cname:
                    dangling = not self._resolves(cname)
                    conf = "firm" if dangling else "tentative"
                    hits.append({"subdomain": host, "cname": cname,
                                 "service": fp.get("service", ""), "dangling": dangling})
                    findings.append(Finding(
                        name=f"Possible subdomain takeover ({fp.get('service', 'unknown')})",
                        severity="high" if dangling else "low",
                        category="subdomain-takeover", host=host, url=f"https://{host}",
                        confidence=conf,
                        evidence={"cname": cname, "target_resolves": not dangling},
                        remediation="Remove the dangling DNS record or reclaim the resource.",
                        source_skill="performing-subdomain-enumeration-with-subfinder", stage=self.name,
                    ))
                    break
        out = ctx.recon_dir / "takeovers.json"
        out.write_text(json.dumps(hits, indent=2, sort_keys=True))
        ctx.assets["takeovers"] = hits
        return StageOutcome("done", {"candidates": len(hits)}, findings=findings, outputs=[ctx.rel(out)])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "takeovers.json"
        hits = json.loads(f.read_text()) if f.exists() else []
        ctx.assets["takeovers"] = hits
        return [Finding(name=f"Possible subdomain takeover ({h.get('service', '?')})",
                        severity="high" if h.get("dangling") else "low",
                        category="subdomain-takeover", host=h["subdomain"],
                        url=f"https://{h['subdomain']}", confidence="firm" if h.get("dangling") else "tentative",
                        evidence={"cname": h.get("cname")}, stage=self.name)
                for h in hits]


# --------------------------------------------------------------------------- #
class CrawlStage(Stage):
    name = "crawl"
    deps = ("livehosts",)

    def run(self, ctx: Context) -> StageOutcome:
        live = ctx.assets.get("live_hosts") or _read_lines(ctx.recon_dir / "alive.txt")
        if not live:
            return StageOutcome("skipped", {"reason": "no live hosts"})
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] would crawl {len(live)} root(s) with katana/gau{Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        have_katana = shutil.which("katana")
        have_gau = shutil.which("gau") or shutil.which("waybackurls")

        urls: set[str] = set()
        roots_file = ctx.recon_dir / "_crawl_roots.txt"
        roots_file.write_text("\n".join(live) + "\n")
        rl = int(ctx.config.get("limits", "global_rps", default=10) * 10)

        if have_katana:
            urls |= self._run_tool(["katana", "-list", str(roots_file), "-silent", "-jc",
                                    "-d", "3", "-rl", str(rl), "-nc"], ctx)
        if have_gau:
            gau = "gau" if shutil.which("gau") else "waybackurls"
            for root in live[:50]:
                host = host_of(root)
                cmd = [gau, host] if gau == "gau" else [gau]
                urls |= self._run_tool(cmd, ctx, stdin=host if gau == "waybackurls" else None)

        # built-in shallow same-origin crawl (always runs; the only source when
        # katana/gau are absent, e.g. against localhost).
        urls |= self._shallow_crawl(ctx, live)

        in_scope = sorted({u for u in urls if u.startswith(("http://", "https://")) and ctx.scope.allows(u)})
        out = ctx.recon_dir / "urls.txt"
        out.write_text("\n".join(in_scope) + "\n")
        ctx.assets["urls"] = in_scope
        roots_file.unlink(missing_ok=True)
        method = ",".join(m for m, on in (("katana", have_katana), ("gau", have_gau),
                                          ("builtin", True)) if on)
        return StageOutcome("done", {"urls": len(in_scope), "method": method}, outputs=[ctx.rel(out)])

    _LINK = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#<>\s]+)["']""", re.I)

    def _shallow_crawl(self, ctx: Context, live: list[str], max_roots: int = 15, depth: int = 1) -> set[str]:
        from urllib.parse import urljoin, urlparse
        found: set[str] = set()
        frontier = [(u, 0) for u in live[:max_roots]]
        seen: set[str] = set()
        budget = 60
        while frontier and budget > 0:
            url, d = frontier.pop(0)
            if url in seen or not ctx.scope.allows(url):
                continue
            seen.add(url)
            budget -= 1
            try:
                r = ctx.http.get(url)
            except Exception:  # noqa: BLE001
                continue
            ct = r.headers.get("Content-Type", "")
            if "html" not in ct and "json" not in ct and not ct.startswith("text/"):
                continue
            for raw in self._LINK.findall(r.text[:400_000]):
                nxt = urljoin(url, raw)
                if not nxt.startswith(("http://", "https://")) or not ctx.scope.allows(nxt):
                    continue
                found.add(nxt)
                if d < depth and urlparse(nxt).query == "" and nxt not in seen:
                    frontier.append((nxt, d + 1))
        return found

    def _run_tool(self, cmd: list[str], ctx: Context, stdin: str | None = None) -> set[str]:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=900,
                                 input=(stdin + "\n") if stdin else None)
            return {ln.strip() for ln in out.stdout.splitlines() if ln.strip()}
        except (subprocess.SubprocessError, OSError) as e:
            print(f"{Fore.RED}[✗] {cmd[0]}: {e}{Style.RESET_ALL}")
            return set()

    def rehydrate(self, ctx: Context) -> list:
        ctx.assets["urls"] = _read_lines(ctx.recon_dir / "urls.txt")
        return []


# --------------------------------------------------------------------------- #
class ContentDiscoveryStage(Stage):
    name = "content_discovery"
    deps = ("livehosts",)
    requires_tools = ("ffuf",)

    _DEFAULT_WORDLISTS = [
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ]

    def run(self, ctx: Context) -> StageOutcome:
        live = ctx.assets.get("live_hosts") or _read_lines(ctx.recon_dir / "alive.txt")
        if not live:
            return StageOutcome("skipped", {"reason": "no live hosts"})
        if ctx.dry_run:
            print(f"{Fore.CYAN}[dry-run] would ffuf {len(live)} root(s){Style.RESET_ALL}")
            return StageOutcome("skipped", {"dry_run": True})

        wl = ctx.config.get("stages", "content_discovery", "wordlist", default="")
        if not wl or not Path(wl).exists():
            wl = next((w for w in self._DEFAULT_WORDLISTS if Path(w).exists()), "")
        if not wl:
            return StageOutcome("skipped", {"reason": "no wordlist found (set stages.content_discovery.wordlist)"})

        rate = int(ctx.config.get("limits", "ffuf_rate", default=50))
        hits, findings = [], []
        for root in live[:25]:
            out_json = ctx.recon_dir / f"_ffuf_{host_of(root).replace(':', '_')}.json"
            cmd = ["ffuf", "-u", root.rstrip("/") + "/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403",
                   "-rate", str(rate), "-t", "20", "-of", "json", "-o", str(out_json), "-s"]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
            except (subprocess.SubprocessError, OSError) as e:
                print(f"{Fore.RED}[✗] ffuf {root}: {e}{Style.RESET_ALL}")
                continue
            for r in self._parse_ffuf(out_json):
                if not ctx.scope.allows(r["url"]):
                    continue
                hits.append(r)
                if r["status"] in (401, 403) or "admin" in r["url"] or "backup" in r["url"]:
                    findings.append(Finding(
                        name=f"Interesting path ({r['status']}): {urlparse(r['url']).path}",
                        severity="info", category="content-discovery",
                        host=host_of(r["url"]), url=r["url"], confidence="firm",
                        evidence={"status": r["status"], "length": r.get("length")},
                        stage=self.name,
                    ))
            out_json.unlink(missing_ok=True)

        out = ctx.recon_dir / "content.json"
        out.write_text(json.dumps(hits, indent=2, sort_keys=True))
        ctx.assets["content"] = hits
        return StageOutcome("done", {"paths": len(hits)}, findings=findings, outputs=[ctx.rel(out)])

    @staticmethod
    def _parse_ffuf(p: Path) -> list[dict]:
        if not p.exists():
            return []
        try:
            data = json.loads(p.read_text())
        except (json.JSONDecodeError, OSError):
            return []
        return [{"url": r.get("url", ""), "status": r.get("status", 0), "length": r.get("length", 0)}
                for r in data.get("results", [])]

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "content.json"
        ctx.assets["content"] = json.loads(f.read_text()) if f.exists() else []
        return []


# --------------------------------------------------------------------------- #
class JSAnalysisStage(Stage):
    name = "js_analysis"
    deps = ("livehosts",)

    def run(self, ctx: Context) -> StageOutcome:
        urls = ctx.assets.get("urls") or _read_lines(ctx.recon_dir / "urls.txt")
        live = ctx.assets.get("live_hosts") or _read_lines(ctx.recon_dir / "alive.txt")
        js_urls = sorted({u for u in urls if u.lower().split("?")[0].endswith(".js")})
        if not js_urls and not live:
            return StageOutcome("skipped", {"reason": "nothing to analyse"})
        if ctx.dry_run:
            return StageOutcome("skipped", {"dry_run": True})

        sig = ctx.data.signatures("secrets")
        patterns = [(s["name"], re.compile(s["regex"]), s.get("severity", "medium"),
                     s.get("confidence", "tentative")) for s in sig if s.get("regex")]

        budget = int(ctx.config.get("limits", "request_budget_per_check", default=300))
        secrets, endpoints, findings = [], set(), []
        for u in (js_urls or live)[:budget]:
            if ctx.stop.is_set():
                break
            try:
                resp = ctx.http.get(u)
            except Exception:  # noqa: BLE001 - scope / network
                continue
            body = resp.text[:600_000]
            for m in _ENDPOINT.finditer(body):
                endpoints.add(m.group(1))
            for pname, rx, sev, conf in patterns:
                m = rx.search(body)
                if not m:
                    continue
                matched = m.group(0)
                redacted = matched[:6] + "…" + matched[-4:] if len(matched) > 12 else "…"
                secrets.append({"type": pname, "url": u, "match": redacted})
                findings.append(Finding(
                    name=f"Secret in JS: {pname}", severity=sev, category="exposed-secret",
                    host=host_of(u), url=u, confidence=conf,
                    evidence={"match_redacted": redacted}, mode="probe",
                    source_skill="testing-for-sensitive-data-exposure", stage=self.name,
                ))

        ctx.assets["endpoints"] = sorted(endpoints)
        (ctx.recon_dir / "js_secrets.json").write_text(json.dumps(secrets, indent=2, sort_keys=True))
        (ctx.recon_dir / "js_endpoints.txt").write_text("\n".join(sorted(endpoints)) + "\n")
        return StageOutcome("done", {"js_files": len(js_urls), "secrets": len(secrets),
                                     "endpoints": len(endpoints)},
                            findings=findings,
                            outputs=[ctx.rel(ctx.recon_dir / "js_secrets.json"),
                                     ctx.rel(ctx.recon_dir / "js_endpoints.txt")])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "js_endpoints.txt"
        ctx.assets["endpoints"] = _read_lines(f)
        sec = ctx.recon_dir / "js_secrets.json"
        secrets = json.loads(sec.read_text()) if sec.exists() else []
        return [Finding(name=f"Secret in JS: {s['type']}", severity="medium",
                        category="exposed-secret", host=host_of(s["url"]), url=s["url"],
                        confidence="tentative", evidence={"match_redacted": s.get("match")},
                        stage=self.name) for s in secrets]


# --------------------------------------------------------------------------- #
class ParamDiscoveryStage(Stage):
    name = "param_discovery"
    deps = ("crawl",)

    def run(self, ctx: Context) -> StageOutcome:
        urls = list(ctx.assets.get("urls") or _read_lines(ctx.recon_dir / "urls.txt"))
        urls += ctx.assets.get("endpoints") or _read_lines(ctx.recon_dir / "js_endpoints.txt")
        if not urls:
            return StageOutcome("skipped", {"reason": "no URLs"})

        params: dict[str, list] = {}
        for u in urls:
            q = urlparse(u).query
            if not q:
                continue
            base = u.split("?")[0]
            for name, vals in parse_qs(q).items():
                params.setdefault(base, [])
                if not any(p["name"] == name for p in params[base]):
                    params[base].append({"name": name, "example": (vals or [""])[0],
                                         "kind": "query"})

        out = ctx.recon_dir / "params.json"
        out.write_text(json.dumps(params, indent=2, sort_keys=True))
        ctx.assets["params"] = params
        total = sum(len(v) for v in params.values())
        return StageOutcome("done", {"urls_with_params": len(params), "params": total},
                            outputs=[ctx.rel(out)])

    def rehydrate(self, ctx: Context) -> list:
        f = ctx.recon_dir / "params.json"
        ctx.assets["params"] = json.loads(f.read_text()) if f.exists() else {}
        return []

import sys
from pathlib import Path

import responses

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrecon.config import Config  # noqa: E402
from orchestrecon.context import Context  # noqa: E402
from orchestrecon.data_loader import DataLoader  # noqa: E402
from orchestrecon.http import HttpClient  # noqa: E402
from orchestrecon.ratelimit import RateLimiter  # noqa: E402
from orchestrecon.scope import ScopeGuard  # noqa: E402
from orchestrecon.stages.vuln.base import CheckBudget, Target  # noqa: E402
from orchestrecon.stages.vuln.checks.cors import CorsCheck  # noqa: E402
from orchestrecon.stages.vuln.checks.open_redirect import OpenRedirectCheck  # noqa: E402
from orchestrecon.stages.vuln.checks.reflection import XSSCheck  # noqa: E402
from orchestrecon.stages.vuln.checks.sqli import SQLiCheck  # noqa: E402
from orchestrecon.stages.vuln.checks.ssrf import SSRFCheck  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"


def _ctx():
    scope = ScopeGuard(["target.test", "*.target.test"], allow_private=True)
    lim = RateLimiter(10000, 10000)
    return Context(config=Config.load(), scope=scope, limiter=lim,
                   http=HttpClient(scope, lim, retries=0), data=DataLoader(DATA),
                   target="target.test", out_dir=Path("/tmp/orz-test"))


def _budget():
    return CheckBudget(100)


@responses.activate
def test_xss_detects_unencoded_reflection():
    def echo(request):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(request.url).query).get("q", [""])[0]
        return 200, {}, f"<html><body>you said {q}</body></html>"
    responses.add_callback(responses.GET, "http://target.test/s", callback=echo,
                           content_type="text/html")
    t = Target(url="http://target.test/s", param="q", part="query", example="hi")
    f = XSSCheck().probe(t, _ctx(), _budget())
    assert f and f[0].category == "xss"
    assert f[0].severity in ("medium", "high")


@responses.activate
def test_xss_reports_info_when_encoded():
    def enc(request):
        import html as h
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(request.url).query).get("q", [""])[0]
        return 200, {}, f"<p>{h.escape(q)}</p>"
    responses.add_callback(responses.GET, "http://target.test/s", callback=enc, content_type="text/html")
    t = Target(url="http://target.test/s", param="q", part="query", example="hi")
    f = XSSCheck().probe(t, _ctx(), _budget())
    assert f and f[0].severity == "info"


@responses.activate
def test_sqli_error_based():
    def cb(request):
        body = "OK"
        if "%27" in request.url or "'" in request.url:
            body = "You have an error in your SQL syntax; check the manual for MySQL"
        return 200, {}, body
    responses.add_callback(responses.GET, "http://target.test/item", callback=cb)
    t = Target(url="http://target.test/item", param="id", part="query", example="1")
    f = SQLiCheck().probe(t, _ctx(), _budget())
    assert f and f[0].category == "sqli" and f[0].confidence == "firm"


@responses.activate
def test_open_redirect_confirmed():
    def cb(request):
        from urllib.parse import parse_qs, urlparse
        nxt = parse_qs(urlparse(request.url).query).get("next", [""])[0]
        return (302, {"Location": nxt}, "") if nxt else (200, {}, "home")
    responses.add_callback(responses.GET, "http://target.test/go", callback=cb)
    t = Target(url="http://target.test/go", param="next", part="query", example="/home")
    f = OpenRedirectCheck().probe(t, _ctx(), _budget())
    assert f and f[0].category == "open_redirect"


@responses.activate
def test_cors_reflects_arbitrary_origin_with_credentials():
    responses.add(responses.GET, "http://target.test/api", body="{}", headers={
        "Access-Control-Allow-Origin": "https://orchestrecon-evil.example",
        "Access-Control-Allow-Credentials": "true",
    })
    t = Target(url="http://target.test/api", part="header")
    f = CorsCheck().probe(t, _ctx(), _budget())
    assert f and f[0].severity == "high"


def test_ssrf_confirmed_via_oob(monkeypatch):
    ctx = _ctx()

    class FakeOOB:
        available = True
        can_confirm = True
        def new_token(self):
            return "tok123", "tok123.oob.test"
        def poll(self, token, wait=0):
            return {"type": "http", "full_id": "tok123abc"}

    ctx.assets["_oob"] = FakeOOB()
    sent = []
    monkeypatch.setattr(ctx.http, "get", lambda u, **k: sent.append(u) or _R())
    t = Target(url="http://target.test/fetch", param="url", part="query", example="http://x")
    f = SSRFCheck().probe(t, ctx, _budget())
    assert f and f[0].confidence == "firm" and f[0].severity == "high"
    assert any("tok123.oob.test" in u for u in sent)


class _R:
    status_code = 200
    text = ""
    content = b""
    headers: dict = {}
    class elapsed:  # noqa: N801
        @staticmethod
        def total_seconds():
            return 0.1

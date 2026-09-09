import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrecon.config import Config  # noqa: E402
from orchestrecon.context import Context  # noqa: E402
from orchestrecon.data_loader import DataLoader  # noqa: E402
from orchestrecon.http import HttpClient  # noqa: E402
from orchestrecon.ratelimit import RateLimiter  # noqa: E402
from orchestrecon.scope import ScopeGuard  # noqa: E402
from orchestrecon.stages.discovery import (  # noqa: E402
    JSAnalysisStage,
    ParamDiscoveryStage,
    TakeoverStage,
    TechDetectStage,
)

DATA = Path(__file__).resolve().parents[1] / "data"


def _ctx(tmp_path, **assets):
    scope = ScopeGuard(["example.com", "*.example.com"], allow_private=True)
    lim = RateLimiter(1000, 1000)
    c = Context(config=Config.load(), scope=scope, limiter=lim,
                http=HttpClient(scope, lim), data=DataLoader(DATA),
                target="example.com", out_dir=tmp_path / "out")
    c.assets.update(assets)
    return c


def test_tech_detect_scores_high_risk(tmp_path):
    ctx = _ctx(tmp_path, live_details=[
        {"url": "https://a.example.com", "tech": ["Jenkins", "nginx"], "webserver": "nginx"},
        {"url": "https://b.example.com", "tech": ["React"]},
    ])
    out = TechDetectStage().run(ctx)
    assert out.status == "done"
    assert ctx.assets["tech"]["https://a.example.com"]["tech"] == ["Jenkins", "nginx"]
    names = [f.category for f in out.findings]
    assert "tech-exposure" in names  # Jenkins is weighted high in data/scoring/tech_risk.json


def test_param_discovery_parses_query_strings(tmp_path):
    ctx = _ctx(tmp_path, urls=[
        "https://example.com/search?q=x&page=2",
        "https://example.com/search?q=y",
        "https://example.com/static/app.js",
    ])
    out = ParamDiscoveryStage().run(ctx)
    assert out.status == "done"
    p = ctx.assets["params"]["https://example.com/search"]
    assert {x["name"] for x in p} == {"q", "page"}


def test_js_analysis_flags_secret(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, urls=["https://example.com/app.js"])

    class FakeResp:
        text = 'var k="AKIAIOSFODNN7EXAMPLE"; fetch("/api/v1/users");'

    monkeypatch.setattr(ctx.http, "get", lambda u, **k: FakeResp())
    out = JSAnalysisStage().run(ctx)
    assert out.status == "done"
    assert any(f.category == "exposed-secret" for f in out.findings)
    # the raw secret must not appear verbatim in the finding
    assert all("AKIAIOSFODNN7EXAMPLE" not in json.dumps(f.evidence) for f in out.findings)
    assert "/api/v1/users" in ctx.assets["endpoints"]


def test_takeover_matches_fingerprint(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, subdomains=["gone.example.com"])
    st = TakeoverStage()
    monkeypatch.setattr(st, "_cname", lambda h: "abandoned.s3.amazonaws.com")
    monkeypatch.setattr(st, "_resolves", lambda h: False)
    out = st.run(ctx)
    assert out.status == "done"
    assert out.findings and out.findings[0].category == "subdomain-takeover"
    assert out.findings[0].severity == "high"  # dangling

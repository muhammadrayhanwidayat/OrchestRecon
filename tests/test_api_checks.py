import re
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
from orchestrecon.stages.vuln.api_base import b64url  # noqa: E402
from orchestrecon.stages.vuln.api_checks.auth import JWTCheck  # noqa: E402
from orchestrecon.stages.vuln.api_checks.graphql import GraphQLCheck  # noqa: E402
from orchestrecon.stages.vuln.api_checks.shadow import ShadowEndpointCheck  # noqa: E402
from orchestrecon.stages.vuln.base import CheckBudget  # noqa: E402
from orchestrecon.stages.vuln.openapi import _parse_openapi, discover  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
_TOKEN = f"{b64url({'alg': 'HS256', 'typ': 'JWT'})}.{b64url({'sub': '1', 'role': 'user'})}.sig"

_SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "http://api.target.test"}],
    "paths": {
        "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
        "/me": {"get": {}},
        "/orders": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"properties": {"item": {}, "qty": {}}}}}}}},
    },
}


def _ctx(cfg_over=None):
    scope = ScopeGuard(["target.test", "*.target.test"], allow_private=True)
    lim = RateLimiter(10000, 10000)
    over = {"stages": {"api_vuln": {"base_url": "http://api.target.test", **(cfg_over or {})}}}
    return Context(config=Config.load(over), scope=scope, limiter=lim,
                   http=HttpClient(scope, lim, retries=0), data=DataLoader(DATA),
                   target="target.test", out_dir=Path("/tmp/orz-api"))


def test_openapi_parse():
    s = _parse_openapi(_SPEC, "http://api.target.test", "spec")
    paths = {(e.method, e.path) for e in s.endpoints}
    assert ("GET", "/users/{id}") in paths and ("POST", "/orders") in paths
    orders = next(e for e in s.endpoints if e.path == "/orders")
    assert orders.body_fields == ["item", "qty"]


@responses.activate
def test_discover_finds_spec_at_common_path():
    responses.add(responses.GET, "http://api.target.test/openapi.json", json=_SPEC)
    responses.add(responses.GET, "http://api.target.test/swagger.json", status=404)
    ctx = _ctx()
    ctx.assets["live_hosts"] = ["http://api.target.test"]
    s = discover(ctx)
    assert s and len(s.endpoints) == 3


@responses.activate
def test_jwt_alg_none_accepted():
    responses.add(responses.GET, "http://api.target.test/me",
                  json={"id": 1, "role": "user"}, status=200)
    ctx = _ctx({"token_a": _TOKEN})
    s = _parse_openapi(_SPEC, "http://api.target.test", "")
    f = JWTCheck().probe(s, ctx, CheckBudget(50))
    assert f and f[0].severity == "critical" and "alg:none" in f[0].name


@responses.activate
def test_shadow_endpoint_flagged():
    responses.add(responses.GET, "http://api.target.test/debug", body="secret debug page", status=200)
    responses.add(responses.GET, re.compile(r"http://api\.target\.test/.*"), status=404)
    ctx = _ctx()
    s = _parse_openapi(_SPEC, "http://api.target.test", "")
    f = ShadowEndpointCheck().probe(s, ctx, CheckBudget(400))
    assert any("/debug" in x.name for x in f)
    assert all("/me" not in x.name for x in f)   # documented path not reported


@responses.activate
def test_graphql_introspection_enabled():
    responses.add(responses.POST, "http://api.target.test/graphql",
                  json={"data": {"__schema": {"queryType": {"name": "Query"}, "types": []}}})
    ctx = _ctx()
    s = _parse_openapi(_SPEC, "http://api.target.test", "")
    f = GraphQLCheck().probe(s, ctx, CheckBudget(50))
    assert any("introspection" in x.name.lower() for x in f)

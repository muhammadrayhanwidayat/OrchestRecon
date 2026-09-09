"""OpenAPI / Swagger discovery + parsing -> a flat endpoint list."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin

from ...context import Context

COMMON_SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v2/api-docs",
    "/v3/api-docs", "/api-docs", "/api/openapi.json", "/api/swagger.json",
    "/api/v1/openapi.json", "/.well-known/openapi.json", "/swagger.yaml",
]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/graphiql", "/query", "/v1/graphql"]


@dataclass
class ApiEndpoint:
    method: str
    path: str
    url: str
    params: list[dict] = field(default_factory=list)   # {name, in, example}
    body_fields: list[str] = field(default_factory=list)
    documented: bool = True
    tags: list[str] = field(default_factory=list)


@dataclass
class ApiSurface:
    base_url: str
    spec_url: str = ""
    endpoints: list[ApiEndpoint] = field(default_factory=list)
    graphql_url: str = ""

    @property
    def documented_paths(self) -> set[str]:
        return {e.path for e in self.endpoints if e.documented}


def _load_spec(ctx: Context, url: str) -> dict | None:
    try:
        r = ctx.http.get(url)
    except Exception:  # noqa: BLE001
        return None
    if r.status_code != 200:
        return None
    body = r.text.strip()
    try:
        if body.startswith("{"):
            return json.loads(body)
        try:
            import yaml
            return yaml.safe_load(body)
        except Exception:  # noqa: BLE001
            return None
    except json.JSONDecodeError:
        return None


def _example_for(schema: dict) -> str:
    if not isinstance(schema, dict):
        return "1"
    if "example" in schema:
        return str(schema["example"])
    t = schema.get("type")
    return {"integer": "1", "number": "1", "boolean": "true", "string": "test"}.get(t, "1")


def _parse_openapi(spec: dict, base_url: str, spec_url: str) -> ApiSurface:
    surface = ApiSurface(base_url=base_url, spec_url=spec_url)
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url", "").startswith("http"):
        base_url = servers[0]["url"].rstrip("/")
        surface.base_url = base_url
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        common_params = item.get("parameters", [])
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head"):
                continue
            params = []
            for p in [*common_params, *(op.get("parameters", []) if isinstance(op, dict) else [])]:
                if isinstance(p, dict) and p.get("name"):
                    params.append({"name": p["name"], "in": p.get("in", "query"),
                                   "example": _example_for(p.get("schema", {}))})
            body_fields: list[str] = []
            if isinstance(op, dict):
                rb = ((op.get("requestBody") or {}).get("content") or {})
                for mt in rb.values():
                    props = ((mt.get("schema") or {}).get("properties") or {})
                    body_fields.extend(props.keys())
            surface.endpoints.append(ApiEndpoint(
                method=method.upper(), path=path,
                url=base_url.rstrip("/") + "/" + path.lstrip("/"),
                params=params, body_fields=sorted(set(body_fields)),
                tags=op.get("tags", []) if isinstance(op, dict) else [],
            ))
    return surface


def discover(ctx: Context) -> ApiSurface | None:
    cfg = ctx.config.get("stages", "api_vuln", default={})
    base = cfg.get("base_url", "") or ""
    spec_url = cfg.get("openapi_url", "") or ""

    live = ctx.assets.get("live_hosts") or []
    roots = [base] if base else list(live)
    roots = [r for r in roots if r and ctx.scope.allows(r)]

    # explicit spec
    if spec_url and ctx.scope.allows(spec_url):
        spec = _load_spec(ctx, spec_url)
        if spec:
            return _parse_openapi(spec, base or spec_url.rsplit("/", 1)[0], spec_url)

    # probe common locations
    for root in roots[:10]:
        for sp in COMMON_SPEC_PATHS:
            u = urljoin(root.rstrip("/") + "/", sp.lstrip("/"))
            if not ctx.scope.allows(u):
                continue
            spec = _load_spec(ctx, u)
            if spec and (spec.get("openapi") or spec.get("swagger") or spec.get("paths")):
                return _parse_openapi(spec, root, u)

    # no spec: build a bare surface from live roots + a graphql probe
    surface = ApiSurface(base_url=roots[0] if roots else "")
    for root in roots[:10]:
        for gp in GRAPHQL_PATHS:
            u = urljoin(root.rstrip("/") + "/", gp.lstrip("/"))
            if ctx.scope.allows(u):
                surface.graphql_url = surface.graphql_url or u
    return surface if (surface.base_url or surface.graphql_url) else None

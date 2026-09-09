"""GraphQL: introspection (read-only), field suggestions, modest depth/batch probes."""

from __future__ import annotations

import json

from ....context import Context
from ....findings import Finding
from ..api_base import ApiCheck, auth_header, tokens
from ..base import CheckBudget
from ..openapi import ApiSurface

_INTROSPECT = '{"query":"{__schema{queryType{name} types{name kind}}}"}'


class GraphQLCheck(ApiCheck):
    id = "api-graphql"
    name = "GraphQL security"
    category = "graphql"
    owasp = "API8:2023"
    cwe = 200
    source_skill = "performing-graphql-security-assessment"

    def _endpoint(self, surface: ApiSurface, ctx: Context) -> str:
        if surface.graphql_url:
            return surface.graphql_url
        base = surface.base_url
        return base.rstrip("/") + "/graphql" if base else ""

    def applicable(self, surface: ApiSurface, ctx: Context) -> bool:
        return bool(self._endpoint(surface, ctx))

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        url = self._endpoint(surface, ctx)
        a, _ = tokens(ctx)
        if not ctx.scope.allows(url) or not budget.take():
            return []
        try:
            r = ctx.http.post(url, data=_INTROSPECT,
                              headers={"Content-Type": "application/json", **auth_header(a)})
        except Exception:  # noqa: BLE001
            return []
        if "__schema" not in r.text or r.status_code != 200:
            return []

        findings = [Finding(
            name="GraphQL introspection enabled", severity="low", category=self.category,
            host=url, url=url, confidence="firm", owasp=self.owasp, cwe=self.cwe,
            payload=_INTROSPECT, evidence={"schema_disclosed": True},
            remediation="Disable introspection in production.",
            source_skill=self.source_skill, stage="api_vuln")]

        # 2. depth-limit probe (non-DoS: depth ~12)
        nested = "{ __typename }"
        for _ in range(12):
            nested = "{ a: __type(name:\"Query\"){ name ofType " + nested + " } }"
        if budget.take():
            try:
                rd = ctx.http.post(url, data=json.dumps({"query": nested}),
                                   headers={"Content-Type": "application/json", **auth_header(a)})
                if rd.status_code == 200 and '"errors"' not in rd.text:
                    findings.append(Finding(
                        name="GraphQL has no query depth limit", severity="medium",
                        category=self.category, host=url, url=url, confidence="tentative",
                        owasp="API4:2023", cwe=770, evidence={"depth_tested": 12},
                        remediation="Enforce a max query depth / cost limit.",
                        source_skill=self.source_skill, stage="api_vuln"))
            except Exception:  # noqa: BLE001
                pass

        # 3. batch/alias acceptance (rate-limit bypass risk)
        if budget.take():
            batch = json.dumps([{"query": "{__typename}"}] * 5)
            try:
                rb = ctx.http.post(url, data=batch,
                                   headers={"Content-Type": "application/json", **auth_header(a)})
                if rb.text.strip().startswith("[") and rb.status_code == 200:
                    findings.append(Finding(
                        name="GraphQL accepts query batching (rate-limit bypass risk)",
                        severity="low", category=self.category, host=url, url=url,
                        confidence="firm", owasp="API4:2023", cwe=770,
                        evidence={"batch_size": 5},
                        remediation="Disable array-batched queries or rate-limit per operation.",
                        source_skill=self.source_skill, stage="api_vuln"))
            except Exception:  # noqa: BLE001
                pass
        return findings

    def exploit(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        """--graphql-dos: deep nesting + large batch; measure latency delta only."""
        url = self._endpoint(surface, ctx)
        a, _ = tokens(ctx)
        if not ctx.scope.allows(url) or not budget.take(2):
            return []
        import time
        deep = "{ __typename }"
        for _ in range(60):
            deep = "{ q: __type(name:\"Query\"){ name fields { name " + deep + " } } }"
        try:
            t0 = time.monotonic()
            r = ctx.http.post(url, data=json.dumps({"query": deep}),
                              headers={"Content-Type": "application/json", **auth_header(a)})
            dt = time.monotonic() - t0
        except Exception:  # noqa: BLE001
            return []
        if dt > 5 and r.status_code == 200 and '"errors"' not in r.text:
            return [Finding(
                name="GraphQL DoS — deep nested query processed without limit", severity="high",
                category="graphql", host=url, url=url, confidence="firm", owasp="API4:2023", cwe=770,
                payload="60-level nested query", evidence={"latency_s": round(dt, 1)},
                remediation="Enforce query depth/complexity limits and timeouts.",
                source_skill=self.source_skill, stage="api_vuln")]
        return []

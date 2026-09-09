"""Client/server prototype pollution: query + JSON __proto__ then a behaviour delta."""

from __future__ import annotations

from ....context import Context
from ....findings import Finding
from ..base import Baseline, Check, CheckBudget, Target, timed_get


class PrototypePollutionCheck(Check):
    id = "web-prototype-pollution"
    name = "Prototype pollution"
    category = "prototype_pollution"
    owasp = "A08:2021"
    cwe = 1321
    source_skill = "exploiting-prototype-pollution-in-javascript"
    payload_categories = ("prototype_pollution",)
    parts = ("query", "body")

    # PortSwigger server-side detection: __proto__.json spaces / status override
    _QUERY_PROBES = [
        ("__proto__[orzrpp]=orzrval", "orzrpp", "orzrval"),
        ("__proto__.orzrpp=orzrval", "orzrpp", "orzrval"),
        ("constructor[prototype][orzrpp]=orzrval", "orzrpp", "orzrval"),
    ]

    def probe(self, target: Target, ctx: Context, budget: CheckBudget) -> list[Finding]:
        base = Baseline().get(ctx, target, budget)
        if base is None:
            return []
        for payload, key, val in self._QUERY_PROBES:
            if budget.exhausted:
                break
            r, _ = timed_get(ctx, target.url + ("&" if "?" in target.url else "?") + payload, budget)
            if r is None:
                continue
            polluted = (val in r.text and val not in base["sample"]) or \
                       (r.status_code >= 500 and base["status"] < 500)
            if polluted:
                return [self.finding(
                    target, name="Prototype pollution — injected property affects the response",
                    severity="medium", confidence="tentative", payload=payload,
                    evidence={"key": key, "value": val, "status": r.status_code,
                              "baseline_status": base["status"]},
                    remediation="Reject __proto__/constructor/prototype keys; use Map or Object.create(null).",
                )]
        # JSON body variant (only when the target part is a body)
        if target.part == "body" and budget.take():
            try:
                r = ctx.http.post(target.url, json={"__proto__": {"orzrpp": "orzrval"}})
                if "orzrpp" in r.text and "orzrval" in r.text and "orzrval" not in base["sample"]:
                    return [self.finding(
                        target, name="Prototype pollution via JSON body", severity="high",
                        confidence="tentative", payload='{"__proto__":{"orzrpp":"orzrval"}}',
                        evidence={"reflected": True},
                        remediation="Reject __proto__/constructor keys before merging request bodies.",
                    )]
            except Exception:  # noqa: BLE001
                pass
        return []

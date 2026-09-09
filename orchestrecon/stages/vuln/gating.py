"""Aggressive-mode gating, shared by web_vuln and api_vuln.

``--aggressive`` alone unlocks the "heavier active" set (SSRF internal sweep +
protocol handlers, GraphQL depth probes at higher cost, wider fuzzing).
Destructive techniques additionally need their own flag.
"""

from __future__ import annotations

# category -> the per-technique flag that a *destructive* exploit needs.
# Categories not listed here only require aggressive.enabled.
DESTRUCTIVE_FLAG = {
    "sqli": "sqlmap_dump",
    "nosqli": "sqlmap_dump",
    "api-injection": "sqlmap_dump",
    "ssti": "ssti_rce",
    "prototype_pollution": "prototype_pollution_rce",
    "directory_traversal": "traversal_deep",
    "xxe": "xxe_oob",
    "graphql": "graphql_dos",
    "bola": "bola_write",
}

ALL_FLAGS = sorted(set(DESTRUCTIVE_FLAG.values()))


def exploit_allowed(config, category: str) -> bool:
    if not config.get("aggressive", "enabled", default=False):
        return False
    flag = DESTRUCTIVE_FLAG.get(category)
    if flag is None:
        return True  # heavier-active, gated only by --aggressive
    return bool(config.get("aggressive", flag, default=False))


def armed_techniques(config) -> list[str]:
    if not config.get("aggressive", "enabled", default=False):
        return []
    return [f for f in ALL_FLAGS if config.get("aggressive", f, default=False)]

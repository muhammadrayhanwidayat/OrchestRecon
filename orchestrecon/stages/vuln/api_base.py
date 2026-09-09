"""Shared helpers for API checks."""

from __future__ import annotations

import base64
import json

from ...context import Context
from ...findings import Finding
from ...scope import host_of
from .base import CheckBudget
from .openapi import ApiSurface


class ApiCheck:
    id: str = ""
    name: str = ""
    category: str = ""
    owasp: str = ""
    cwe: int = 0
    source_skill: str = ""

    def applicable(self, surface: ApiSurface, ctx: Context) -> bool:
        return bool(surface.base_url or surface.endpoints)

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        raise NotImplementedError

    def exploit(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        return []

    def finding(self, *, name: str, severity: str, confidence: str, host: str, url: str,
                evidence: dict, owasp: str = "", payload: str = "", remediation: str = "",
                location: dict | None = None) -> Finding:
        return Finding(
            name=name, severity=severity, confidence=confidence, category=self.category,
            host=host_of(host) or host, url=url, location=location or {},
            owasp=owasp or self.owasp, cwe=self.cwe, evidence=evidence, payload=payload,
            remediation=remediation, source_skill=self.source_skill, mode="probe",
            stage="api_vuln",
        )


def tokens(ctx: Context) -> tuple[str, str]:
    cfg = ctx.config.get("stages", "api_vuln", default={})
    return cfg.get("token_a", "") or "", cfg.get("token_b", "") or ""


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"} if token else {}


def decode_jwt(token: str) -> tuple[dict, dict] | None:
    try:
        h, p, _ = token.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
        return (json.loads(base64.urlsafe_b64decode(pad(h))),
                json.loads(base64.urlsafe_b64decode(pad(p))))
    except (ValueError, json.JSONDecodeError):
        return None


def b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")

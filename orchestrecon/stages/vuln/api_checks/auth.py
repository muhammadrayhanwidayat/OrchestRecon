"""JWT weaknesses, generic auth weaknesses, rate-limit bypass."""

from __future__ import annotations

from ....context import Context
from ....findings import Finding
from ..api_base import ApiCheck, auth_header, b64url, decode_jwt, tokens
from ..base import CheckBudget
from ..openapi import ApiSurface


class JWTCheck(ApiCheck):
    id = "api-jwt"
    name = "JWT implementation weaknesses"
    category = "jwt"
    owasp = "API2:2023"
    cwe = 347
    source_skill = "testing-for-json-web-token-vulnerabilities"

    def applicable(self, surface: ApiSurface, ctx: Context) -> bool:
        a, _ = tokens(ctx)
        return bool(a and decode_jwt(a) and (surface.base_url or surface.endpoints))

    def _authed_endpoint(self, surface: ApiSurface) -> str:
        static = [e for e in surface.endpoints if e.method == "GET" and "{" not in e.path]
        for e in static:
            if any(k in e.path.lower() for k in ("/me", "current", "account", "profile", "whoami")):
                return e.url
        return next((e.url for e in static), surface.base_url.rstrip("/") + "/me")

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        a, _ = tokens(ctx)
        dec = decode_jwt(a)
        if not dec:
            return []
        header, payload = dec
        url = self._authed_endpoint(surface)
        if not ctx.scope.allows(url) or not budget.take(2):
            return []
        try:
            baseline = ctx.http.get(url, headers=auth_header(a))
        except Exception:  # noqa: BLE001
            return []
        good = baseline.status_code in (200, 201)

        findings = []
        # alg:none variants
        for alg in ("none", "None", "NONE", "nOnE"):
            if budget.exhausted:
                break
            forged = f"{b64url({**header, 'alg': alg})}.{b64url(payload)}."
            try:
                r = ctx.http.get(url, headers={"Authorization": f"Bearer {forged}"})
            except Exception:  # noqa: BLE001
                continue
            if good and r.status_code == baseline.status_code and len(r.content) > 20:
                findings.append(Finding(
                    name=f"JWT accepts alg:{alg} (unsigned token)", severity="critical",
                    category=self.category, host=surface.base_url, url=url, confidence="firm",
                    owasp=self.owasp, cwe=self.cwe, payload=f"alg:{alg}",
                    evidence={"status": r.status_code},
                    remediation="Pin the expected algorithm; reject 'none'.",
                    source_skill=self.source_skill, stage="api_vuln"))
                return findings

        # weak HS256 secret
        if header.get("alg", "").upper() == "HS256":
            import hashlib
            import hmac
            signing_input = f"{b64url(header)}.{b64url(payload)}"
            for secret in ctx.data.wordlist("jwt_secrets")[:25]:
                if budget.exhausted:
                    break
                sig = b64url_bytes(hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest())
                forged = f"{signing_input}.{sig}"
                if not budget.take():
                    break
                try:
                    r = ctx.http.get(url, headers={"Authorization": f"Bearer {forged}"})
                except Exception:  # noqa: BLE001
                    continue
                if good and r.status_code == baseline.status_code:
                    findings.append(Finding(
                        name=f"JWT signed with a weak/known secret ('{secret}')", severity="critical",
                        category=self.category, host=surface.base_url, url=url, confidence="firm",
                        owasp=self.owasp, cwe=self.cwe, payload=f"HS256 secret={secret}",
                        evidence={"secret": secret},
                        remediation="Use a long random secret or asymmetric keys.",
                        source_skill=self.source_skill, stage="api_vuln"))
                    break
        return findings


def b64url_bytes(b: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class AuthWeaknessCheck(ApiCheck):
    id = "api-auth-weakness"
    name = "API authentication weaknesses"
    category = "auth-weakness"
    owasp = "API2:2023"
    cwe = 287
    source_skill = "testing-api-authentication-weaknesses"

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        a, _ = tokens(ctx)
        findings = []
        sensitive = [e for e in surface.endpoints
                     if e.method == "GET" and any(k in e.path.lower()
                     for k in ("user", "account", "order", "admin", "payment", "profile", "me"))]
        for e in sensitive[:20]:
            if budget.exhausted or not budget.take():
                break
            try:
                r = ctx.http.get(e.url)  # no auth
            except Exception:  # noqa: BLE001
                continue
            if r.status_code in (200, 201) and len(r.content) > 40:
                findings.append(Finding(
                    name=f"Sensitive endpoint served without authentication: {e.path}",
                    severity="high", category=self.category, host=surface.base_url, url=e.url,
                    confidence="firm", owasp=self.owasp, cwe=self.cwe,
                    evidence={"status": r.status_code},
                    remediation="Require authentication on every non-public route.",
                    source_skill=self.source_skill, stage="api_vuln"))
        # token in URL query
        for u in (ctx.assets.get("urls") or [])[:200]:
            if any(k in u.lower() for k in ("token=", "apikey=", "api_key=", "access_token=", "jwt=")):
                findings.append(Finding(
                    name="Credential passed in URL query string", severity="medium",
                    category=self.category, host=surface.base_url or u, url=u, confidence="firm",
                    owasp=self.owasp, cwe=598, evidence={"url": u},
                    remediation="Send credentials in headers, never the query string (they land in logs).",
                    source_skill=self.source_skill, stage="api_vuln"))
                break
        return findings


class RateLimitBypassCheck(ApiCheck):
    id = "api-rate-limit-bypass"
    name = "Rate-limit absence / bypass"
    category = "rate-limit"
    owasp = "API4:2023"
    cwe = 770
    source_skill = "performing-api-rate-limiting-bypass"

    def probe(self, surface: ApiSurface, ctx: Context, budget: CheckBudget) -> list[Finding]:
        a, _ = tokens(ctx)
        target = next((e.url for e in surface.endpoints if e.method == "GET"), surface.base_url)
        if not target or not ctx.scope.allows(target):
            return []
        statuses = []
        for i in range(min(20, budget.limit - budget.used)):
            if not budget.take():
                break
            try:
                r = ctx.http.get(target, headers={**auth_header(a), "X-Forwarded-For": f"10.0.0.{i}"})
                statuses.append(r.status_code)
            except Exception:  # noqa: BLE001
                break
        if statuses and 429 not in statuses and len(statuses) >= 15:
            return [Finding(
                name="No rate limiting observed (20 rapid requests, no 429)", severity="low",
                category=self.category, host=surface.base_url or target, url=target,
                confidence="tentative", owasp=self.owasp, cwe=self.cwe,
                evidence={"requests": len(statuses), "statuses": sorted(set(statuses))},
                remediation="Apply per-identity rate limiting; do not key it on X-Forwarded-For alone.",
                source_skill=self.source_skill, stage="api_vuln")]
        return []

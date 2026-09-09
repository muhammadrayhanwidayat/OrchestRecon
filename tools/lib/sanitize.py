"""Redaction / denylist engine for extracted data.

Two profiles:
  - "skill"  : redact obvious secrets, keep canonical SSRF probe targets.
  - "vault"  : stricter; a matched live credential HARD-FAILS the build unless
               allow_redactions=True, forcing the operator to notice and rotate.

Every redaction is recorded in ``SanitizeReport.events``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Hosts / IPs that are legitimate payload content, never "leaks".
SSRF_ALLOWLIST = {
    "169.254.169.254",
    "metadata.google.internal",
    "127.0.0.1",
    "0.0.0.0",
    "10.0.0.1",
    "localhost",
    "::1",
    "[::1]",
    "[::ffff:169.254.169.254]",
}
DOC_HOSTS = {"example.com", "example.org", "target.example.com", "app.example.com", "test.example.com"}
OOB_HOSTS = {"burpcollaborator.net", "oastify.com", "interact.sh", "oast.pro", "oast.live", "oast.site", "oast.fun", "oast.me"}

# --- secret patterns (hard) -------------------------------------------------- #
TELEGRAM_TOKEN = re.compile(r"\b\d{8,10}:AA[\w-]{33}\b")
GITHUB_PAT = re.compile(r"\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")
AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
GENERIC_SECRET = re.compile(r"(?i)(api[_-]?key|secret|passwd|password|token)\s*[=:]\s*['\"]?([A-Za-z0-9/+=_-]{24,})")

# --- PII (vault profile) --------------------------------------------------- #
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_ID = re.compile(r"\b(?:\+62|62|0)8\d{7,12}\b")
LAB_FLAG = re.compile(r"(?:PTLAB_KEY|PTL\{[^}]+\}|(?i:flag)\{[^}]+\})")
REAL_TLD = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:go|or|ac|sch|mil|co|web)\.id\b", re.I)
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)


class HardFail(RuntimeError):
    pass


@dataclass
class SanitizeReport:
    events: list[str] = field(default_factory=list)
    hard_hits: list[str] = field(default_factory=list)

    def note(self, rule: str, where: str, sample: str = "") -> None:
        s = f"REDACT rule={rule} at={where}"
        if sample:
            s += f" sample={sample[:24]!r}"
        self.events.append(s)


def _host_ok(host: str) -> bool:
    h = host.strip().lower().strip("/")
    return h in SSRF_ALLOWLIST or h in DOC_HOSTS


def scrub_text(text: str, where: str, report: SanitizeReport, *, profile: str = "skill",
               allow_redactions: bool = False) -> str:
    """Return a sanitised copy of ``text``. May raise HardFail (vault profile)."""
    if not isinstance(text, str):
        return text
    out = text

    for rule, rx, repl in (
        ("telegram-token", TELEGRAM_TOKEN, "{{REDACTED_TOKEN}}"),
        ("github-pat", GITHUB_PAT, "{{REDACTED_PAT}}"),
        ("aws-key", AWS_KEY, "{{REDACTED_AWS_KEY}}"),
        ("jwt", JWT, "{{REDACTED_JWT}}"),
    ):
        if rx.search(out):
            report.note(rule, where)
            if rule == "telegram-token" and profile == "vault" and not allow_redactions:
                report.hard_hits.append(f"{rule} in {where}")
            out = rx.sub(repl, out)

    if GENERIC_SECRET.search(out):
        report.note("generic-secret", where)
        out = GENERIC_SECRET.sub(lambda m: f"{m.group(1)}={{{{REDACTED}}}}", out)

    # OOB collaborator domains -> placeholder
    for oob in OOB_HOSTS:
        if oob in out:
            report.note("oob-host", where, oob)
            out = re.sub(rf"[A-Za-z0-9.-]*{re.escape(oob)}", "{{OOB_DOMAIN}}", out)

    if profile == "vault":
        if LAB_FLAG.search(out):
            report.note("lab-flag", where)
            out = LAB_FLAG.sub("{{REDACTED_FLAG}}", out)
        if UUID.search(out):
            report.note("uuid", where)
            out = UUID.sub("{{UUID}}", out)
        if EMAIL.search(out):
            out = EMAIL.sub(lambda m: m.group(0) if m.group(0).endswith("example.com") else "{{EMAIL}}", out)
            report.note("email", where)
        if PHONE_ID.search(out):
            report.note("phone", where)
            out = PHONE_ID.sub("{{PHONE}}", out)
        if REAL_TLD.search(out):
            report.note("real-target", where)
            out = REAL_TLD.sub("{{TARGET}}", out)

    # Private IPs (both profiles) unless explicitly allowlisted
    def _ip_sub(m: re.Match) -> str:
        if m.group(0) in SSRF_ALLOWLIST:
            return m.group(0)
        report.note("private-ip", where, m.group(0))
        return "{{INTERNAL_IP}}"

    out = PRIVATE_IP.sub(_ip_sub, out)
    return out


def scrub_obj(obj, where: str, report: SanitizeReport, **kw):
    """Recursively scrub strings inside dict/list/str structures."""
    if isinstance(obj, str):
        return scrub_text(obj, where, report, **kw)
    if isinstance(obj, list):
        return [scrub_obj(v, f"{where}[{i}]", report, **kw) for i, v in enumerate(obj)]
    if isinstance(obj, dict):
        return {k: scrub_obj(v, f"{where}.{k}", report, **kw) for k, v in obj.items()}
    return obj


def finish(report: SanitizeReport) -> None:
    if report.hard_hits:
        raise HardFail(
            "Live credential(s) found in source material: "
            + "; ".join(report.hard_hits)
            + ". Rotate the credential and scrub the source, or pass --allow-redactions."
        )

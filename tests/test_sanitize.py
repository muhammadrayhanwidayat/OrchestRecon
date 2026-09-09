import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from lib.sanitize import HardFail, SanitizeReport, finish, scrub_text  # noqa: E402


@pytest.mark.parametrize("secret", [
    "8336716950:AAGmYhcXXIfGDy9Mq8WiHV3TDO4iUPjMXWM",
    "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "AKIAIOSFODNN7EXAMPLE",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop",
    "192.168.2.10",
    "10.10.14.7",
    "user@corp.example.net",
    "+6281234567890",
    "kalselprov.go.id",
    "FLAG{deadbeef}",
])
def test_secrets_and_pii_are_redacted(secret):
    rep = SanitizeReport()
    out = scrub_text(f"payload {secret} end", "t", rep, profile="vault", allow_redactions=True)
    assert secret not in out
    assert rep.events


@pytest.mark.parametrize("keep", [
    "169.254.169.254",
    "metadata.google.internal",
    "127.0.0.1",
    "http://169.254.169.254/latest/meta-data/",
    "user@example.com",
])
def test_ssrf_allowlist_and_doc_hosts_preserved(keep):
    rep = SanitizeReport()
    out = scrub_text(f"probe {keep} here", "t", rep, profile="vault", allow_redactions=True)
    assert keep in out


def test_vault_profile_hard_fails_on_live_token():
    rep = SanitizeReport()
    scrub_text("TOKEN = '8336716950:AAGmYhcXXIfGDy9Mq8WiHV3TDO4iUPjMXWM'", "note", rep, profile="vault")
    with pytest.raises(HardFail):
        finish(rep)


def test_skill_profile_does_not_hard_fail():
    rep = SanitizeReport()
    scrub_text("8336716950:AAGmYhcXXIfGDy9Mq8WiHV3TDO4iUPjMXWM", "s", rep, profile="skill")
    finish(rep)  # must not raise

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrecon.scope import ScopeError, ScopeGuard, parse_scope_spec  # noqa: E402


def test_wildcard_and_apex():
    g = ScopeGuard(["example.com", "*.example.com"])
    assert g.allows("example.com")
    assert g.allows("https://api.example.com/x")
    assert g.allows("deep.sub.example.com")
    assert not g.allows("evil.com")
    assert not g.allows("notexample.com")


def test_exclude_wins():
    g = ScopeGuard(["*.example.com"], ["staging.example.com"])
    assert g.allows("app.example.com")
    assert not g.allows("staging.example.com")


def test_private_ip_guard():
    g = ScopeGuard(["*"], allow_private=False)
    assert not g.allows("http://127.0.0.1:8080")
    assert not g.allows("http://10.1.2.3")
    assert not g.allows("http://192.168.1.1")
    g2 = ScopeGuard(["*"], allow_private=True)
    assert g2.allows("http://127.0.0.1:8080")


def test_from_target():
    g = ScopeGuard.from_target("https://shop.example.com")
    assert g.allows("example.com")
    assert g.allows("other.example.com")


def test_check_raises():
    g = ScopeGuard(["example.com"])
    with pytest.raises(ScopeError):
        g.check("https://evil.com")


def test_parse_spec_with_exclusions():
    inc, exc = parse_scope_spec("a.com, *.a.com, !dev.a.com")
    assert inc == ["a.com", "*.a.com"]
    assert exc == ["dev.a.com"]


def test_empty_scope_rejected():
    with pytest.raises(ScopeError):
        ScopeGuard([])

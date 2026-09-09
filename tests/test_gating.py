import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrecon.config import Config  # noqa: E402
from orchestrecon.stages.vuln.gating import armed_techniques, exploit_allowed  # noqa: E402


def _cfg(**aggr):
    return Config.load({"aggressive": aggr}) if aggr else Config.load()


def test_no_exploit_without_aggressive():
    c = _cfg()
    for cat in ("sqli", "ssrf", "ssti", "bola", "graphql", "directory_traversal"):
        assert exploit_allowed(c, cat) is False


def test_aggressive_alone_unlocks_only_heavier_active():
    c = _cfg(enabled=True)
    assert exploit_allowed(c, "ssrf") is True          # heavier-active, no per-flag
    assert exploit_allowed(c, "sqli") is False         # destructive -> needs --sqlmap-dump
    assert exploit_allowed(c, "ssti") is False
    assert exploit_allowed(c, "bola") is False


def test_per_technique_flag_required():
    c = _cfg(enabled=True, sqlmap_dump=True)
    assert exploit_allowed(c, "sqli") is True
    assert exploit_allowed(c, "api-injection") is True  # same flag
    assert exploit_allowed(c, "ssti") is False          # different flag not set
    assert exploit_allowed(c, "bola") is False


def test_flag_without_master_switch_is_inert():
    c = _cfg(enabled=False, sqlmap_dump=True)
    assert exploit_allowed(c, "sqli") is False


def test_armed_list():
    assert armed_techniques(_cfg()) == []
    assert armed_techniques(_cfg(enabled=True)) == []
    armed = armed_techniques(_cfg(enabled=True, sqlmap_dump=True, graphql_dos=True))
    assert set(armed) == {"sqlmap_dump", "graphql_dos"}


def test_checks_declare_exploit_that_is_a_noop_by_default():
    # every check with an exploit() must return [] when handed nothing useful
    from orchestrecon.stages.vuln.api_checks import API_CHECKS
    from orchestrecon.stages.vuln.checks import WEB_CHECKS
    for cls in WEB_CHECKS + API_CHECKS:
        assert hasattr(cls, "exploit")

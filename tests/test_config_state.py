import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrecon.config import Config  # noqa: E402
from orchestrecon.ratelimit import RateLimiter  # noqa: E402
from orchestrecon.state import STATUS_DONE, RunState  # noqa: E402


def test_precedence_cli_over_env_over_file_over_default(tmp_path, monkeypatch):
    cfg_file = tmp_path / "orchestrecon.yml"
    cfg_file.write_text("limits:\n  global_rps: 3\noperator: from-file\n")
    monkeypatch.setenv("ORCHESTRECON_OPERATOR", "from-env")
    monkeypatch.setenv("ORCHESTRECON_GLOBAL_RPS", "7")

    c = Config.load({"limits": {"global_rps": 99}}, str(cfg_file))
    assert c.get("limits", "global_rps") == 99            # CLI wins
    assert c.get("operator") == "from-env"                # env over file
    assert c.get("limits", "per_host_rps") == 5.0         # default untouched

    c2 = Config.load(None, str(cfg_file))
    assert c2.get("limits", "global_rps") == 7            # env over file
    assert c2.get("operator") == "from-env"


def test_digest_is_stable_and_redacts_token(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "8336716950:AAsecretsecretsecretsecretsecretsecx")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "123")
    c = Config.load()
    assert "AAsecret" not in str(c.redacted())
    assert c.digest() == Config.load().digest()


def test_state_resume_and_invalidation(tmp_path):
    p = tmp_path / "state.json"
    s = RunState(p, "t", "scope1", "cfg1", "data1", "3.0")
    s.mark("subdomain", STATUS_DONE, input_digest="d1", summary={"n": 5})
    assert s.is_fresh("subdomain", "d1")
    assert not s.is_fresh("subdomain", "d2")

    # same digests -> state survives reload
    s2 = RunState(p, "t", "scope1", "cfg1", "data1", "3.0")
    assert s2.is_fresh("subdomain", "d1")

    # changed data digest -> everything invalidated
    s3 = RunState(p, "t", "scope1", "cfg1", "data-CHANGED", "3.0")
    assert not s3.is_fresh("subdomain", "d1")


def test_ratelimiter_breaker():
    rl = RateLimiter(1000, 1000, breaker_threshold=3)
    assert not rl.is_open("h")
    rl.record_failure("h"); rl.record_failure("h")
    assert not rl.is_open("h")
    tripped = rl.record_failure("h")
    assert tripped and rl.is_open("h")
    rl.record_success("h")
    assert not rl.is_open("h")

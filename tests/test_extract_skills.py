import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import extract_skills  # noqa: E402
from lib.accumulator import Accumulator  # noqa: E402
from lib.sanitize import SanitizeReport  # noqa: E402


def _fake_skill(tmp_path: Path) -> Path:
    repo = tmp_path / "Anthropic-Cybersecurity-Skills"
    sdir = repo / "skills" / "performing-ssrf-vulnerability-exploitation" / "scripts"
    sdir.mkdir(parents=True)
    (repo / "skills" / "performing-ssrf-vulnerability-exploitation" / "SKILL.md").write_text(
        "---\nname: performing-ssrf-vulnerability-exploitation\nversion: '1.0'\nlicense: Apache-2.0\n---\nbody\n"
    )
    (sdir / "agent.py").write_text(textwrap.dedent('''
        import os  # noqa
        METADATA_PAYLOADS = [
            {"name": "AWS", "url": "http://169.254.169.254/latest/meta-data/", "indicator": "ami-id"},
        ]
        BYPASS_PAYLOADS = [{"name": "Decimal IP", "url": "http://2852039166/"}]
        INTERNAL_SCAN_PORTS = os.environ.get("PORTS")  # non-literal wanted symbol -> WARN
        SIDE_EFFECT = print("this must never run")
    '''))
    return repo


def test_extraction_is_literal_only_and_never_executes(tmp_path, capsys):
    repo = _fake_skill(tmp_path)
    acc = Accumulator()
    extract_skills.extract(repo, acc, SanitizeReport())

    # the fake skill module was never imported
    assert not [m for m in sys.modules if "agent" in m and "performing" in m]
    # its print() side effect never fired
    assert "this must never run" not in capsys.readouterr().out

    entries = acc.payloads["payloads/ssrf"]
    assert any(e["payload"] == "http://169.254.169.254/latest/meta-data/" for e in entries)
    assert any(e["payload"] == "http://2852039166/" for e in entries)
    assert any("non-literal symbol=INTERNAL_SCAN_PORTS" in w for w in acc.warnings)


def test_no_skills_dir_raises(tmp_path):
    import pytest
    with pytest.raises(SystemExit):
        extract_skills.extract(tmp_path, Accumulator(), SanitizeReport())

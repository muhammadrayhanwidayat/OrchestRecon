import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import extract_vault  # noqa: E402
from lib.accumulator import Accumulator  # noqa: E402
from lib.sanitize import HardFail, SanitizeReport, finish  # noqa: E402


def _mini_vault(tmp_path: Path) -> Path:
    v = tmp_path / "Vault"
    (v / "my learning").mkdir(parents=True)
    (v / "bug hunting").mkdir(parents=True)
    (v / "pentest project").mkdir(parents=True)
    (v / "my learning" / "owasp api.md").write_text(
        "# BOLA\n\n- Coba ganti object id di endpoint /api/orders/123\n"
        "- Enumerate sequential and UUID ids with a second account\n"
    )
    (v / "bug hunting" / "methodologi otomatis.md").write_text(
        "# Konsep\n\n- subfinder lalu httpx lalu nuclei\n- push hasil ke telegram\n\n"
        "```python\nTOKEN = '8336716950:AAGmYhcXXIfGDy9Mq8WiHV3TDO4iUPjMXWM'\n```\n"
    )
    # DENY_LIST files - must never be opened
    (v / "bug hunting" / "kalsel.md").write_text("SECRET GOVERNMENT RECON\n")
    (v / "pentest project" / "xcode.md").write_text("CLIENT ENGAGEMENT SCOPE\n")
    return v


def test_deny_list_files_are_never_opened(tmp_path, monkeypatch):
    v = _mini_vault(tmp_path)
    opened = []
    real_read = Path.read_text

    def spy(self, *a, **k):
        opened.append(self.as_posix())
        return real_read(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", spy)
    acc = Accumulator()
    rep = SanitizeReport()
    extract_vault.extract(v, acc, rep)
    with pytest.raises(HardFail):
        finish(rep)  # token in prose file -> hard fail

    assert not any("kalsel.md" in p for p in opened)
    assert not any("xcode.md" in p for p in opened)
    assert not any("pentest project" in p for p in opened)


def test_allow_redactions_lets_build_proceed_and_scrubs_token(tmp_path):
    v = _mini_vault(tmp_path)
    acc = Accumulator()
    rep = SanitizeReport()
    extract_vault.extract(v, acc, rep, allow_redactions=True)
    finish(rep)  # must not raise now

    blob = repr(acc.methodology)
    assert "8336716950:AA" not in blob
    assert any("bola" in s["id"].lower() or "konsep" in s["id"].lower()
               for secs in acc.methodology.values() for s in secs)


def test_missing_vault_is_a_soft_skip(tmp_path):
    acc = Accumulator()
    extract_vault.extract(tmp_path / "nope", acc, SanitizeReport())
    assert any("vault not found" in w for w in acc.warnings)

"""In-process pipeline smoke test: start the vulnerable Flask app on a random
port, run the full pipeline against it, assert the headline findings.

Runs in normal CI (no docker). Skipped if Flask or httpx are unavailable.
"""

import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("flask")
if shutil.which("httpx") is None:
    pytest.skip("projectdiscovery httpx not on PATH", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "tests" / "e2e" / "vulnapp" / "app.py"

pytestmark = pytest.mark.slow


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def vulnapp():
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-c",
         f"import sys; sys.argv=['app']; "
         f"exec(open(r'{APP}').read().replace('port=8000', 'port={port}'))"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield port
    proc.terminate()
    proc.wait(timeout=5)


def test_full_pipeline_against_local_vulnapp(vulnapp, tmp_path):
    port = vulnapp
    from orchestrecon.cli import main

    cfg = tmp_path / "cfg.yml"
    cfg.write_text(
        "authorized: true\noperator: smoke\n"
        "scope: {include: ['127.0.0.1', 'localhost'], allow_private: true}\n"
        "limits: {global_rps: 100, per_host_rps: 100, request_budget_per_check: 80}\n"
        "oob: {provider: none}\n"
        "stages:\n"
        "  subdomain: {enabled: false}\n  takeover: {enabled: false}\n"
        "  portscan: {enabled: false}\n  nuclei: {enabled: false}\n"
        "  content_discovery: {enabled: false}\n"
        f"  api_vuln: {{enabled: true, base_url: 'http://127.0.0.1:{port}/api', "
        f"openapi_url: 'http://127.0.0.1:{port}/api/openapi.json', token_a: 't'}}\n"
        "telegram: {enabled: false}\n"
    )
    rc = main([f"127.0.0.1:{port}", "--config", str(cfg), "--output", str(tmp_path / "out"),
               "--i-am-authorized", "--skip-validation", "--no-telegram",
               "--scope", "127.0.0.1,localhost"])
    assert rc == 0

    report = json.loads((tmp_path / "out" / f"127_0_0_1_{port}" / "report" / "report.json").read_text())
    cats = {f["category"] for f in report["findings"]}
    assert {"xss", "open_redirect"} <= cats
    assert report["stats"]["total"] >= 3

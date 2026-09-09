"""End-to-end pipeline test against the local docker lab.

Skipped unless RUN_E2E=1 and `docker compose` is available.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

E2E = Path(__file__).parent
ROOT = E2E.parents[1]


def _compose():
    """`docker compose` (v2 plugin) or the standalone `docker-compose` binary."""
    if subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0:
        return ["docker", "compose"]
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    return None


pytestmark = pytest.mark.skipif(
    os.getenv("RUN_E2E") != "1" or shutil.which("docker") is None or _compose() is None,
    reason="set RUN_E2E=1 and install docker (with compose) to run the e2e lab",
)


@pytest.fixture(scope="module")
def lab():
    dc = _compose()
    subprocess.run([*dc, "up", "-d", "--build"], cwd=E2E, check=True)
    try:
        for _ in range(60):
            try:
                subprocess.run(["curl", "-sf", "http://localhost:8000/"], check=True,
                               capture_output=True)
                break
            except subprocess.CalledProcessError:
                time.sleep(2)
        yield
    finally:
        subprocess.run([*dc, "down", "-v"], cwd=E2E, check=False)


def test_full_pipeline_finds_expected_bugs(lab):
    out = tempfile.mkdtemp(prefix="orz-e2e-")
    subprocess.run([sys.executable, str(ROOT / "main.py"), "localhost:8000",
                    "--config", str(E2E / "orchestrecon.yml"), "--output", out,
                    "--i-am-authorized", "--skip-validation", "--no-telegram",
                    "--scope", "localhost,127.0.0.1"],
                   check=False, cwd=ROOT)
    report = json.loads(Path(out, "localhost_8000", "report", "report.json").read_text())
    cats = {f["category"] for f in report["findings"]}
    assert {"xss", "sqli", "open_redirect", "directory_traversal"} <= cats
    assert report["stats"]["total"] >= 6

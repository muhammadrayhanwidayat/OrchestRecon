"""Out-of-band interaction capture for blind vulnerability checks.

Providers:
  none       - no listener; blind checks degrade to time-based, confidence 'tentative'
  interactsh - spawn `interactsh-client -json`, poll its stdout
  domain     - caller supplies a listener domain; interactions cannot be auto-confirmed
"""

from __future__ import annotations

import json
import random
import string
import subprocess
import threading
import time


def _rand(n: int = 10) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


class OOBManager:
    def __init__(self, config, stop: threading.Event | None = None):
        oob = config.get("oob", default={}) or {}
        self.provider = oob.get("provider", "none")
        self.user_domain = oob.get("domain", "")
        self.stop = stop or threading.Event()
        self._proc: subprocess.Popen | None = None
        self._domain = ""
        self._interactions: list[dict] = []
        self._lock = threading.Lock()
        self._reader: threading.Thread | None = None
        if self.provider == "interactsh":
            self._start_interactsh()
        elif self.provider == "domain":
            self._domain = self.user_domain

    # ---- lifecycle ------------------------------------------------
    def _start_interactsh(self) -> None:
        import shutil
        if not shutil.which("interactsh-client"):
            self.provider = "none"
            return
        try:
            self._proc = subprocess.Popen(
                ["interactsh-client", "-json", "-o", "/dev/stdout"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
            )
        except OSError:
            self.provider = "none"
            return
        # first non-JSON lines carry the session domain
        deadline = time.time() + 15
        while time.time() < deadline and not self._domain:
            line = self._proc.stdout.readline()
            if not line:
                break
            line = line.strip()
            if line.endswith(".oast.pro") or line.endswith(".oast.live") or ".interact" in line:
                self._domain = line.split()[-1].strip()
            elif line.startswith("{"):
                self._ingest(line)
                break
        if not self._domain:
            self.provider = "none"
            self.close()
            return
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        while not self.stop.is_set() and self._proc and self._proc.poll() is None:
            line = self._proc.stdout.readline()
            if not line:
                break
            if line.strip().startswith("{"):
                self._ingest(line.strip())

    def _ingest(self, line: str) -> None:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return
        with self._lock:
            self._interactions.append({
                "type": data.get("protocol", "").lower(),
                "full_id": data.get("full-id") or data.get("unique-id", ""),
                "remote": data.get("remote-address", ""),
                "at": data.get("timestamp", ""),
            })

    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()

    # ---- api ----------------------------------------------------
    @property
    def available(self) -> bool:
        return self.provider in ("interactsh", "domain") and bool(self._domain)

    @property
    def can_confirm(self) -> bool:
        return self.provider == "interactsh" and bool(self._domain)

    def new_token(self) -> tuple[str, str]:
        """Return (token, host). Payloads should hit http://<host>/."""
        token = _rand()
        if not self._domain:
            return token, ""
        return token, f"{token}.{self._domain}"

    def poll(self, token: str, wait: float = 0.0) -> dict | None:
        if not self.can_confirm:
            return None
        deadline = time.time() + wait
        while True:
            with self._lock:
                for it in self._interactions:
                    if token in it.get("full_id", ""):
                        return it
            if time.time() >= deadline:
                return None
            time.sleep(0.5)

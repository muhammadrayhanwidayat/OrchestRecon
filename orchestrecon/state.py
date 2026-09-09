"""Resumable per-target run state (output/<target>/state.json)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path

SCHEMA_VERSION = 1
STATUS_PENDING, STATUS_RUNNING, STATUS_DONE, STATUS_FAILED, STATUS_SKIPPED = (
    "pending", "running", "done", "failed", "skipped",
)


def _digest(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(str(p).encode())
        h.update(b"\x00")
    return "sha256:" + h.hexdigest()[:16]


class RunState:
    def __init__(self, path: Path, target: str, scope_digest: str,
                 config_digest: str, data_digest: str, version: str):
        self.path = Path(path)
        self.target = target
        self.scope_digest = scope_digest
        self.config_digest = config_digest
        self.data_digest = data_digest
        self.version = version
        self.stages: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            saved = json.loads(self.path.read_text())
        except (json.JSONDecodeError, OSError):
            return
        # invalidate everything if scope / config / data changed
        if (saved.get("scope_digest") == self.scope_digest
                and saved.get("config_digest") == self.config_digest
                and saved.get("data_digest") == self.data_digest):
            self.stages = saved.get("stages", {})

    def flush(self) -> None:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "target": self.target,
            "scope_digest": self.scope_digest,
            "config_digest": self.config_digest,
            "data_digest": self.data_digest,
            "orchestrecon_version": self.version,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "stages": self.stages,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".state-", suffix=".json")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(payload, f, indent=2, sort_keys=True)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ---- stage bookkeeping ------------------------------------------
    def input_digest(self, stage: str, upstream_summaries: dict, config_slice: str) -> str:
        return _digest(stage, json.dumps(upstream_summaries, sort_keys=True),
                       config_slice, self.data_digest)

    def is_fresh(self, stage: str, input_digest: str) -> bool:
        rec = self.stages.get(stage)
        return bool(rec and rec.get("status") == STATUS_DONE and rec.get("input_digest") == input_digest)

    def mark(self, stage: str, status: str, *, input_digest: str = "", summary: dict | None = None,
             outputs: list[str] | None = None, error: str | None = None,
             started: float | None = None) -> None:
        rec = self.stages.setdefault(stage, {"attempts": 0})
        if status == STATUS_RUNNING:
            rec["attempts"] = rec.get("attempts", 0) + 1
            rec["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec["status"] = status
        if input_digest:
            rec["input_digest"] = input_digest
        if summary is not None:
            rec["summary"] = summary
        if outputs is not None:
            rec["output_files"] = outputs
        rec["error"] = error
        if started is not None:
            rec["duration_s"] = round(time.time() - started, 2)
        self.flush()

    def summary_of(self, stage: str) -> dict:
        return self.stages.get(stage, {}).get("summary", {})

"""Layered configuration.

Precedence (high -> low):
    1. explicit CLI flags
    2. environment (ORCHESTRECON_*, plus .env already loaded by the caller)
    3. config file (orchestrecon.yml)
    4. built-in defaults (this module)

The config is a plain nested dict wrapped in ``Config`` for dotted access and
digesting. Keep it JSON-serialisable.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

DEFAULTS: dict[str, Any] = {
    "output_dir": "output",
    "data_dir": "data",
    "operator": "",
    "authorized": False,
    "scope": {"include": [], "exclude": [], "allow_private": False},
    "limits": {
        "global_rps": 10.0,
        "per_host_rps": 5.0,
        "domain_concurrency": 2,
        "host_concurrency": 4,
        "request_budget_per_check": 300,
        "nuclei_rate": 150,
        "ffuf_rate": 50,
        "http_timeout": 15,
        "http_retries": 2,
    },
    "stages": {
        "subdomain": {"enabled": True},
        "livehosts": {"enabled": True, "cdn": False},
        "tech_detect": {"enabled": True},
        "portscan": {"enabled": True},
        "takeover": {"enabled": True},
        "crawl": {"enabled": True, "depth": 3},
        "content_discovery": {"enabled": True, "wordlist": ""},
        "js_analysis": {"enabled": True},
        "param_discovery": {"enabled": True},
        "web_vuln": {"enabled": True},
        "api_vuln": {"enabled": True, "base_url": "", "openapi_url": "",
                     "token_a": "", "token_b": ""},
        "nuclei": {
            "enabled": True,
            "templates": ["http/cves/", "http/exposures/", "http/misconfiguration/", "http/exposed-panels/"],
            "severity": ["low", "medium", "high", "critical"],
        },
    },
    "oob": {"provider": "none", "domain": "", "builtin_bind": ""},
    "aggressive": {
        "enabled": False,
        "sqlmap_dump": False,
        "bola_write": False,
        "ssti_rce": False,
        "prototype_pollution_rce": False,
        "traversal_deep": False,
        "xxe_oob": False,
        "graphql_dos": False,
        "ffuf_aggressive": False,
    },
    "report": {"formats": ["json", "md"], "html": False},
    "telegram": {"enabled": True, "min_severity": "medium"},
    "tools": {},
}

CONFIG_SEARCH = [
    "orchestrecon.yml",
    "orchestrecon.yaml",
    str(Path.home() / ".config" / "orchestrecon" / "config.yml"),
]

_ENV_MAP = {
    "ORCHESTRECON_OPERATOR": ("operator",),
    "ORCHESTRECON_OUTPUT_DIR": ("output_dir",),
    "ORCHESTRECON_DATA_DIR": ("data_dir",),
    "ORCHESTRECON_GLOBAL_RPS": ("limits", "global_rps"),
    "ORCHESTRECON_PER_HOST_RPS": ("limits", "per_host_rps"),
    "ORCHESTRECON_DOMAIN_CONCURRENCY": ("limits", "domain_concurrency"),
    "ORCHESTRECON_HOST_CONCURRENCY": ("limits", "host_concurrency"),
    "ORCHESTRECON_OOB_PROVIDER": ("oob", "provider"),
    "ORCHESTRECON_OOB_DOMAIN": ("oob", "domain"),
}


def _deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        elif v is not None:
            out[k] = v
    return out


def _set_path(d: dict, path: tuple[str, ...], value: Any) -> None:
    for key in path[:-1]:
        d = d.setdefault(key, {})
    d[path[-1]] = value


def _coerce(value: str) -> Any:
    low = value.strip().lower()
    if low in ("true", "false"):
        return low == "true"
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


class Config:
    def __init__(self, data: dict):
        self._data = data

    # ---- access -------------------------------------------------------
    def get(self, *path: str, default: Any = None) -> Any:
        node: Any = self._data
        for key in path:
            if not isinstance(node, dict) or key not in node:
                return default
            node = node[key]
        return node

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    @property
    def data(self) -> dict:
        return self._data

    def redacted(self) -> dict:
        d = copy.deepcopy(self._data)
        tg = d.get("telegram", {})
        for k in ("token", "chat_id"):
            if tg.get(k):
                tg[k] = "***"
        return d

    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(
            json.dumps(self.redacted(), sort_keys=True).encode()
        ).hexdigest()[:16]

    # ---- construction ----------------------------------------------
    @classmethod
    def load(cls, cli_overrides: dict | None = None, config_path: str | None = None) -> Config:
        data = copy.deepcopy(DEFAULTS)

        # 3. config file
        path = None
        if config_path:
            path = Path(config_path)
        else:
            for cand in CONFIG_SEARCH:
                if Path(cand).is_file():
                    path = Path(cand)
                    break
        if path and path.is_file():
            if yaml is None:
                raise RuntimeError("pyyaml is required to read a config file")
            file_data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            data = _deep_merge(data, file_data)
            data["_config_file"] = str(path)

        # 2. environment
        for env_key, dpath in _ENV_MAP.items():
            if env_key in os.environ:
                _set_path(data, dpath, _coerce(os.environ[env_key]))
        if os.getenv("TELEGRAM_BOT_TOKEN") or os.getenv("TELEGRAM_TOKEN"):
            _set_path(data, ("telegram", "token"),
                      os.getenv("TELEGRAM_BOT_TOKEN") or os.getenv("TELEGRAM_TOKEN"))
        if os.getenv("TELEGRAM_CHAT_ID"):
            _set_path(data, ("telegram", "chat_id"), os.getenv("TELEGRAM_CHAT_ID"))

        # 1. CLI overrides (already a nested dict of only-set values)
        if cli_overrides:
            data = _deep_merge(data, cli_overrides)

        return cls(data)

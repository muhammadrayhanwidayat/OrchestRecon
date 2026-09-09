"""External-binary discovery, in three tiers."""

from __future__ import annotations

import shutil

from colorama import Fore, Style

REQUIRED = {
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "nmap": "apt install nmap  /  brew install nmap",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
}
RECOMMENDED = {
    "amass": "go install github.com/owasp-amass/amass/v4/...@master",
    "assetfinder": "go install github.com/tomnomnom/assetfinder@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "gau": "go install github.com/lc/gau/v2/cmd/gau@latest",
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "gf": "go install github.com/tomnomnom/gf@latest",
    "dnsx": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "interactsh-client": "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
}
AGGRESSIVE = {
    "sqlmap": "apt install sqlmap  /  pip install sqlmap",
    "dalfox": "go install github.com/hahwul/dalfox/v2@latest",
}


def _which(name: str, overrides: dict) -> str | None:
    return overrides.get(name) or shutil.which(name)


def validate_environment(config, *, need_aggressive: set[str] | None = None) -> tuple[bool, dict]:
    overrides = config.get("tools", default={}) or {}
    found: dict[str, str] = {}
    missing_required: list[str] = []
    missing_recommended: list[str] = []

    print(f"\n{Fore.YELLOW}[*] Validating environment...{Style.RESET_ALL}")

    for name, hint in REQUIRED.items():
        path = _which(name, overrides)
        if path:
            found[name] = path
        else:
            missing_required.append(name)
            print(f"{Fore.RED}[✗] required: {name}{Style.RESET_ALL}  ->  {hint}")

    for name, hint in RECOMMENDED.items():
        path = _which(name, overrides)
        if path:
            found[name] = path
        else:
            missing_recommended.append(name)
            print(f"{Fore.YELLOW}[!] optional: {name} (dependent stage auto-disabled)  ->  {hint}{Style.RESET_ALL}")

    ok = not missing_required
    for name in (need_aggressive or set()):
        hint = AGGRESSIVE.get(name, "")
        path = _which(name, overrides)
        if path:
            found[name] = path
        else:
            ok = False
            print(f"{Fore.RED}[✗] aggressive flag needs: {name}{Style.RESET_ALL}  ->  {hint}")

    if ok:
        print(f"{Fore.GREEN}[✓] required tools present ({len(found)} binaries found){Style.RESET_ALL}")
    return ok, {"found": sorted(found), "missing_required": missing_required,
                "missing_recommended": missing_recommended}


def has(name: str, config) -> bool:
    return _which(name, config.get("tools", default={}) or {}) is not None

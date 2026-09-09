"""
Live Host Detection Module
Uses: httpx for probing alive hosts

Emits two artefacts in the output dir:
  - alive.txt   one clean ``scheme://host[:port]`` URL per line (feeds nuclei/crawl)
  - alive.json  the raw httpx JSONL (status, title, tech, cdn, webserver, ...)
"""

import json
import subprocess
from pathlib import Path

from colorama import Fore, Style

MATCH_CODES = "200,201,202,204,301,302,307,308,401,403,405"


class LiveHostChecker:
    def __init__(self, output_dir, cdn=False):
        self.output_dir = Path(output_dir)
        self.alive_file = self.output_dir / "alive.txt"
        self.alive_json = self.output_dir / "alive.json"
        # `-cdn` downloads a CDN-range DB on first use and can stall a cold run
        # for minutes with no output. It's informational only, so it's opt-in.
        self.cdn = bool(cdn)

    def _resolve_input(self, input_file, subdomains_list):
        """Return (target_path, temp_path_to_cleanup)."""
        if input_file and Path(input_file).exists():
            print(f"{Fore.CYAN}[*] Using input file: {input_file}{Style.RESET_ALL}")
            return Path(input_file), None
        if subdomains_list:
            print(f"{Fore.CYAN}[*] Using provided list of {len(subdomains_list)} host(s){Style.RESET_ALL}")
            temp_input = self.output_dir / "temp_subdomains.txt"
            temp_input.write_text("\n".join(str(s).strip() for s in subdomains_list if str(s).strip()) + "\n")
            return temp_input, temp_input
        fallback = self.output_dir / "subfinder.txt"
        if fallback.exists():
            print(f"{Fore.CYAN}[*] Auto-detected input file: {fallback}{Style.RESET_ALL}")
            return fallback, None
        return None, None

    def check(self, input_file=None, subdomains_list=None):
        """Probe hosts for liveness. Returns a list of clean URLs."""
        print(f"{Fore.YELLOW}[*] Running httpx (liveness)...{Style.RESET_ALL}")

        target_input, temp_input = self._resolve_input(input_file, subdomains_list)
        if target_input is None:
            print(f"{Fore.RED}[✗] No input provided for httpx{Style.RESET_ALL}")
            return []

        try:
            cmd = [
                'httpx',
                '-l', str(target_input),
                '-json',
                '-mc', MATCH_CODES,
                '-td',           # technology detection
                '-server',       # webserver header
                '-title',
                '-timeout', '10',
                '-retries', '1',
                '-silent',
                '-no-color',
                '-o', str(self.alive_json),
            ]
            if self.cdn:
                cmd.append('-cdn')
            subprocess.run(cmd, capture_output=True, text=True, timeout=600)

            live_hosts = self._parse_json()
            if not live_hosts:
                print(f"{Fore.YELLOW}[!] No live hosts found{Style.RESET_ALL}")
                return []

            self.alive_file.write_text("\n".join(live_hosts) + "\n")
            print(f"{Fore.GREEN}[✓] Found {len(live_hosts)} live hosts{Style.RESET_ALL}")
            return live_hosts

        except subprocess.TimeoutExpired:
            print(f"{Fore.RED}[✗] httpx timed out{Style.RESET_ALL}")
            return []
        except Exception as e:  # noqa: BLE001 - stage must never raise
            print(f"{Fore.RED}[✗] httpx error: {str(e)}{Style.RESET_ALL}")
            return []
        finally:
            if temp_input and temp_input.exists():
                temp_input.unlink()

    def _parse_json(self):
        """Read alive.json (JSONL) -> deduped list of clean URLs."""
        if not self.alive_json.exists():
            return []
        seen = []
        for line in self.alive_json.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = row.get('url') or row.get('input')
            if url and url not in seen:
                seen.append(url)
        return seen

    def load_details(self):
        """Return the parsed httpx rows (for richer downstream stages)."""
        rows = []
        if not self.alive_json.exists():
            return rows
        for line in self.alive_json.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return rows

"""
Nuclei Vulnerability Scanning Module
Focuses on CVEs, exposed configs, and misconfigurations
"""

import json
import subprocess
from pathlib import Path

from colorama import Fore, Style

# Default template selectors. These are directories inside the standard
# nuclei-templates tree; nuclei tolerates a selector that matches nothing.
DEFAULT_TEMPLATES = [
    "http/cves/",
    "http/exposures/",
    "http/misconfiguration/",
    "http/exposed-panels/",
]
DEFAULT_SEVERITY = "low,medium,high,critical"
DEFAULT_RATE_LIMIT = 150


class NucleiScanner:
    def __init__(self, output_dir, templates=None, severity=None, rate_limit=None):
        self.output_dir = Path(output_dir)
        self.results_file = self.output_dir / "nuclei_results.txt"
        self.json_file = self.output_dir / "nuclei_results.json"
        self.templates = list(templates) if templates else list(DEFAULT_TEMPLATES)
        self.severity = severity or DEFAULT_SEVERITY
        self.rate_limit = int(rate_limit) if rate_limit else DEFAULT_RATE_LIMIT

    def _resolve_targets(self, targets):
        """Accept a list of hosts, a Path/str to a file, or None."""
        if targets is None:
            return []
        if isinstance(targets, (str, Path)):
            path = Path(targets)
            if not path.exists():
                return []
            return [line.strip() for line in path.read_text().splitlines() if line.strip()]
        return [str(t).strip() for t in targets if str(t).strip()]

    def scan(self, targets=None):
        """Run Nuclei against a list of hosts or a targets file.

        ``targets`` may be a list of URLs, a path to a newline-delimited file,
        or None (returns no findings).
        """
        print(f"{Fore.YELLOW}[*] Starting Nuclei vulnerability scan...{Style.RESET_ALL}")

        host_list = self._resolve_targets(targets)
        if not host_list:
            print(f"{Fore.YELLOW}[!] No live hosts to scan{Style.RESET_ALL}")
            return []

        # Create temp file with live hosts
        temp_targets = self.output_dir / "temp_targets.txt"
        with open(temp_targets, 'w') as f:
            for host in host_list:
                f.write(f"{host}\n")

        findings = []

        try:
            print(f"{Fore.YELLOW}[*] Running Nuclei on {len(host_list)} host(s) (this may take a while)...{Style.RESET_ALL}")

            cmd = [
                'nuclei',
                '-l', str(temp_targets),
                '-severity', self.severity,
                '-rate-limit', str(self.rate_limit),
                '-jsonl',
                '-o', str(self.json_file),
                '-silent',
            ]
            for tmpl in self.templates:
                cmd.extend(['-t', tmpl])

            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=1800
            )

            # Parse JSON results
            if self.json_file.exists():
                findings = self.parse_results()

            # Create human-readable output
            if findings:
                self.create_readable_report(findings)
                print(f"{Fore.GREEN}[✓] Nuclei scan complete - {len(findings)} findings{Style.RESET_ALL}")
                print(f"{Fore.GREEN}[✓] Results saved to {self.results_file}{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}[!] No vulnerabilities found{Style.RESET_ALL}")

        except subprocess.TimeoutExpired:
            print(f"{Fore.RED}[✗] Nuclei scan timed out{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[✗] Nuclei error: {str(e)}{Style.RESET_ALL}")
        finally:
            # Clean up temp file
            if temp_targets.exists():
                temp_targets.unlink()

        return findings

    def parse_results(self):
        """Parse Nuclei JSON output"""
        findings = []

        try:
            with open(self.json_file, 'r') as f:
                for line in f:
                    if line.strip():
                        try:
                            data = json.loads(line)
                            info = data.get('info', {}) or {}
                            matched = data.get('matched-at') or data.get('matched_at') or 'N/A'
                            finding = {
                                'template_id': data.get('template-id') or data.get('templateID', 'N/A'),
                                'name': info.get('name', 'N/A'),
                                'severity': info.get('severity', 'N/A'),
                                'host': data.get('host', 'N/A'),
                                'url': matched,
                                'matched_at': matched,
                                'description': info.get('description', 'N/A'),
                                'source_skill': 'nuclei',
                            }
                            findings.append(finding)
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            print(f"{Fore.RED}[✗] Error parsing Nuclei results: {str(e)}{Style.RESET_ALL}")

        return findings

    def create_readable_report(self, findings):
        """Create human-readable report"""
        with open(self.results_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("NUCLEI VULNERABILITY SCAN RESULTS\n")
            f.write("=" * 80 + "\n\n")

            # Group by severity
            severity_groups = {'critical': [], 'high': [], 'medium': [], 'low': [], 'info': []}

            for finding in findings:
                severity = str(finding.get('severity', '')).lower()
                if severity in severity_groups:
                    severity_groups[severity].append(finding)
                else:
                    severity_groups.setdefault('info', []).append(finding)

            # Write findings by severity
            for severity in ['critical', 'high', 'medium', 'low', 'info']:
                if severity_groups[severity]:
                    f.write(f"\n{'#' * 80}\n")
                    f.write(f"SEVERITY: {severity.upper()} ({len(severity_groups[severity])} findings)\n")
                    f.write(f"{'#' * 80}\n\n")

                    for idx, finding in enumerate(severity_groups[severity], 1):
                        f.write(f"[{idx}] {finding['name']}\n")
                        f.write(f"    Template: {finding['template_id']}\n")
                        f.write(f"    Host: {finding['host']}\n")
                        f.write(f"    Matched: {finding['matched_at']}\n")
                        f.write(f"    Description: {finding['description']}\n")
                        f.write("\n" + "-" * 80 + "\n\n")

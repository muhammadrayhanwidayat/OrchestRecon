"""
Nuclei Vulnerability Scanning Module
Focuses on CVEs, exposed configs, and misconfigurations
"""

import subprocess
import json
from pathlib import Path
from colorama import Fore, Style

class NucleiScanner:
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
        self.results_file = self.output_dir / "nuclei_results.txt"
        self.json_file = self.output_dir / "nuclei_results.json"
    
    def scan(self, live_hosts):
        """Run Nuclei scanner on live hosts"""
        print(f"{Fore.YELLOW}[*] Starting Nuclei vulnerability scan...{Style.RESET_ALL}")
        
        if not live_hosts:
            print(f"{Fore.YELLOW}[!] No live hosts to scan{Style.RESET_ALL}")
            return []
        
        # Create temp file with live hosts
        temp_targets = self.output_dir / "temp_targets.txt"
        with open(temp_targets, 'w') as f:
            for host in live_hosts:
                f.write(f"{host}\n")
        
        findings = []
        
        try:
            print(f"{Fore.YELLOW}[*] Running Nuclei (this may take a while)...{Style.RESET_ALL}")
            
            # Run Nuclei with specific templates
            # -l: list of targets
            # -t: templates to use
            # -s: severity filter
            # -json: JSON output
            # -silent: reduce noise
            result = subprocess.run(
                [
                    'nuclei',
                    '-l', str(temp_targets),

                    '-p', 'profiles/cves.yml',

                    '-t', 'http/exposures',
                    '-t', 'misconfigurations',
                    '-t', 'http/exposed-panels',

                    '-severity', 'medium,high,critical',
                    '-json',
                    '-o', str(self.json_file),
                    '-silent'
                ],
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
                            finding = {
                                'template_id': data.get('template-id', 'N/A'),
                                'name': data.get('info', {}).get('name', 'N/A'),
                                'severity': data.get('info', {}).get('severity', 'N/A'),
                                'host': data.get('host', 'N/A'),
                                'matched_at': data.get('matched-at', 'N/A'),
                                'description': data.get('info', {}).get('description', 'N/A')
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
            severity_groups = {'critical': [], 'high': [], 'medium': []}
            
            for finding in findings:
                severity = finding['severity'].lower()
                if severity in severity_groups:
                    severity_groups[severity].append(finding)
            
            # Write findings by severity
            for severity in ['critical', 'high', 'medium']:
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
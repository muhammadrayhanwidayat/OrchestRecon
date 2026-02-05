"""
Port Scanning Module
Uses: nmap for quick and deep scans
"""

import subprocess
import re
from pathlib import Path
from urllib.parse import urlparse
from colorama import Fore, Style

class PortScanner:
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
        self.interesting_ports = [8080, 8443, 8888, 3000, 8000, 9000, 8081]
    
    def extract_host(self, url):
        """Extract hostname from URL"""
        parsed = urlparse(url)
        return parsed.netloc if parsed.netloc else url
    
    def quick_scan(self, host):
        """Run quick nmap scan on top 1000 ports"""
        print(f"{Fore.YELLOW}[*] Quick scanning {host}...{Style.RESET_ALL}")
        
        output_file = self.output_dir / f"nmap_quick_{host.replace(':', '_')}.txt"
        
        try:
            subprocess.run(
                [
                    'nmap',
                    '-T4',
                    '--top-ports', '1000',
                    '-oN', str(output_file),
                    host
                ],
                capture_output=True,
                timeout=300  # 5 minutes per host
            )
            
            # Parse results for open ports
            open_ports = self.parse_nmap_output(output_file)
            
            if open_ports:
                print(f"{Fore.GREEN}[✓] Found {len(open_ports)} open ports on {host}{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}[!] No open ports found on {host}{Style.RESET_ALL}")
            
            return open_ports
            
        except subprocess.TimeoutExpired:
            print(f"{Fore.RED}[✗] Nmap scan timed out for {host}{Style.RESET_ALL}")
            return []
        except Exception as e:
            print(f"{Fore.RED}[✗] Nmap error on {host}: {str(e)}{Style.RESET_ALL}")
            return []
    
    def deep_scan(self, host, ports):
        """Run deep nmap scan with service detection on specific ports"""
        port_list = ','.join(map(str, ports))
        print(f"{Fore.YELLOW}[*] Deep scanning {host} on ports {port_list}...{Style.RESET_ALL}")
        
        output_file = self.output_dir / f"nmap_deep_{host.replace(':', '_')}.txt"
        
        try:
            subprocess.run(
                [
                    'nmap',
                    '-sCV',
                    '-p', port_list,
                    '-oN', str(output_file),
                    host
                ],
                capture_output=True,
                timeout=600  # 10 minutes for deep scan
            )
            
            print(f"{Fore.GREEN}[✓] Deep scan complete for {host}{Style.RESET_ALL}")
            
        except subprocess.TimeoutExpired:
            print(f"{Fore.RED}[✗] Deep scan timed out for {host}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}[✗] Deep scan error on {host}: {str(e)}{Style.RESET_ALL}")
    
    def parse_nmap_output(self, output_file):
        """Parse nmap output file for open ports"""
        open_ports = []
        
        try:
            with open(output_file, 'r') as f:
                for line in f:
                    # Match lines like: 80/tcp   open  http
                    match = re.match(r'^(\d+)/tcp\s+open', line)
                    if match:
                        port = int(match.group(1))
                        open_ports.append(port)
        except Exception as e:
            print(f"{Fore.RED}[✗] Error parsing nmap output: {str(e)}{Style.RESET_ALL}")
        
        return open_ports
    
    def scan(self, live_hosts):
        """Scan all live hosts and identify interesting ports"""
        interesting_results = {}
        
        print(f"{Fore.CYAN}[*] Scanning {len(live_hosts)} live hosts{Style.RESET_ALL}")
        
        for url in live_hosts:
            host = self.extract_host(url)
            
            # Quick scan
            open_ports = self.quick_scan(host)
            
            # Check for interesting ports
            found_interesting = [p for p in open_ports if p in self.interesting_ports]
            
            if found_interesting:
                print(f"{Fore.MAGENTA}[!] Found interesting ports on {host}: {found_interesting}{Style.RESET_ALL}")
                interesting_results[host] = found_interesting
                
                # Run deep scan on interesting ports
                self.deep_scan(host, found_interesting)
        
        # Save summary
        summary_file = self.output_dir / "interesting_ports.txt"
        with open(summary_file, 'w') as f:
            for host, ports in interesting_results.items():
                f.write(f"{host}: {','.join(map(str, ports))}\n")
        
        if interesting_results:
            print(f"{Fore.GREEN}[✓] Interesting ports summary saved to {summary_file}{Style.RESET_ALL}")
        
        return interesting_results
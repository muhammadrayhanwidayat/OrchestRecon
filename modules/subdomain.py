"""
Subdomain Enumeration Module
Uses: amass, assetfinder, crt.sh
"""

import subprocess
import requests
import json
from pathlib import Path
from colorama import Fore, Style

class SubdomainEnumerator:
    def __init__(self, domain, output_dir):
        self.domain = domain
        self.output_dir = Path(output_dir)
        self.amass_file = self.output_dir / "amass.txt"
        self.subfinder_file = self.output_dir / "subfinder.txt"
        self.all_subdomains = set()

    def run_amass(self):
        """Run Amass for active/passive enumeration (Mapping)"""
        print(f"{Fore.YELLOW}[*] Running Amass (Mapping)...{Style.RESET_ALL}")
        try:
            # amass enum -d domain -o output.txt
            # Using -passive by default for speed, or remove for active. 
            # User request said "active/passive enumeration (mapping)".
            # I will use basic enum command, user can adjust flags if needed.
            cmd = ['amass', 'enum', '-d', self.domain, '-o', str(self.amass_file)]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600 # 10 minutes
            )
            
            if result.returncode == 0 or self.amass_file.exists():
                # Read the output file directly
                if self.amass_file.exists():
                    with open(self.amass_file, 'r') as f:
                        domains = {line.strip() for line in f if line.strip()}
                    print(f"{Fore.GREEN}[✓] Amass found {len(domains)} subdomains{Style.RESET_ALL}")
                    return domains
            
            print(f"{Fore.RED}[✗] Amass finished with specific return code or no file {result.returncode}{Style.RESET_ALL}")
            return set()

        except subprocess.TimeoutExpired:
            print(f"{Fore.YELLOW}[!] Amass timed out{Style.RESET_ALL}")
            return set()
        except Exception as e:
            print(f"{Fore.RED}[✗] Amass error: {str(e)}{Style.RESET_ALL}")
            return set()

    def run_assetfinder(self):
        """Run Assetfinder subdomain enumeration"""
        print(f"{Fore.YELLOW}[*] Running Assetfinder...{Style.RESET_ALL}")
        try:
            result = subprocess.run(
                ['assetfinder', '--subs-only', self.domain],
                capture_output=True,
                text=True,
                timeout=120
            )
            
            if result.returncode == 0:
                subdomains = {line.strip() for line in result.stdout.split('\n') if line.strip()}
                self.all_subdomains.update(subdomains)
                print(f"{Fore.GREEN}[✓] Assetfinder found {len(subdomains)} subdomains{Style.RESET_ALL}")
                return subdomains
            else:
                print(f"{Fore.RED}[✗] Assetfinder failed{Style.RESET_ALL}")
                return set()
                
        except subprocess.TimeoutExpired:
            print(f"{Fore.YELLOW}[!] Assetfinder timed out{Style.RESET_ALL}")
            return set()
        except Exception as e:
            print(f"{Fore.RED}[✗] Assetfinder error: {str(e)}{Style.RESET_ALL}")
            return set()

    def query_crtsh(self):
        """Query crt.sh for subdomains"""
        print(f"{Fore.YELLOW}[*] Querying crt.sh...{Style.RESET_ALL}")
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            response = requests.get(url, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                subdomains = set()
                
                for entry in data:
                    name = entry.get('name_value', '')
                    # Handle wildcard and newline-separated entries
                    for subdomain in name.split('\n'):
                        subdomain = subdomain.strip().replace('*.', '')
                        if subdomain and subdomain.endswith(self.domain):
                            subdomains.add(subdomain)
                
                self.all_subdomains.update(subdomains)
                print(f"{Fore.GREEN}[✓] crt.sh found {len(subdomains)} subdomains{Style.RESET_ALL}")
                return subdomains
            else:
                print(f"{Fore.RED}[✗] crt.sh returned status {response.status_code}{Style.RESET_ALL}")
                return set()
                
        except requests.exceptions.Timeout:
            print(f"{Fore.YELLOW}[!] crt.sh request timed out{Style.RESET_ALL}")
            return set()
        except Exception as e:
            print(f"{Fore.RED}[✗] crt.sh error: {str(e)}{Style.RESET_ALL}")
            return set()

    def run_subfinder(self, input_domains):
        """Run Subfinder using Combined Mapping results as seed"""
        print(f"{Fore.YELLOW}[*] Running Subfinder (Discovery)...{Style.RESET_ALL}")
        
        # We need to save the combined results from Amass + Assetfinder + crt.sh to a file for Subfinder
        mapping_file = self.output_dir / "mapping_results.txt"
        
        # Write current combined subdomains to file
        with open(mapping_file, 'w') as f:
            for sub in self.all_subdomains:
                f.write(f"{sub}\n")
        
        try:
            cmd = ['subfinder', '-dL', str(mapping_file), '-o', str(self.subfinder_file)]
            if not mapping_file.exists() or mapping_file.stat().st_size == 0:
                 # Fallback to simple domain scan if mapping failed
                 print(f"{Fore.YELLOW}[!] No mapping results, running Subfinder on main domain only.{Style.RESET_ALL}")
                 cmd = ['subfinder', '-d', self.domain, '-o', str(self.subfinder_file)]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300
            )

            if self.subfinder_file.exists():
                with open(self.subfinder_file, 'r') as f:
                    subdomains = {line.strip() for line in f if line.strip()}
                
                self.all_subdomains = subdomains
                print(f"{Fore.GREEN}[✓] Subfinder found {len(subdomains)} total unique subdomains{Style.RESET_ALL}")
                return self.all_subdomains
            else:
                print(f"{Fore.RED}[✗] Subfinder failed to generate output{Style.RESET_ALL}")
                return set()

        except Exception as e:
            print(f"{Fore.RED}[✗] Subfinder error: {str(e)}{Style.RESET_ALL}")
            return set()

    def run(self):
        """Run Mapping (Amass/Assetfinder/crt.sh) -> Subfinder pipeline"""
        print(f"{Fore.CYAN}[*] Starting subdomain enumeration for {self.domain}{Style.RESET_ALL}")
        
        # 1. Mapping Phase
        self.run_amass()
        self.run_assetfinder()
        self.query_crtsh()
        
        # 2. Discovery Phase (Subfinder runs on the mapped list)
        final_domains = self.run_subfinder(None)
        
        return list(final_domains)
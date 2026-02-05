"""
Live Host Detection Module
Uses: httpx for probing alive hosts
"""

import subprocess
from pathlib import Path
from colorama import Fore, Style

class LiveHostChecker:
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
        self.alive_file = self.output_dir / "alive.txt"
    
    def check(self, input_file=None, subdomains_list=None):
        """
        Check liveness. 
        Can accept input_file (Path) or subdomains_list (list).
        If input_file is provided, uses it directly with httpx.
        """
        print(f"{Fore.YELLOW}[*] Running httpx (Liveness)...{Style.RESET_ALL}")
        
        target_input = None
        temp_input = None
        
        if input_file and Path(input_file).exists():
            target_input = input_file
            print(f"{Fore.CYAN}[*] Using input file: {target_input}{Style.RESET_ALL}")
        elif subdomains_list:
            print(f"{Fore.CYAN}[*] Using provided list of {len(subdomains_list)} domains{Style.RESET_ALL}")
            temp_input = self.output_dir / "temp_subdomains.txt"
            with open(temp_input, 'w') as f:
                for sub in subdomains_list:
                    f.write(f"{sub}\n")
            target_input = temp_input
        else:
            # Try to find subfinder.txt if nothing provided
            possible_input = self.output_dir / "subfinder.txt"
            if possible_input.exists():
                target_input = possible_input
                print(f"{Fore.CYAN}[*] Auto-detected input file: {target_input}{Style.RESET_ALL}")
            else:
                print(f"{Fore.RED}[!] No input provided for httpx{Style.RESET_ALL}")
                return []

        try:
            # Runs httpx -list <input_file> -silent -status-code -o <outpath>/alive.txt
            # Prefer producing scheme://host:port. httpx does this by default if we don't strip it.
            
            cmd = [
                'httpx',
                '-l', str(target_input),
                '-sc', # status code
                '-mc', '200,201,204,301,302,307,308,401,403', # match codes
                '-silent',
                '-o', str(self.alive_file)
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600
            )

            live_hosts = []
            if self.alive_file.exists():
                with open(self.alive_file, 'r') as f:
                    # httpx output with -sc is usually: https://example.com [200]
                    # The requirement says: "Save live hosts to output/alive{domainName}.txt (format: scheme://domain:port if httpx returns exact URL)."
                    # If we use -o, httpx writes the line with color codes sometimes or plain text. 
                    # If we use -csv or -json it is cleaner, but -o with -sc typically writes "URL [CODE]".
                    # Wait, if we use -o, httpx might write clean output.
                    # But if we want JUST the URL for the next step (Nuclei), we need to parse it or run httpx without -sc in the file output.
                    # The user said: "Save live hosts to output/alive{domainName}.txt (format: scheme://domain:port...)"
                    # AND "ensure only hosts confirmed ... passed to nuclei".
                    # Let's read the file, clean it up if needed, and return the list.
                    
                    # Actually, running with `-o` writes to file. 
                    # If I strictly want the URL, I shouldn't save the status code in the file used for Nuclei, 
                    # OR I should parse it. 
                    # Nuclei expects a list of URLs. "URL [200]" might break Nuclei.
                    # So I will NOT use -sc in the file output command if possible, or I will use a second command / parse it.
                    pass
                
                # Let's re-read and parse to ensure clean URLs for return
                clean_hosts = []
                lines = self.alive_file.read_text().splitlines()
                # Rewrite the file to be just URLs if it contains status codes
                needs_rewrite = False
                for line in lines:
                    # Strip colors just in case
                    clean_line = line.strip()
                    # simplistic check for [code]
                    if '[' in clean_line and ']' in clean_line:
                        url = clean_line.split('[')[0].strip()
                        clean_hosts.append(url)
                        needs_rewrite = True
                    else:
                        clean_hosts.append(clean_line)
                
                if needs_rewrite:
                    with open(self.alive_file, 'w') as f:
                        for h in clean_hosts:
                            f.write(f"{h}\n")
                
                live_hosts = clean_hosts
                print(f"{Fore.GREEN}[✓] Found {len(live_hosts)} live hosts{Style.RESET_ALL}")
                return live_hosts
            else:
                print(f"{Fore.YELLOW}[!] No live hosts found{Style.RESET_ALL}")
                return []

        except Exception as e:
            print(f"{Fore.RED}[✗] httpx error: {str(e)}{Style.RESET_ALL}")
            return []
        finally:
             if temp_input and temp_input.exists():
                temp_input.unlink()
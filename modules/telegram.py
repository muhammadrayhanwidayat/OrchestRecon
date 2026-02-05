"""
Telegram Notification Module
Sends reconnaissance results to Telegram
"""

import os
import requests
from colorama import Fore, Style

class TelegramNotifier:
    def __init__(self):
        # Load from environment variables
        self.token = os.getenv('TELEGRAM_TOKEN')
        self.chat_id = os.getenv('TELEGRAM_CHAT_ID')
        
        if not self.token or not self.chat_id:
            print(f"{Fore.YELLOW}[!] Telegram credentials not found in environment{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}[!] Set TELEGRAM_TOKEN and TELEGRAM_CHAT_ID environment variables{Style.RESET_ALL}")
            self.enabled = False
        else:
            self.enabled = True
            self.api_url = f"https://api.telegram.org/bot{self.token}/sendMessage"
    
    def send_message(self, message):
        """Send a message to Telegram"""
        if not self.enabled:
            return False
        
        try:
            payload = {
                'chat_id': self.chat_id,
                'text': message,
                'parse_mode': 'HTML',
                'disable_web_page_preview': True
            }
            
            response = requests.post(self.api_url, json=payload, timeout=10)
            
            if response.status_code == 200:
                return True
            else:
                print(f"{Fore.RED}[✗] Telegram API error: {response.status_code}{Style.RESET_ALL}")
                return False
                
        except Exception as e:
            print(f"{Fore.RED}[✗] Failed to send Telegram message: {str(e)}{Style.RESET_ALL}")
            return False
    
    def format_results(self, results):
        """Format reconnaissance results for Telegram"""
        message = "🔒 <b>Bug Bounty Recon Results</b>\n"
        message += "=" * 40 + "\n\n"
        
        # Target info
        message += f"🎯 <b>Target:</b> {results['domain']}\n\n"
        
        # Subdomains
        message += f"📊 <b>Subdomains Found:</b> {len(results['subdomains'])}\n"
        
        # Live Hosts
        message += f"✅ <b>Live Hosts:</b> {len(results['live_hosts'])}\n"
        if results['live_hosts']:
            message += "<b>Live URLs:</b>\n"
            for host in results['live_hosts'][:10]:  # Limit to first 10
                message += f"  • {host}\n"
            if len(results['live_hosts']) > 10:
                message += f"  ... and {len(results['live_hosts']) - 10} more\n"
        message += "\n"
        
        # Interesting Ports
        if results['interesting_ports']:
            message += f"🔓 <b>Interesting Ports Found:</b> {len(results['interesting_ports'])} hosts\n"
            for host, ports in list(results['interesting_ports'].items())[:5]:
                message += f"  • {host}: {', '.join(map(str, ports))}\n"
            if len(results['interesting_ports']) > 5:
                message += f"  ... and {len(results['interesting_ports']) - 5} more hosts\n"
            message += "\n"
        
        # Nuclei Findings
        if results['nuclei_findings']:
            message += f"⚠️ <b>Vulnerabilities Found:</b> {len(results['nuclei_findings'])}\n\n"
            
            # Group by severity
            severity_count = {'critical': 0, 'high': 0, 'medium': 0}
            for finding in results['nuclei_findings']:
                severity = finding['severity'].lower()
                if severity in severity_count:
                    severity_count[severity] += 1
            
            if severity_count['critical'] > 0:
                message += f"  🔴 Critical: {severity_count['critical']}\n"
            if severity_count['high'] > 0:
                message += f"  🟠 High: {severity_count['high']}\n"
            if severity_count['medium'] > 0:
                message += f"  🟡 Medium: {severity_count['medium']}\n"
            
            message += "\n<b>Top Findings:</b>\n"
            for finding in results['nuclei_findings'][:5]:
                severity_emoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡'
                }.get(finding['severity'].lower(), '⚪')
                
                message += f"{severity_emoji} <b>{finding['name']}</b>\n"
                message += f"   Host: {finding['host']}\n"
        else:
            message += "✅ <b>No vulnerabilities found</b>\n"
        
        message += "\n" + "=" * 40 + "\n"
        message += "🕐 Scan completed"
        
        return message
    
    def send_results(self, results):
        """Send formatted results to Telegram"""
        if not self.enabled:
            print(f"{Fore.YELLOW}[!] Telegram notifications disabled{Style.RESET_ALL}")
            return False
        
        print(f"{Fore.YELLOW}[*] Formatting results for Telegram...{Style.RESET_ALL}")
        message = self.format_results(results)
        
        # Split message if too long (Telegram limit is 4096 chars)
        if len(message) > 4000:
            print(f"{Fore.YELLOW}[*] Message too long, sending in parts...{Style.RESET_ALL}")
            
            # Send summary first
            summary = message[:4000]
            success = self.send_message(summary)
            
            if success:
                print(f"{Fore.GREEN}[✓] Summary sent to Telegram{Style.RESET_ALL}")
        else:
            success = self.send_message(message)
            
            if success:
                print(f"{Fore.GREEN}[✓] Results sent to Telegram successfully{Style.RESET_ALL}")
            else:
                print(f"{Fore.RED}[✗] Failed to send results to Telegram{Style.RESET_ALL}")
        
        return success
    
    def send_batch_results(self, all_results):
        """Send consolidated batch scan results to Telegram"""
        if not self.enabled:
            print(f"{Fore.YELLOW}[!] Telegram notifications disabled{Style.RESET_ALL}")
            return False
        
        print(f"{Fore.YELLOW}[*] Formatting batch results for Telegram...{Style.RESET_ALL}")
        
        # Aggregate statistics
        total_domains = len(all_results)
        total_subdomains = sum(len(r['subdomains']) for r in all_results)
        total_live = sum(len(r['live_hosts']) for r in all_results)
        total_interesting = sum(len(r['interesting_ports']) for r in all_results)
        total_findings = sum(len(r['nuclei_findings']) for r in all_results)
        
        # Build consolidated message
        message = "🔒 <b>Bug Bounty Batch Scan Results</b>\n"
        message += "=" * 40 + "\n\n"
        
        message += f"📊 <b>Overall Statistics</b>\n"
        message += f"  • Domains Scanned: {total_domains}\n"
        message += f"  • Total Subdomains: {total_subdomains}\n"
        message += f"  • Total Live Hosts: {total_live}\n"
        message += f"  • Interesting Ports: {total_interesting}\n"
        message += f"  • Total Findings: {total_findings}\n\n"
        
        # Individual domain summaries
        message += "🎯 <b>Per-Domain Results:</b>\n\n"
        
        for idx, result in enumerate(all_results[:10], 1):  # Limit to first 10
            domain = result['domain']
            subs = len(result['subdomains'])
            live = len(result['live_hosts'])
            findings = len(result['nuclei_findings'])
            
            status_emoji = "🟢" if live > 0 else "🔴"
            vuln_emoji = "⚠️" if findings > 0 else "✅"
            
            message += f"{status_emoji} <b>{domain}</b>\n"
            message += f"   Subs: {subs} | Live: {live} | Vulns: {findings} {vuln_emoji}\n"
        
        if total_domains > 10:
            message += f"\n... and {total_domains - 10} more domains\n"
        
        # Critical findings summary
        critical_findings = []
        for result in all_results:
            for finding in result['nuclei_findings']:
                if finding['severity'].lower() == 'critical':
                    critical_findings.append({
                        'domain': result['domain'],
                        'finding': finding
                    })
        
        if critical_findings:
            message += f"\n🔴 <b>CRITICAL FINDINGS ({len(critical_findings)}):</b>\n"
            for cf in critical_findings[:5]:
                message += f"  • {cf['domain']}: {cf['finding']['name']}\n"
        
        message += "\n" + "=" * 40 + "\n"
        message += "🕐 Batch scan completed"
        
        # Send message
        success = self.send_message(message)
        
        if success:
            print(f"{Fore.GREEN}[✓] Batch results sent to Telegram{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}[✗] Failed to send batch results{Style.RESET_ALL}")
        
        return success
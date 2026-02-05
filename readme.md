#  OrchestRecon

**By leosycthe**

An automated, modular reconnaissance pipeline designed for authorized security testing. This tool orchestrates a suite of powerful open-source tools to perform comprehensive subdomain enumeration, live host detection, port scanning, and vulnerability discovery.

⚠️ **FOR AUTHORIZED SECURITY TESTING ONLY** ⚠️

##  Pipeline Architecture

The tool follows a strict, optimized flow to maximize discovery while minimizing noise:

1.  **Mapping Phase (Enumeration)**
    *   **Amass**: Runs in passive/active mode to map the target infrastructure.
        *   Output: `output/<target>/amass.txt`
    *   **Assetfinder**: Fast subdomain discovery.
    *   **crt.sh**: Certificate transparency log search.
    *   *Results from all mapping tools are combined.*

2.  **Discovery Phase (Deep Enumeration)**
    *   **Subfinder**: Uses the combined mapping results as a seed list to perform deep recursive enumeration.
        *   Output: `output/<target>/subfinder.txt` (This is the canonical subdomain list)

3.  **Liveness Verification**
    *   **Httpx**: Probes the discovered subdomains (from `subfinder.txt`) to find alive HTTP/HTTPS services.
        *   Output: `output/<target>/alive.txt` (Clean URLs, e.g., `https://sub.example.com`)

4.  **Port Scanning**
    *   **Nmap**: Performs quick and deep scans on the confirmed live hosts.
        *   Output: `output/<target>/interesting_ports.txt`

5.  **Vulnerability Scanning**
    *   **Nuclei**: Scans *only* the alive hosts (`alive.txt`) for vulnerabilities using customizable templates.
        *   Output: `output/<target>/nuclei_results.txt`

6.  **Reporting**
    *   **Telegram**: Sends real-time notifications and scan summaries to your configured Telegram channel.

---

## 🛠️ Installation & Setup

### 1. Prerequisites (Go Language)

Most internal tools (Subfinder, etc.) are built with Go. Ensure you have Go installed (version 1.21+ recommended).

```bash
# Verify Go installation
go version
```

If Go is not installed, download it from [go.dev](https://go.dev/dl/).

### 2. Install Required Tools

Run the following commands to install the necessary tools:

*   **Subfinder**: `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`
*   **Httpx**: `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest`
*   **Nuclei**: `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
*   **Amass**: `go install -v github.com/owasp-amass/amass/v4/...@master`
*   **Assetfinder**: `go install github.com/tomnomnom/assetfinder@latest`
*   **Nmap**: 
    *   Linux: `sudo apt install nmap`
    *   Mac: `brew install nmap`

### 3. Install OrchestRecon

Clone the repository and install the tool globally (or in a virtualenv) to make the `OrchestRecon` command available.

```bash
git clone https://github.com/yourusername/otomasibughunting.git
cd otomasibughunting

# Install dependencies and the tool
pip3 install .
```

*Note: If you want to develop or edit the code, use `pip3 install -e .`*

---

## Usage & CLI Options

Once installed, you can simply run `OrchestRecon -h`:

```bash
> OrchestRecon -h

usage: OrchestRecon [-h] [-l FILE] [--skip-validation] [--no-telegram] [--skip-nuclei] [-o OUTPUT] [domain]

Automated Bug Bounty Reconnaissance Pipeline

positional arguments:
  domain                Single target domain (e.g., example.com)

options:
  -h, --help            show this help message and exit
  -l FILE, --list FILE, --wordlist FILE
                        File containing list of domains (one per line)
  --skip-validation     Skip tool validation check
  --no-telegram         Skip Telegram notifications
  --skip-nuclei         Skip Nuclei vulnerability scanning (faster)
  -o OUTPUT, --output OUTPUT
                        Output directory (default: output)
```

### Single Domain Scan
```bash
OrchestRecon example.com
```

### Batch Mode
```bash
OrchestRecon -l targets.txt
```

## 📂 Output Structure

Results are organized by target domain in the output directory:

```text
output/
└── example_com/
    ├── amass.txt            # Raw Amass results
    ├── mapping_results.txt  # Combined results from initial mapping tools
    ├── subfinder.txt        # Final deduplicated subdomain list (Canonical)
    ├── alive.txt            # Alive HTTP(s) hosts
    ├── live_hosts.txt       # (Legacy compatibility)
    ├── interesting_ports.txt # Nmap open ports summary
    ├── nuclei_results.txt   # Human-readable vulnerability report
    └── nuclei_results.json  # JSON formatted vulnerability data
```

---

## 📝 Configuration

### Telegram Integration
To enable Telegram notifications, create a `.env` file in the root directory or configure `modules/telegram.py` with your bot credentials:

```bash
TELEGRAM_BOT_TOKEN="your_bot_token_here"
TELEGRAM_CHAT_ID="your_chat_id_here"
```

---

## ⚠️ Disclaimer

This tool is strictly for educational purposes and authorized penetration testing. The authors are not responsible for any misuse. Always ensure you have written permission before scanning any target.


# OSINT Recon Agent (LLM-assisted)

A lightweight, terminal-based recon agent that orchestrates popular OSINT and vuln-scan tools, saves results under `output/<domain>/`, and uses an LLM for concise, action-oriented summaries.

> ⚠️ Use **only** on assets you own or have explicit authorization to test.

---

## Features

- **Explicit commands**: run WHOIS / DNS / subdomain / HTTP / port / vuln tools on demand.
- **Bundles**:
  - `recon <domain>` — passive recon (WHOIS, DNS, Subfinder, DNSX, HTTPX, Amass).
  - `active light <domain>` — passive + `httprobe` + `naabu` (fast ports).
  - `full scan <domain>` — active light + `nmap_smart`, `nuclei`, `gau`, `waybackurls`.
- **Smart summaries**:
  - Passive recon summary (counts, top subdomains, top live hosts, WHOIS org hint).
  - Optional full-scan highlights (easy to extend).
- **Robust tool selection**:
  - Prefers `~/go/bin/httpx`; falls back to PATH.
  - Shows stderr on tool failures for rapid debugging.
- **Directory layout**:
ai-agent/
├── agent.py # Main AI assistant
├── osinttools.py # Tool execution & integration
├── requirements.txt # Dependencies
├── README.md # Documentation
└── output/ # Saved scan results


## Requirements
- Python 3.10+
- Installed OSINT tools:
  - [WHOIS](https://linux.die.net/man/1/whois)
  - [nslookup](https://linux.die.net/man/1/nslookup)
  - [Subfinder](https://github.com/projectdiscovery/subfinder)
  - [dnsx](https://github.com/projectdiscovery/dnsx)
  - [httpx](https://github.com/projectdiscovery/httpx)
  - [Amass](https://github.com/owasp-amass/amass)
  - [Nmap](https://nmap.org/)
  - [Naabu](https://github.com/projectdiscovery/naabu)
  - [Nuclei](https://github.com/projectdiscovery/nuclei)

## Installation

1. Clone this repository:
   ```bash
   git clone https://github.com/Austondelatorre/ai-agent.git
   cd ai-agent

2. Install Python dependencies:
    pip install -r requirements.txt

3. Install required OSINT tools (example for Linux):
    sudo apt install whois dnsutils nmap -y
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
    go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest
    go install -v github.com/owasp-amass/amass/v3/...@latest

4. Create a .env file:
    OPENAI_API_KEY=your_api_key_here
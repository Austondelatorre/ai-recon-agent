# osinttools.py — consolidated with robust httpx selection, smarter nmap, and clear scan modes
import subprocess
import re
import logging
import os
from collections import defaultdict
from shutil import which  # for picking the correct httpx binary

# Logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# ---------- Utilities ----------
def save_output(domain: str, tool: str, data: str):
    folder = os.path.join("output", domain)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"{tool}.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if data is not None else "")
    print(f"✅ Saved {tool.upper()} output to {path}")

def extract_domain(text: str) -> str:
    match = re.search(r"(?:https?://)?(?:www\.)?((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})", text)
    if match:
        domain = match.group(1)
        logging.info(f"Extracted domain: {domain}")
        return domain
    return None

def _run(cmd, *, input_text=None, timeout=120, empty_msg=""):
    """Run subprocess and return stdout; if empty, include stderr so we can see errors."""
    try:
        res = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        out = (res.stdout or "").strip()
        err = (res.stderr or "").strip()
        if out:
            return out
        if err:
            tool = os.path.basename(cmd[0]) if isinstance(cmd, list) and cmd else "tool"
            return f"[{tool} stderr]\n{err}"
        return empty_msg or f"[{os.path.basename(cmd[0])} returned no output]"
    except FileNotFoundError:
        return f"[ERROR] {cmd[0]} not found in PATH"
    except subprocess.TimeoutExpired:
        tool = os.path.basename(cmd[0]) if isinstance(cmd, list) and cmd else "tool"
        return f"[ERROR] {tool} timed out after {timeout}s"
    except Exception as e:
        head = " ".join(cmd[:2]) if isinstance(cmd, list) else str(cmd)
        return f"[ERROR] {head} failed: {e}"

# ---------- Domain-level tools ----------
def run_whois(domain: str) -> str:
    logging.info(f"Running WHOIS on {domain}")
    return _run(["whois", domain], timeout=20, empty_msg="[WHOIS returned no output]")

def run_nslookup(domain: str) -> str:
    logging.info(f"Running NSLOOKUP on {domain}")
    return _run(["nslookup", domain], timeout=15, empty_msg="[NSLOOKUP returned no output]")

def run_subfinder(domain: str) -> str:
    logging.info(f"Running Subfinder on {domain}")
    return _run(["subfinder", "-d", domain, "-silent"], timeout=90, empty_msg="[Subfinder found no subdomains]")

def run_amass(domain: str) -> str:
    logging.info(f"Running Amass (passive) on {domain}")
    return _run(["amass", "enum", "-d", domain, "-passive"], timeout=180, empty_msg="[Amass found no assets]")

def run_dig(domain: str, record_type: str = "A") -> str:
    logging.info(f"Running dig {record_type} on {domain}")
    return _run(["dig", "+short", domain, record_type], timeout=15, empty_msg="[dig returned no records]")

# ---------- Subdomain/host probing ----------
def run_dnsx(domain: str) -> str:
    logging.info(f"Running dnsx on {domain} via subfinder")
    try:
        subfinder = subprocess.Popen(["subfinder", "-d", domain, "-silent"], stdout=subprocess.PIPE, text=True)
        dnsx = subprocess.run(
            ["dnsx", "-silent", "-a", "-resp"],
            stdin=subfinder.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120
        )
        if subfinder.stdout:
            subfinder.stdout.close()

        if dnsx.stderr:
            err = dnsx.stderr.strip()
            if err:
                logging.warning(f"[dnsx stderr] {err}")

        out = dnsx.stdout.strip()
        return out if out else "[DNSX returned no output]"
    except FileNotFoundError:
        return "[ERROR] dnsx not found in PATH"
    except subprocess.TimeoutExpired:
        return f"[ERROR] dnsx timed out on {domain}"
    except Exception as e:
        return f"[ERROR] dnsx failed on {domain}: {e}"

def run_httprobe(domain: str) -> str:
    """Run httprobe on subfinder results and save responsive hosts."""
    output_dir = os.path.join("output", domain)
    subfinder_path = os.path.join(output_dir, "subfinder.txt")
    if not os.path.exists(subfinder_path):
        return "[ERROR] httprobe needs subfinder.txt; run subfinder first]"

    try:
        with open(subfinder_path, "r", encoding="utf-8") as f:
            subdomains = [l.strip() for l in f if l.strip()]

        if not subdomains:
            return "[WARN] No subdomains to probe"

        proc = subprocess.Popen(
            ["httprobe"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        out, err = proc.communicate(input="\n".join(subdomains), timeout=180)
        if err.strip():
            logging.warning(f"[httprobe stderr] {err.strip()}")
        return out.strip() or "[HTTPROBE returned no output]"
    except FileNotFoundError:
        return "[ERROR] httprobe not found in PATH"
    except subprocess.TimeoutExpired:
        return "[ERROR] httprobe timed out"
    except Exception as e:
        return f"[ERROR] httprobe failed: {e}"

# ---------- Binary selection helpers (httpx) ----------
def _pick_httpx_bin() -> tuple[str | None, bool]:
    """
    Returns (binary_path, supports_prefer_https).
    Tries ~/go/bin/httpx first, then PATH.
    """
    candidates = [os.path.expanduser("~/go/bin/httpx")]
    p = which("httpx")
    if p:
        candidates.append(p)

    for bin_path in candidates:
        try:
            ver = subprocess.run([bin_path, "-version"], capture_output=True, text=True, timeout=5)
            banner = (ver.stdout or ver.stderr or "").lower()
            if "httpx" not in banner:
                continue
            helpout = subprocess.run([bin_path, "-h"], capture_output=True, text=True, timeout=5)
            help_text = (helpout.stdout or "") + (helpout.stderr or "")
            has_prefer = "-prefer-https" in help_text
            return bin_path, has_prefer
        except Exception:
            continue
    return None, False

# ---------- New: httpx / gau / waybackurls / naabu / nmap / nuclei ----------
def run_httpx(domain: str) -> str:
    """
    Prefer dnsx-resolved hosts; fallback to subfinder.
    Output JSONL for reliable downstream parsing.
    Uses ~/go/bin/httpx if present, else PATH. Warns if binary is missing/outdated.
    """
    logging.info(f"Running httpx on {domain} (dnsx -> subfinder fallback)")

    bin_path, supports_prefer = _pick_httpx_bin()
    if not bin_path:
        return (
            "[ERROR] httpx binary not found.\n"
            "Tried ~/go/bin/httpx and PATH.\n"
            "Install/update with:\n"
            "  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest\n"
            "and ensure ~/go/bin is in PATH (export PATH=$HOME/go/bin:$PATH)."
        )

    base = os.path.join("output", domain)
    dnsx_path = os.path.join(base, "dnsx.txt")
    sub_path  = os.path.join(base, "subfinder.txt")

    hosts = []
    if os.path.exists(dnsx_path):
        with open(dnsx_path, "r", encoding="utf-8") as f:
            for l in f:
                l = l.strip()
                if not l or l.startswith("["):
                    continue
                h = l.split()[0]  # first token is host
                if "." in h and not h.startswith("#"):
                    hosts.append(h)
    elif os.path.exists(sub_path):
        with open(sub_path, "r", encoding="utf-8") as f:
            hosts = [l.strip() for l in f if l.strip() and not l.startswith("[")]
    else:
        return "[ERROR] httpx needs dnsx.txt or subfinder.txt; run those first]"

    hosts = sorted(set(hosts))
    if not hosts:
        return "[HTTPX input list empty after parsing]"

    # Limit first pass to avoid rate limits / AV triggers; adjust as needed
    sample = hosts[:500]
    input_text = "\n".join(sample)

    cmd = [
        bin_path,
        "-json",
        "-silent",
        "-no-color",
        "-follow-redirects",
        "-random-agent",
        "-retries", "2",
        "-timeout", "10",
        "-rate", "100",
    ]
    if supports_prefer:
        cmd.insert(2, "-prefer-https")

    return _run(
        cmd,
        input_text=input_text,
        timeout=300,
        empty_msg="[HTTPX returned no output]"
    )

def run_gau(domain: str) -> str:
    logging.info(f"Running gau on {domain}")
    return _run(["gau", "--subs", domain], timeout=180, empty_msg="[GAU returned no URLs]")

def run_waybackurls(domain: str) -> str:
    logging.info(f"Running waybackurls on {domain}")
    return _run(["waybackurls", domain], timeout=180, empty_msg="[Waybackurls returned no URLs]")

def run_naabu(domain: str) -> str:
    """Feed root + subdomains to naabu; returns host:port lines."""
    logging.info(f"Running naabu on {domain}")
    targets = [domain]
    sub_path = os.path.join("output", domain, "subfinder.txt")
    if os.path.exists(sub_path):
        with open(sub_path, "r", encoding="utf-8") as f:
            targets += [l.strip() for l in f if l.strip()]
    return _run(["naabu", "-silent", "-top-ports", "1000"], input_text="\n".join(targets), timeout=240,
                empty_msg="[Naabu found no open ports]")

def run_nmap_from_naabu(domain: str) -> str:
    """Parse output/DOMAIN/naabu.txt and nmap per host for discovered ports."""
    logging.info(f"Running nmap (targeted) on {domain}")
    naabu_path = os.path.join("output", domain, "naabu.txt")
    if not os.path.exists(naabu_path):
        return "[ERROR] nmap needs naabu.txt; run naabu first]"

    try:
        by_host = defaultdict(list)
        with open(naabu_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if ":" in line:
                    h, p = line.split(":")[:2]
                    by_host[h].append(p)

        results = []
        for host, ports in by_host.items():
            unique_ports = sorted(set(ports), key=lambda x: int(x) if x.isdigit() else x)
            port_str = ",".join(unique_ports)
            cmd = ["nmap", "-Pn", "-sV", "--version-light", "-T4", "-p", port_str, host]
            out = _run(cmd, timeout=300, empty_msg="")
            results.append(f"# {host}\n{out}")
        return "\n\n".join(results).strip() or "[Nmap returned no details]"
    except Exception as e:
        return f"[ERROR] nmap flow failed: {e}"

def run_nmap_smart(domain: str) -> str:
    """
    Reads output/<domain>/naabu.txt, groups ports by service, and runs
    targeted NSE + version detection. Also performs light UDP checks for 53/5060.
    Saves to output/<domain>/nmap_smart.txt and returns the text.
    """
    logging.info(f"Running smart nmap on {domain}")
    base = os.path.join("output", domain)
    naabu_path = os.path.join(base, "naabu.txt")

    if not os.path.exists(naabu_path):
        return "[ERROR] nmap_smart needs naabu.txt; run naabu first]"

    hosts = {}
    with open(naabu_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if ":" not in line:
                continue
            h, p = line.split(":")[:2]
            if not h or not p.isdigit():
                continue
            hosts.setdefault(h, set()).add(int(p))

    results = []
    for host, ports in hosts.items():
        http_like = sorted([p for p in ports if p in (80, 81, 443, 444, 8000, 8080, 8443)])
        dns_tcp   = 53 in ports
        sip_tcp   = 5060 in ports
        other     = sorted(p for p in ports if p not in set(http_like + ([53] if dns_tcp else []) + ([5060] if sip_tcp else [])))

        # 1) HTTP(S) targeted scripts
        if http_like:
            port_str = ",".join(map(str, http_like))
            cmd = [
                "nmap","-Pn","-n","-T4","-sV","--version-light",
                "--script","http-title,http-server-header,http-headers,http-methods,http-robots.txt,http-vhosts,ssl-cert,ssl-enum-ciphers",
                "-p", port_str, host
            ]
            results.append(f"## {host} HTTP(S) on {port_str}\n{_run(cmd, timeout=420, empty_msg='')}\n")

        # 2) DNS (TCP) scripts
        if dns_tcp:
            cmd = [
                "nmap","-Pn","-n","-T4","-sV","--version-light",
                "--script","dns-recursion,dns-zone-transfer",
                "-p","53", host
            ]
            results.append(f"## {host} DNS TCP/53\n{_run(cmd, timeout=240, empty_msg='')}\n")
        # 2b) DNS (UDP) light check
        try:
            cmd = ["nmap","-Pn","-n","-T4","-sU","--script","dns-recursion","-p","53", host]
            results.append(f"## {host} DNS UDP/53\n{_run(cmd, timeout=240, empty_msg='')}\n")
        except Exception as e:
            results.append(f"## {host} DNS UDP/53\n[udp check failed: {e}]\n")

        # 3) SIP (TCP/UDP) lightweight methods
        if sip_tcp:
            cmd = ["nmap","-Pn","-n","-T4","-sV","--version-light","--script","sip-methods","-p","5060", host]
            results.append(f"## {host} SIP TCP/5060\n{_run(cmd, timeout=240, empty_msg='')}\n")
        try:
            cmd = ["nmap","-Pn","-n","-T4","-sU","--script","sip-methods","-p","5060", host]
            results.append(f"## {host} SIP UDP/5060\n{_run(cmd, timeout=240, empty_msg='')}\n")
        except Exception as e:
            results.append(f"## {host} SIP UDP/5060\n[udp check failed: {e}]\n")

        # 4) Other ports: banners/versions
        if other:
            port_str = ",".join(map(str, other))
            cmd = ["nmap","-Pn","-n","-T4","-sV","--version-light","-p", port_str, host]
            results.append(f"## {host} other ports {port_str}\n{_run(cmd, timeout=480, empty_msg='')}\n")

    final = "\n".join(results).strip() or "[nmap_smart had no targets]"
    save_output(domain, "nmap_smart", final)
    return final

def run_nuclei_from_httpx(domain: str) -> str:
    """Feed httpx URLs to nuclei templates; rate-limited."""
    logging.info(f"Running nuclei on {domain} (from httpx)")
    httpx_path = os.path.join("output", domain, "httpx.txt")
    if not os.path.exists(httpx_path):
        return "[ERROR] nuclei needs httpx.txt; run httpx first]"

    with open(httpx_path, "r", encoding="utf-8") as f:
        urls = f.read()
    return _run(["nuclei", "-silent", "-nc", "-rl", "50"], input_text=urls, timeout=600,
                empty_msg="[Nuclei found no issues]")

# ---------- Orchestration ----------
def run_all_tools(domain: str, mode: str = "passive") -> str:
    """
    mode = 'passive' | 'active_light' | 'active_full'
    Returns concatenated text and writes individual files under output/<domain>/.
    """
    output = []

    # ----- Passive / low-risk -----
    whois_result     = run_whois(domain);            save_output(domain, "whois", whois_result);         output.append(f"[WHOIS]\n{whois_result}")
    nslookup_result  = run_nslookup(domain);         save_output(domain, "nslookup", nslookup_result);   output.append(f"[NSLOOKUP]\n{nslookup_result}")
    dig_result       = run_dig(domain);              save_output(domain, "dig", dig_result);             output.append(f"[DIG]\n{dig_result}")
    subfinder_result = run_subfinder(domain);        save_output(domain, "subfinder", subfinder_result); output.append(f"[SUBFINDER]\n{subfinder_result}")
    dnsx_result      = run_dnsx(domain);             save_output(domain, "dnsx", dnsx_result);           output.append(f"[DNSX]\n{dnsx_result}")
    httpx_result     = run_httpx(domain);            save_output(domain, "httpx", httpx_result);         output.append(f"[HTTPX]\n{httpx_result}")  # keep in passive
    amass_result     = run_amass(domain);            save_output(domain, "amass", amass_result);         output.append(f"[AMASS]\n{amass_result}")

    # ----- Active Light: ONLY quick web check + fast ports -----
    if mode == "active_light":
        httprobe_result = run_httprobe(domain);      save_output(domain, "httprobe", httprobe_result);   output.append(f"[HTTPROBE]\n{httprobe_result}")
        naabu_result    = run_naabu(domain);         save_output(domain, "naabu", naabu_result);         output.append(f"[NAABU]\n{naabu_result}")

    # ----- Active Full: adds service fingerprints + vulns + archives -----
    elif mode == "active_full":
        httprobe_result = run_httprobe(domain);      save_output(domain, "httprobe", httprobe_result);   output.append(f"[HTTPROBE]\n{httprobe_result}")
        naabu_result    = run_naabu(domain);         save_output(domain, "naabu", naabu_result);         output.append(f"[NAABU]\n{naabu_result}")
        nmap_smart      = run_nmap_smart(domain);    save_output(domain, "nmap_smart", nmap_smart);      output.append(f"[NMAP_SMART]\n{nmap_smart}")
        nuclei_result   = run_nuclei_from_httpx(domain); save_output(domain, "nuclei", nuclei_result);   output.append(f"[NUCLEI]\n{nuclei_result}")
        gau_result      = run_gau(domain);           save_output(domain, "gau", gau_result);             output.append(f"[GAU]\n{gau_result}")
        wb_result       = run_waybackurls(domain);   save_output(domain, "waybackurls", wb_result);      output.append(f"[WAYBACKURLS]\n{wb_result}")

    combined = "\n\n".join(output)
    save_output(domain, "all_tools", combined)
    return combined

# agent.py — rewritten with concrete recon summary + explicit commands
from openai import OpenAI
from dotenv import load_dotenv
import os
import json
import re
from typing import Optional
from pathlib import Path

from osinttools import (
    run_whois, run_nslookup, run_subfinder, extract_domain, run_all_tools,
    run_dnsx, run_dig, run_amass, run_httprobe,
    run_httpx, run_naabu, run_nuclei_from_httpx, run_nmap_from_naabu
)

load_dotenv()

# ---------------- Token/length guards ----------------
def truncate_messages(msg_list, limit=2000):
    for msg in msg_list:
        if isinstance(msg.get("content"), str) and len(msg["content"]) > limit:
            msg["content"] = msg["content"][:limit] + "\n...[truncated]"

def trim_messages_for_token_limit(messages, max_tokens=16000, keep_last=10):
    total = sum(len(m.get("content", "") or "") for m in messages)
    if total > max_tokens and len(messages) > keep_last + 1:
        return messages[:1] + messages[-keep_last:]
    return messages

def prepare_messages(messages, max_tokens=16000, keep_last=10, truncate_limit=2000):
    messages = trim_messages_for_token_limit(messages, max_tokens, keep_last)
    truncate_messages(messages, truncate_limit)
    return messages

# ---------------- OpenAI client ----------------
api_key = os.getenv("OPENAI_API_KEY")
client = OpenAI(api_key=api_key)
MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

# ---------------- Domain parsing ----------------
def pick_domain(text: str) -> Optional[str]:
    tokens = re.findall(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    if tokens:
        return tokens[-1].strip().lower()
    d = extract_domain(text)
    return d.lower() if d else None

# ---------------- Local recon summary helpers ----------------
def _read(path: Path, max_chars: int = 200000) -> str:
    try:
        if path.exists():
            txt = path.read_text(encoding="utf-8", errors="ignore")
            return txt[:max_chars]
    except Exception:
        pass
    return ""

def summarize_recon_folder(domain: str) -> str:
    base = Path("output") / domain
    whois = _read(base / "whois.txt")
    nslookup = _read(base / "nslookup.txt")
    dig = _read(base / "dig.txt")
    subfinder = _read(base / "subfinder.txt")
    dnsx = _read(base / "dnsx.txt")
    amass = _read(base / "amass.txt")
    httpx = _read(base / "httpx.txt")            # may not exist in passive
    httprobe = _read(base / "httprobe.txt")      # may not exist in passive

    subs = [l for l in subfinder.splitlines() if l and not l.startswith("[")]
    subs_cnt = len(subs)
    dnsx_lines = [l for l in dnsx.splitlines() if l and not l.startswith("[")]
    amass_lines = [l for l in amass.splitlines() if l and not l.startswith("[")]
    import json  # (ensure this import is at the top of agent.py)

    # Only count real URLs from httpx (JSONL) and skip placeholders
    httpx_urls = []
    for l in httpx.splitlines():
        if l and l[0] == "{":
            try:
                obj = json.loads(l)
                u = obj.get("url") or obj.get("final_url") or obj.get("input")
                if u:
                    httpx_urls.append(u)
            except Exception:
                pass
    httpx_lines = httpx_urls  # keep name used below

    httprobe_lines = [l for l in httprobe.splitlines() if l and not l.startswith("[")]



    a_recs = []
    for line in (dig or "").splitlines():
        if line.strip() and not line.startswith("["):
            a_recs.append(line.strip())
            if len(a_recs) >= 5:
                break
    if not a_recs:
        for line in (nslookup or "").splitlines():
            if line and any(ch.isdigit() for ch in line):
                a_recs.append(line.strip())
                if len(a_recs) >= 5:
                    break

    out = []
    out.append(f"Domain: {domain}")
    if a_recs:
        out.append("A records (sample): " + ", ".join(a_recs))
    out.append(f"Subdomains (subfinder): {subs_cnt}")
    if dnsx_lines:
        out.append(f"dnsx results: {len(dnsx_lines)} lines")
    if amass_lines:
        out.append(f"Amass (passive) lines: {len(amass_lines)}")
    if httpx_lines:
        out.append(f"Live HTTP (httpx): {len(httpx_lines)}")
    if httprobe_lines:
        out.append(f"Live HTTP (httprobe): {len(httprobe_lines)}")

    def head(label, items, n=10):
        if items:
            out.append(f"\nTop {min(n,len(items))} {label}:")
            out.extend("  - " + x for x in items[:n])

    head("subdomains", subs, 10)
    if httpx_lines:
        head("live hosts (httpx)", httpx_lines, 10)
    elif httprobe_lines:
        head("live hosts (httprobe)", httprobe_lines, 10)

    org = None
    for l in whois.splitlines():
        if "OrgName" in l or "Organization" in l or "Registrant Organization" in l:
            org = l.strip()
            break
    if org:
        out.append(f"\nWHOIS org hint: {org}")

    return "\n".join(out) if out else "No artifacts found to summarize."

# ---------------- System prompt ----------------
messages = [
    {"role": "system", "content":
        "You are an AI OSINT assistant that collaborates with local tools. "
        "When a user asks about a domain, suggest precise next steps and keep summaries terse."}
]

# ---------------- Active-scan authorization ----------------
def confirm_active_authorization() -> bool:
    ans = input("Active scans can be intrusive. Do you have authorization? (yes/no): ").strip().lower()
    return ans in ("y", "yes")

# ---------------- Run + pipe brief summary to LLM ----------------
def run_and_pipe(label: str, domain: str, fn, messages_ref) -> None:
    print(f"\n▶ Running {label} on {domain}...\n")
    raw = fn(domain)  # your runners return TEXT (and save to output/<domain>/*.txt)
    shown = raw[:1000] + ("\n...[truncated]" if len(raw) > 1000 else "")

    messages_ref.append({"role": "user", "content": f"Here is the {label} output for {domain}:\n{shown}"})
    prepare_messages(messages_ref)
    resp = client.chat.completions.create(model=MODEL, messages=messages_ref)
    reply = resp.choices[0].message.content
    print("AI:", reply)
    messages_ref.append({"role": "assistant", "content": reply})

    show_raw = input(f"\nDo you want to see the raw {label} output? (yes/no): ").strip().lower()
    if show_raw in ("y", "yes"):
        print(f"\n📄 RAW {label.upper()} OUTPUT:")
        print(raw)

# ---------------- Intent router ----------------
def handle_intents(user_input: str, messages_ref) -> bool:
    ui = user_input.strip()
    ul = ui.lower()

    # Explicit single-tool commands
    simple_cmds = [
        ("whois ", run_whois, "WHOIS"),
        ("nslookup ", run_nslookup, "NSLOOKUP"),
        ("dig ", run_dig, "DIG"),
        ("subfinder ", run_subfinder, "Subfinder"),
        ("dnsx ", run_dnsx, "DNSX"),
        ("amass ", run_amass, "Amass"),
        ("httprobe ", run_httprobe, "httprobe"),
        ("httpx ", run_httpx, "httpx"),
        ("naabu ", run_naabu, "naabu"),
        ("nuclei ", run_nuclei_from_httpx, "nuclei"),
    ]
    for prefix, fn, label in simple_cmds:
        if ul.startswith(prefix):
            domain = pick_domain(ui)
            if not domain:
                print("Could not parse a domain/host from your input.")
                return True
            run_and_pipe(label, domain, fn, messages_ref)
            return True

    # Recon (passive bundle) with concrete local summary
    if ul.startswith("recon "):
        domain = pick_domain(ui)
        if not domain:
            print("Could not parse a domain/host from your input.")
            return True
        print(f"\n🧠 Running recon (passive) on {domain}...\n")
        _ = run_all_tools(domain, mode="passive")

        summary = summarize_recon_folder(domain)
        print("\n=== Recon Summary ===")
        print(summary)

        messages_ref.append({"role": "user", "content": f"Recon summary for {domain}:\n{summary}"})
        prepare_messages(messages_ref)
        resp = client.chat.completions.create(model=MODEL, messages=messages_ref)
        reply = resp.choices[0].message.content
        print("\nAI (next steps):", reply)
        messages_ref.append({"role": "assistant", "content": reply})
        return True

    # Active light bundle
    if ul.startswith(("active light ", "active_light ")):
        domain = pick_domain(ui)
        if not domain:
            print("Could not parse a domain/host from your input.")
            return True
        if not confirm_active_authorization():
            print("Okay, not authorized. Try 'recon <domain>' for passive.")
            return True
        print(f"\n⚙️  Running ACTIVE LIGHT on {domain}...\n")
        res = run_all_tools(domain, mode="active_light")
        snippet = res[:1500] + ("\n...[truncated]" if len(res) > 1500 else "")
        messages_ref.append({"role": "user", "content": f"Active-light results for {domain}:\n{snippet}"})
        prepare_messages(messages_ref)
        resp = client.chat.completions.create(model=MODEL, messages=messages_ref)
        reply = resp.choices[0].message.content
        print("AI:", reply)
        messages_ref.append({"role": "assistant", "content": reply})
        return True

    # Full scan (active_full)
    if ul.startswith(("full scan ", "active full ", "active_full ")):
        domain = pick_domain(ui)
        if not domain:
            print("Could not parse a domain/host from your input.")
            return True
        if not confirm_active_authorization():
            print("Okay, not authorized. Try 'recon <domain>' for passive.")
            return True
        print(f"\n🛠  Running FULL SCAN (active_full) on {domain}...\n")
        res = run_all_tools(domain, mode="active_full")
        snippet = res[:1500] + ("\n...[truncated]" if len(res) > 1500 else "")
        messages_ref.append({"role": "user", "content": f"Full-scan results for {domain}:\n{snippet}"})
        prepare_messages(messages_ref)
        resp = client.chat.completions.create(model=MODEL, messages=messages_ref)
        reply = resp.choices[0].message.content
        print("AI:", reply)
        messages_ref.append({"role": "assistant", "content": reply})
        return True

    # Legacy vague triggers → passive bundle
    trigger_all = ["find", "information", "recon", "gather", "investigate", "intel", "enumerate"]
    if any(k in ul for k in trigger_all):
        domain = pick_domain(ui)
        if domain:
            print(f"\n🧠 Running passive bundle on {domain} (legacy trigger)...\n")
            res = run_all_tools(domain, mode="passive")
            snippet = res[:1500] + ("\n...[truncated]" if len(res) > 1500 else "")
            messages_ref.append({"role": "user", "content": f"Combined OSINT (passive) for {domain}:\n{snippet}"})
            prepare_messages(messages_ref)
            resp = client.chat.completions.create(model=MODEL, messages=messages_ref)
            reply = resp.choices[0].message.content
            print("AI:", reply)
            messages_ref.append({"role": "assistant", "content": reply})
            return True

    return False  # no explicit intent matched

# ---------------- Main loop ----------------
messages.append({"role": "system", "content":
    "Be concise, accurate, and action-focused. Prefer concrete findings over generic advice."
})

while True:
    user_input = input("Ask something: ").strip()
    if user_input.lower() in ("exit", "quit"):
        break

    # Try explicit commands first
    if handle_intents(user_input, messages):
        continue

    # Otherwise, use LLM advisory flow
    messages.append({"role": "user", "content": user_input})
    prepare_messages(messages)
    response = client.chat.completions.create(model=MODEL, messages=messages)
    reply = response.choices[0].message.content
    print("AI:", reply)
    messages.append({"role": "assistant", "content": reply})

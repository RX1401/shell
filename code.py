#!/usr/bin/env python3
"""
AI-Based Vulnerability Scanner


"""

import subprocess
import socket
import sys
import json
import re
import requests

OLLAMA_URL  = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "tinyllama"   


def banner():
    print("""
╔══════════════════════════════════════════════════════╗
║         BRISDAL - AUTONOMOUS RED TEAMER               ║
║         Bidipto Sen 8th sem project | Kali Linux    ║
╚══════════════════════════════════════════════════════╝
""")


# ── 1. Port Scanner (nmap) ────────────────────────────────────────────────────
def run_nmap(target):
    print(f"[*] Running Nmap scan on {target} ...")
    try:
        result = subprocess.run(
            ["nmap", "-sV", "-T4", "--open", target],
            capture_output=True, text=True, timeout=600
        )
        return result.stdout if result.stdout else "No output from nmap."
    except FileNotFoundError:
        return "nmap not found. Install: sudo apt install nmap"
    except subprocess.TimeoutExpired:
        return "Nmap scan timed out."


# ── 2. HTTP Header Checker ────────────────────────────────────────────────────
def check_http_headers(target):
    print(f"[*] Checking HTTP headers for {target} ...")
    url = target if target.startswith("http") else f"http://{target}"
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True)
        headers = dict(resp.headers)

        security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
        ]
        missing = [h for h in security_headers if h not in headers]

        return {
            "status_code": resp.status_code,
            "server": headers.get("Server", "Not disclosed"),
            "present_security_headers": {k: v for k, v in headers.items() if k in security_headers},
            "missing_security_headers": missing,
        }
    except requests.exceptions.ConnectionError:
        return {"error": f"Could not connect to {url}"}
    except Exception as e:
        return {"error": str(e)}


# ── 3. DNS Lookup ─────────────────────────────────────────────────────────────
def dns_lookup(target):
    print(f"[*] Resolving DNS for {target} ...")
    host = re.sub(r"https?://", "", target).split("/")[0]
    try:
        ip = socket.gethostbyname(host)
        return {"hostname": host, "ip": ip}
    except socket.gaierror as e:
        return {"hostname": host, "error": str(e)}


# ── 4. AI Analysis via Ollama ─────────────────────────────────────────────────
def analyze_with_ai(scan_data: dict) -> str:
    print(f"[*] Sending results to Ollama ({OLLAMA_MODEL}) for analysis ...")
    print("    (This may take 1-2 minutes depending on your hardware...)\n")

    prompt = f"""You are a cybersecurity expert. Analyze the following vulnerability scan results and provide a clear, structured security report.

SCAN DATA:
{json.dumps(scan_data, indent=2)}

Please provide:
1. SUMMARY - Overall security risk level (Critical / High / Medium / Low) and a one-line reason
2. KEY FINDINGS - List each vulnerability or weakness found
3. RISK EXPLANATION - Why each finding is dangerous
4. RECOMMENDATIONS - Specific steps to fix each issue
5. QUICK WINS - Top 3 easiest fixes to do right now

Keep it concise and practical for a college-level security project report.
"""

    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False
            },
            timeout=600
        )

        if response.status_code == 200:
            return response.json().get("response", "No response from model.")
        elif response.status_code == 404:
            return (f"❌ Model '{OLLAMA_MODEL}' not found.\n"
                    f"   Pull it with: ollama pull {OLLAMA_MODEL}")
        else:
            return f"❌ Ollama error {response.status_code}: {response.text}"

    except requests.exceptions.ConnectionError:
        return ("❌ Cannot connect to Ollama.\n"
                "   Make sure it is running: ollama serve\n"
                "   Then in a new terminal run this script again.")
    except Exception as e:
        return f"❌ Unexpected error: {e}"


# ── 5. Save Report ────────────────────────────────────────────────────────────
def save_report(target, scan_data, ai_analysis):
    filename = f"vuln_report_{re.sub(r'[/:.]', '_', target)}.txt"
    with open(filename, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("  AI Vulnerability Scan Report\n")
        f.write(f"  Target : {target}\n")
        f.write(f"  Model  : Ollama / {OLLAMA_MODEL}\n")
        f.write("=" * 60 + "\n\n")
        f.write("── RAW SCAN DATA ──\n")
        f.write(json.dumps(scan_data, indent=2))
        f.write("\n\n── AI ANALYSIS ──\n")
        f.write(ai_analysis)
        f.write("\n")
    print(f"\n[✓] Report saved to: {filename}")


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    banner()

    if len(sys.argv) < 2:
        print("Usage:   python3 ai_vuln_scanner_ollama.py <target>")
        print("Example: python3 ai_vuln_scanner_ollama.py 192.168.1.1")
        print("         python3 ai_vuln_scanner_ollama.py scanme.nmap.org")
        print()
        print("── Setup (one-time) ──────────────────────────────────")
        print("  curl -fsSL https://ollama.com/install.sh | sh")
        print(f"  ollama pull {OLLAMA_MODEL}")
        print("  ollama serve          # run in a separate terminal")
        print("──────────────────────────────────────────────────────")
        sys.exit(1)

    target = sys.argv[1]

    # Run all scans
    scan_data = {
        "target"      : target,
        "dns"         : dns_lookup(target),
        "nmap"        : run_nmap(target),
        "http_headers": check_http_headers(target),
    }

    # AI analysis
    ai_analysis = analyze_with_ai(scan_data)

    # Print
    print("\n" + "=" * 60)
    print("  AI ANALYSIS REPORT")
    print("=" * 60)
    print(ai_analysis)

    # Save
    save_report(target, scan_data, ai_analysis)


if __name__ == "__main__":
    main()

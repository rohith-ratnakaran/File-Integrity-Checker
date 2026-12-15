import hashlib
import os
import sys
import requests

TIMEOUT = 20


def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_virustotal(h):
    key = os.getenv("VT_API_KEY")
    if not key:
        return "skipped (no VT_API_KEY set)"
    r = requests.get(f"https://www.virustotal.com/api/v3/files/{h}",
                     headers={"x-apikey": key}, timeout=TIMEOUT)
    if r.status_code == 404:
        return "not found"
    r.raise_for_status()
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
    return f"FOUND, {bad} engines flagged it" if bad else "found, no engines flagged it"


def check_malwarebazaar(h):
    key = os.getenv("MB_API_KEY")
    if not key:
        return "skipped (no MB_API_KEY set)"
    r = requests.post("https://mb-api.abuse.ch/api/v1/",
                      data={"query": "get_info", "hash": h},
                      headers={"Auth-Key": key}, timeout=TIMEOUT)
    r.raise_for_status()
    status = r.json().get("query_status")
    return "FOUND in malware database" if status == "ok" else "not found"


def check_hybrid_analysis(h):
    key = os.getenv("HA_API_KEY")
    if not key:
        return "skipped (no HA_API_KEY set)"
    r = requests.post("https://www.hybrid-analysis.com/api/v2/search/hash",
                      data={"hash": h},
                      headers={"api-key": key, "user-agent": "Falcon Sandbox"},
                      timeout=TIMEOUT)
    r.raise_for_status()
    data = r.json()
    reports = data.get("reports") if isinstance(data, dict) else data
    if not reports:
        return "not found"
    verdicts = {x.get("verdict") for x in reports if isinstance(x, dict)}
    return f"found, verdicts: {', '.join(str(v) for v in verdicts)}"


def check_metadefender(h):
    key = os.getenv("MD_API_KEY")
    if not key:
        return "skipped (no MD_API_KEY set)"
    r = requests.get(f"https://api.metadefender.com/v4/hash/{h}",
                     headers={"apikey": key}, timeout=TIMEOUT)
    if r.status_code == 404:
        return "not found"
    r.raise_for_status()
    res = r.json().get("scan_results", {})
    bad = res.get("total_detected_avs", 0)
    return f"FOUND, {bad} engines flagged it" if bad else "found, no engines flagged it"


def check_otx(h):
    key = os.getenv("OTX_API_KEY")
    if not key:
        return "skipped (no OTX_API_KEY set)"
    r = requests.get(
        f"https://otx.alienvault.com/api/v1/indicators/file/{h}/general",
        headers={"X-OTX-API-KEY": key}, timeout=TIMEOUT)
    if r.status_code == 404:
        return "not found"
    r.raise_for_status()
    pulses = r.json().get("pulse_info", {}).get("count", 0)
    return f"FOUND in {pulses} threat reports" if pulses else "not found in any threat report"


CHECKS = [
    ("VirusTotal", check_virustotal),
    ("MalwareBazaar", check_malwarebazaar),
    ("Hybrid Analysis", check_hybrid_analysis),
    ("MetaDefender", check_metadefender),
    ("AlienVault OTX", check_otx),
]


def main():
    if len(sys.argv) != 2:
        print("Usage: python file_integrity_checker.py <path-to-file>")
        sys.exit(1)
    path = sys.argv[1]
    if not os.path.isfile(path):
        print("File not found:", path)
        sys.exit(1)

    h = sha256_of_file(path)
    print("\nFile:", path)
    print("SHA-256:", h, "\n")

    flagged = False
    for name, fn in CHECKS:
        try:
            result = fn(h)
        except Exception as e:
            result = f"error ({e})"
        if "FOUND" in result:
            flagged = True
        print(f"{name}: {result}")

    print()
    if flagged:
        print("WARNING: at least one service reports this hash as malicious.")
    else:
        print("No known malware match found. This does not guarantee the file is safe.")
    print("Now compare the SHA-256 above with the hash published by the supplier.")
    print("If they differ, the file was corrupted or tampered with.")


if __name__ == "__main__":
    main()

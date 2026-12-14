#!/usr/bin/env python3
"""Enrich an IP address or file hash with AbuseIPDB and VirusTotal.

Set API keys as environment variables (never commit them):
  export ABUSEIPDB_KEY=...   export VT_KEY=...

Usage:
  python soar/enrich_alert.py --ip 203.0.113.10
  python soar/enrich_alert.py --hash <sha256>
"""
import argparse
import json
import os
import sys

import requests


def abuseipdb(ip):
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return {"error": "ABUSEIPDB_KEY not set"}
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     headers={"Key": key, "Accept": "application/json"},
                     params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=20)
    r.raise_for_status()
    d = r.json()["data"]
    return {"abuse_confidence": d["abuseConfidenceScore"], "country": d.get("countryCode"),
            "isp": d.get("isp"), "total_reports": d["totalReports"]}


def virustotal(kind, value):
    key = os.getenv("VT_KEY")
    if not key:
        return {"error": "VT_KEY not set"}
    path = "ip_addresses" if kind == "ip" else "files"
    r = requests.get(f"https://www.virustotal.com/api/v3/{path}/{value}",
                     headers={"x-apikey": key}, timeout=20)
    if r.status_code == 404:
        return {"verdict": "not found"}
    r.raise_for_status()
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0)}


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--ip")
    g.add_argument("--hash")
    args = ap.parse_args()

    out = {}
    if args.ip:
        out["indicator"] = args.ip
        out["abuseipdb"] = abuseipdb(args.ip)
        out["virustotal"] = virustotal("ip", args.ip)
    else:
        out["indicator"] = args.hash
        out["virustotal"] = virustotal("hash", args.hash)
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()

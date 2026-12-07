#!/usr/bin/env python3
"""
CISA Known Exploited Vulnerabilities (KEV) Risk & Threat Mapper
Fetches live CISA KEV JSON data (with local JSON cache fallback) and filters
actively exploited CVEs by vendor or ransomware campaign usage.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_CACHE_FILE = "kev_cache.json"


def fetch_kev_data(url: str, cache_path: str, offline_path: str | None = None) -> dict:
    """Retrieve KEV catalog from an offline file, live CISA feed, or local cache."""
    if offline_path:
        if not os.path.exists(offline_path):
            print(f"[!] Offline file not found: {offline_path}", file=sys.stderr)
            sys.exit(1)
        with open(offline_path, "r", encoding="utf-8") as f:
            return json.load(f)

    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (KEV-Risk-Mapper/1.0)"},
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            raw_data = response.read().decode("utf-8")
            parsed = json.loads(raw_data)
            with open(cache_path, "w", encoding="utf-8") as cache_file:
                json.dump(parsed, cache_file, indent=2)
            return parsed
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as err:
        print(f"[*] Live fetch failed ({err}). Checking local cache...", file=sys.stderr)
        if os.path.exists(cache_path):
            with open(cache_path, "r", encoding="utf-8") as cache_file:
                return json.load(cache_file)
        print("[!] No local cache available. Exiting.", file=sys.stderr)
        sys.exit(1)


def normalize_kev_entries(raw_catalog: dict) -> list[dict]:
    """Normalize raw CISA KEV records into a consistent schema."""
    vulnerabilities = raw_catalog.get("vulnerabilities", [])
    normalized = []
    for item in vulnerabilities:
        normalized.append(
            {
                "cve_id": item.get("cveID", "UNKNOWN").strip(),
                "vendor": item.get("vendorProject", "Unknown").strip(),
                "product": item.get("product", "Unknown").strip(),
                "name": item.get("vulnerabilityName", "").strip(),
                "date_added": item.get("dateAdded", "").strip(),
                "due_date": item.get("dueDate", "").strip(),
                "ransomware": item.get("knownRansomwareCampaignUse", "Unknown").strip(),
                "action": item.get("requiredAction", "").strip(),
            }
        )
    return normalized


def filter_entries(
    entries: list[dict], vendor: str | None = None, ransomware_only: bool = False
) -> list[dict]:
    """Filter normalized KEV entries by vendor substring and/or ransomware linkage."""
    results = entries
    if vendor:
        target = vendor.lower()
        results = [e for e in results if target in e["vendor"].lower()]
    if ransomware_only:
        results = [e for e in results if e["ransomware"].lower() == "known"]
    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CISA KEV Risk Mapper: Prioritize actively exploited CVEs."
    )
    parser.add_argument(
        "--vendor", type=str, help="Filter by vendor name (e.g., Apple, Microsoft, Cisco)"
    )
    parser.add_argument(
        "--ransomware",
        action="store_true",
        help="Show only CVEs with known ransomware campaign use",
    )
    parser.add_argument(
        "--limit", type=int, default=10, help="Maximum number of results to display (default: 10)"
    )
    parser.add_argument(
        "--offline", type=str, help="Path to a local KEV JSON file for offline analysis"
    )
    args = parser.parse_args()

    catalog = fetch_kev_data(CISA_KEV_URL, DEFAULT_CACHE_FILE, args.offline)
    normalized = normalize_kev_entries(catalog)
    filtered = filter_entries(normalized, vendor=args.vendor, ransomware_only=args.ransomware)

    print(
        f"\n=== CISA KEV Triage Report | Catalog Version: {catalog.get('catalogVersion', 'N/A')} ==="
    )
    print(f"Matching Entries: {len(filtered)} (Showing up to {args.limit})\n")

    for entry in filtered[: args.limit]:
        print(f"[{entry['cve_id']}] {entry['vendor']} - {entry['product']}")
        print(f"  Title      : {entry['name']}")
        print(f"  Added / Due: {entry['date_added']} -> Due: {entry['due_date']}")
        print(f"  Ransomware : {entry['ransomware']}")
        print(f"  Action     : {entry['action']}\n")


if __name__ == "__main__":
    main()

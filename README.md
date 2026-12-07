# CISA KEV Risk & Threat Mapper (`risk_mapper.py`)

A zero-dependency Python CLI tool that fetches live data from CISA's Known Exploited Vulnerabilities (KEV) catalog—with automatic local JSON fallback—to normalize and prioritize actively exploited CVEs for remediation and threat intelligence triage.

## Security Problem Addressed
Vulnerability scanners generate thousands of CVEs, creating alert fatigue. Organizations need a fast way to isolate vulnerabilities with **confirmed active exploitation in the wild** and ransomware linkage rather than relying solely on theoretical CVSS scores.

## Input – Process – Output (IPO)
* **Input:** CLI flags (`--vendor`, `--ransomware`, `--limit`, `--offline`) parsed via `argparse`, and CISA's live KEV JSON feed retrieved via `urllib.request` (or a local cached JSON file).
* **Process:** Validates HTTP/JSON responses, caches a local backup (`kev_cache.json`), normalizes fields via `normalize_kev_entries()`, and filters records by vendor and ransomware status.
* **Output:** Prints clean, prioritized vulnerability triage summaries with remediation due dates directly to the console.

## Usage
```bash
# Fetch live KEV entries and filter by vendor
python3 risk_mapper.py --vendor Apple --limit 5

# Filter for CVEs linked to known ransomware campaigns
python3 risk_mapper.py --ransomware --limit 10

# Run offline using a cached/local JSON file
python3 risk_mapper.py --offline kev_cache.json --vendor Microsoft
```

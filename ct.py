#!/usr/bin/env python3
"""Backfill certificate history from Certificate Transparency logs (crt.sh).

The probe's history only starts when the probe did. CT logs go back further: they list
every certificate *issued* for a name, expired ones included. This writes
data/ct.json with one entry per issued certificate for each host in hosts.txt:

  {"notBefore": "2024-03-01", "notAfter": "2024-05-30", "issuer": "R3", "key": "RSA"}

`key` is the leaf key type inferred from the issuing intermediate's name ("RSA", "EC",
or null when the name doesn't say). crt.sh's JSON doesn't include the key itself; getting
it exactly means fetching every certificate, which crt.sh is too slow for. For the same
reason, RSA key reuse across renewals can't be seen from here.

CT shows what was issued, not what was served, so this is kept apart from history.json.

crt.sh often returns 502/404 or times out for busy names, so each host is retried a few
times, and a host that still fails keeps the issuances from the last successful run.

Run with `python3 ct.py` (all hosts) or `python3 ct.py example.com ...` (just those,
merged into the existing file).
"""
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from probe import HOSTS_FILE, cn

ROOT = Path(__file__).resolve().parent
CT_FILE = ROOT / "data" / "ct.json"
CRTSH = "https://crt.sh/?output=json&deduplicate=Y&q={}"
TIMEOUT = 60
ATTEMPTS = 3
BACKOFF = 20  # seconds, doubled after each failed attempt

# Intermediates whose name gives away the key type of the leaves they sign, beyond the
# generic "ECC"/"ECDSA"/"RSA" in the name. Checked in order; first match wins.
KEY_RULES = [
    (re.compile(r"^E\d+$"), "EC"),                         # Let's Encrypt E1, E5...
    (re.compile(r"^R\d+$"), "RSA"),                        # Let's Encrypt R3, R10...
    (re.compile(r"^Let's Encrypt Authority X\d$"), "RSA"),
    (re.compile(r"^WE\d+$"), "EC"),                        # Google Trust Services WE1...
    (re.compile(r"^WR\d+$"), "RSA"),                       # Google Trust Services WR1...
    (re.compile(r"^GTS CA 1[CDOP]\d$"), "RSA"),            # GTS CA 1C3, 1D4, 1O1, 1P5
    (re.compile(r"\b(ECC|ECDSA|EC)\b", re.I), "EC"),       # Sectigo ECC, DigiCert ... ECC, Amazon ECDSA 256
    (re.compile(r"\bRSA\b", re.I), "RSA"),                 # Amazon RSA 2048, DigiCert ... RSA
]


def infer_key(issuer: str | None) -> str | None:
    """Leaf key type ("RSA"/"EC") going by the issuing CA's common name, else None."""
    if not issuer:
        return None
    return next((key for rule, key in KEY_RULES if rule.search(issuer)), None)


def covers(name: str, pattern: str) -> bool:
    """Does a certificate name (possibly a wildcard) cover `name`?"""
    name, pattern = name.lower().rstrip("."), pattern.lower().strip().rstrip(".")
    if pattern.startswith("*."):
        head, _, rest = name.partition(".")
        return bool(head) and rest == pattern[2:]
    return name == pattern


def issuances(entries: list, name: str) -> list:
    """crt.sh JSON rows -> this host's issued certificates, oldest first.
    crt.sh matches loosely (subdomains, partial names), so keep only certificates whose
    names actually cover `name`, and keep one row per certificate."""
    seen, out = set(), []
    for e in entries:
        names = (e.get("name_value") or "").split("\n") + [e.get("common_name") or ""]
        if not any(covers(name, n) for n in names if n):
            continue
        key = (e.get("issuer_ca_id"), e.get("serial_number"))
        if key in seen:
            continue
        seen.add(key)
        issuer = cn(e.get("issuer_name") or "") or None
        out.append({"notBefore": (e.get("not_before") or "")[:10] or None,
                    "notAfter": (e.get("not_after") or "")[:10] or None,
                    "issuer": issuer, "key": infer_key(issuer)})
    return sorted(out, key=lambda i: (i["notBefore"] or "", i["issuer"] or ""))


def fetch(name: str) -> list:
    """crt.sh JSON for `name`, retrying the failures crt.sh is known for."""
    url = CRTSH.format(urllib.parse.quote(name))
    delay = BACKOFF
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=TIMEOUT) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            if attempt == ATTEMPTS:
                raise
            print(f"  {name}: {e}; retrying in {delay}s", flush=True)
            time.sleep(delay)
            delay *= 2


def summary(certs: list) -> dict:
    """First and last issuance date per inferred key type, for a quick read."""
    out = {}
    for c in certs:
        k = c["key"] or "unknown"
        s = out.setdefault(k, {"count": 0, "first": c["notBefore"], "last": c["notBefore"]})
        s["count"] += 1
        s["last"] = c["notBefore"]
    return out


def main():
    hosts = sys.argv[1:] or [h.strip() for h in HOSTS_FILE.read_text().splitlines()
                             if h.strip() and not h.startswith("#")]
    data = json.loads(CT_FILE.read_text()) if CT_FILE.exists() else {"hosts": {}}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    for host in hosts:
        name = host.partition(":")[0]
        entry = data["hosts"].setdefault(host, {})
        try:
            certs = issuances(fetch(name), name)
        except Exception as e:  # keep the last good result; record why this run failed
            entry["error"] = f"{type(e).__name__}: {e}"
            print(f"{host:28} error: {entry['error']}", flush=True)
            continue
        entry.pop("error", None)
        entry.update({"fetched": now, "summary": summary(certs), "issuances": certs})
        print(f"{host:28} {len(certs)} certs {entry['summary']}", flush=True)
    data["source"] = "crt.sh"
    CT_FILE.parent.mkdir(exist_ok=True)
    CT_FILE.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

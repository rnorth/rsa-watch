#!/usr/bin/env python3
"""Probe hosts and record which certificate types they present.

For each host we do four handshakes with the openssl CLI:
  default - a normal modern client (what a browser would typically get)
  rsa     - a client that only accepts RSA signatures (does an RSA cert still exist?)
  ecdsa   - a client that only accepts ECDSA signatures (is there an EC alternative?)
  rsakex  - TLS 1.2 offering only static-RSA key exchange (no forward secrecy:
            recorded traffic is decryptable by whoever factors the server's key)

The signature_algorithms extension (TLS 1.2 and 1.3) plus the TLS 1.2 cipher
list steer the server's certificate selection, so a dual-cert server answers
each probe with the matching cert, and an RSA-only server fails the ecdsa probe.
"""
import base64
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOSTS_FILE = ROOT / "hosts.txt"
DATA_FILE = ROOT / "data" / "history.json"
TIMEOUT = 15
RETRY_DELAY = 30  # seconds before re-probing hosts that came back unreachable

RSA_SIGALGS = ":".join([
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
])
ECDSA_SIGALGS = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519"

PROBES = {
    "default": [],
    "rsa": ["-sigalgs", RSA_SIGALGS, "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305"],
    "ecdsa": ["-sigalgs", ECDSA_SIGALGS, "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305"],
    "rsakex": ["-tls1_2", "-cipher", "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA"],
}

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
PUBKEY_RE = re.compile(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", re.S)


def describe_cert(pem: str) -> dict:
    out = subprocess.run(["openssl", "x509", "-noout", "-text", "-pubkey"], input=pem,
                         capture_output=True, text=True, timeout=TIMEOUT).stdout
    alg = re.search(r"Public Key Algorithm: (\S+)", out)
    bits = re.search(r"Public-Key: \((\d+) bit\)", out)
    sig = re.search(r"Signature Algorithm: (\S+)", out)
    subj = re.search(r"Subject: (.*)", out)
    issuer = re.search(r"Issuer: (.*)", out)
    nb = re.search(r"Not Before\s*:\s*(.+?GMT)", out)
    pub = PUBKEY_RE.search(out)
    alg = alg.group(1) if alg else "unknown"
    key = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC", "ED25519": "Ed25519"}.get(alg, alg)
    return {
        "key": key,
        "bits": int(bits.group(1)) if bits else None,
        "sig": sig.group(1) if sig else None,
        "subject": cn(subj.group(1)) if subj else None,
        "issuer": cn(issuer.group(1)) if issuer else None,
        "notBefore": iso_date(nb.group(1)) if nb else None,
        # SHA-256 of the SubjectPublicKeyInfo: stays the same across renewals that reuse the key.
        "spki": hashlib.sha256(base64.b64decode("".join(pub.group(1).split()))).hexdigest() if pub else None,
    }


def iso_date(openssl_date: str) -> str:
    # "Oct  3 00:00:00 2026 GMT" -> "2026-10-03"
    return datetime.strptime(" ".join(openssl_date.split()), "%b %d %H:%M:%S %Y %Z").strftime("%Y-%m-%d")


def cn(dn: str) -> str:
    m = re.search(r"CN\s*=\s*([^,/]+)", dn)
    return (m.group(1) if m else dn).strip()


def handshake(host: str, extra: list, retry: bool = True) -> dict | None:
    name, _, port = host.partition(":")
    cmd = ["openssl", "s_client", "-connect", f"{name}:{port or 443}", "-servername", name,
           "-showcerts", *extra]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    pems = PEM_RE.findall(p.stdout)
    if not pems:
        out = p.stdout + p.stderr
        # TLS failed with no socket error: the server refused what we offered. Any errno
        # line (connect:, read:errno=104 reset...) means the network got in the way instead.
        if "errno=" not in out and "no peer certificate available" in out:
            return None
        # Connected, then reset mid-handshake. Some servers (login.microsoftonline.com) refuse
        # this way every time, so a reset that repeats on a retry counts as a refusal.
        if re.search(r"(read|write):errno=[1-9]", out) and "connect:errno" not in out:
            return handshake(host, extra, retry=False) if retry else None
        return {"error": "network"}  # DNS, connect, reset... says nothing about the server's certs
    chain = [describe_cert(x) for x in pems]
    leaf = chain[0]
    proto = re.search(r"Protocol\s*:\s*(\S+)", p.stdout) or re.search(r"New, (TLSv[\d.]+)", p.stdout)
    cipher = re.search(r"Cipher is (\S+)", p.stdout)
    return {
        "key": leaf["key"],
        "bits": leaf["bits"],
        "issuer": leaf["issuer"],
        "protocol": proto.group(1) if proto else None,
        "cipher": cipher.group(1) if cipher else None,
        "notBefore": leaf["notBefore"],
        "spki": leaf["spki"],
        # Any RSA key or RSA signature anywhere in the served chain?
        "rsaInChain": any(c["key"] == "RSA" or (c["sig"] or "").lower().find("rsa") >= 0 for c in chain),
        "chain": [f'{c["subject"]} [{c["key"]}-{c["bits"]}, {c["sig"]}]' for c in chain],
    }


def probe(host: str) -> dict:
    res = {name: handshake(host, args) for name, args in PROBES.items()}
    rsa, ecdsa = res["rsa"], res["ecdsa"]
    # One failed probe would otherwise read as "dropped that cert type", so treat the
    # whole run as unreachable (and unrecorded) unless every probe got a real answer.
    # (rsakex is left out: a box that silently drops static-RSA hellos would never be reachable.)
    certs = [res[k] for k in ("default", "rsa", "ecdsa")]
    if any(r and "error" in r for r in certs) or all(r is None for r in certs):
        status = "unreachable"
    elif rsa and rsa["key"] == "RSA" and (rsa["bits"] or 0) <= 2048:
        status = "rsa2048"          # still hands out RSA-2048 to anyone who asks
    elif rsa and rsa["key"] == "RSA":
        status = "rsa-large"        # RSA, but bigger than 2048
    elif ecdsa and not ecdsa["rsaInChain"]:
        status = "clean"            # no RSA leaf, and an RSA-free chain
    else:
        status = "no-rsa-leaf"      # no RSA leaf, but RSA still somewhere in the chain
    return {"status": status, **res}


def summary(r: dict) -> dict:
    """The fields whose change is worth recording in history."""
    def s(p):
        return None if not p else ("error" if "error" in p else f'{p["key"]}-{p["bits"]}{"" if not p["rsaInChain"] else "*"}')
    return {"status": r["status"], **{k: s(r[k]) for k in ("default", "rsa", "ecdsa")},
            # Accepted or not (None = probe errored); the negotiated cipher stays in "latest"
            # so a cipher swap isn't a "change".
            "rsaKex": None if r["rsakex"] and "error" in r["rsakex"] else bool(r["rsakex"])}


def track_rsa_key(entry: dict, r: dict, now: str):
    """Log each distinct RSA leaf key a host has served. Keys are matched against all
    previously seen ones, so a CDN alternating between two known keys adds nothing."""
    rsa = r["rsa"]
    if r["status"] == "unreachable" or not rsa or rsa["key"] != "RSA" or not rsa["spki"]:
        return
    keys = entry.setdefault("rsaKeys", [])
    k = next((k for k in keys if k["spki"] == rsa["spki"]), None)
    if not k:
        k = {"spki": rsa["spki"], "bits": rsa["bits"], "firstSeen": now}
        keys.append(k)
    k["lastSeen"] = now
    k["notBefore"] = rsa["notBefore"]


def main():
    hosts = [h.strip() for h in HOSTS_FILE.read_text().splitlines()
             if h.strip() and not h.startswith("#")]
    one_off = len(sys.argv) > 1  # ad-hoc check: print results, leave history.json alone
    if one_off:
        hosts = sys.argv[1:]
    data = json.loads(DATA_FILE.read_text()) if DATA_FILE.exists() else {"hosts": {}}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    results = {}
    for host in hosts:
        results[host] = probe(host)
        print(f"{host:28} {results[host]['status']}", flush=True)
    # Transient failures (DNS blip, timeout, reset during connect) would otherwise
    # skip a host for the whole day, so give unreachable hosts one more go.
    retry = [h for h, r in results.items() if r["status"] == "unreachable"]
    if retry:
        print(f"re-probing {len(retry)} unreachable host(s) in {RETRY_DELAY}s", flush=True)
        time.sleep(RETRY_DELAY)
        for host in retry:
            results[host] = probe(host)
    for host in hosts:
        r = results[host]
        entry = data["hosts"].setdefault(host, {"history": []})
        s = summary(r)
        if s["rsaKex"] is None and entry["history"]:  # kex probe errored: assume no change
            s["rsaKex"] = entry["history"][-1]["summary"].get("rsaKex")
        # Don't record transient network failures as a change.
        if s["status"] != "unreachable" and (not entry["history"] or entry["history"][-1]["summary"] != s):
            entry["history"].append({"since": now, "summary": s})
        track_rsa_key(entry, r, now)
        entry["latest"] = {"checked": now, **r}
        print(f"{host:28} {s}", flush=True)
    if one_off:
        return
    data["lastRun"] = now
    DATA_FILE.parent.mkdir(exist_ok=True)
    DATA_FILE.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

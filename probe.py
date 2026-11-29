#!/usr/bin/env python3
"""Probe hosts and record which certificate types they present.

For each host we do three handshakes with the openssl CLI:
  default - a normal modern client (what a browser would typically get)
  rsa     - a client that only accepts RSA signatures (does an RSA cert still exist?)
  ecdsa   - a client that only accepts ECDSA signatures (is there an EC alternative?)

The signature_algorithms extension (TLS 1.2 and 1.3) plus the TLS 1.2 cipher
list steer the server's certificate selection, so a dual-cert server answers
each probe with the matching cert, and an RSA-only server fails the ecdsa probe.
"""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOSTS_FILE = ROOT / "hosts.txt"
DATA_FILE = ROOT / "data" / "history.json"
TIMEOUT = 15

RSA_SIGALGS = ":".join([
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
])
ECDSA_SIGALGS = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519"

PROBES = {
    "default": [],
    "rsa": ["-sigalgs", RSA_SIGALGS, "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305"],
    "ecdsa": ["-sigalgs", ECDSA_SIGALGS, "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305"],
}

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def describe_cert(pem: str) -> dict:
    out = subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem,
                         capture_output=True, text=True, timeout=TIMEOUT).stdout
    alg = re.search(r"Public Key Algorithm: (\S+)", out)
    bits = re.search(r"Public-Key: \((\d+) bit\)", out)
    sig = re.search(r"Signature Algorithm: (\S+)", out)
    subj = re.search(r"Subject: (.*)", out)
    issuer = re.search(r"Issuer: (.*)", out)
    alg = alg.group(1) if alg else "unknown"
    key = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC", "ED25519": "Ed25519"}.get(alg, alg)
    return {
        "key": key,
        "bits": int(bits.group(1)) if bits else None,
        "sig": sig.group(1) if sig else None,
        "subject": cn(subj.group(1)) if subj else None,
        "issuer": cn(issuer.group(1)) if issuer else None,
    }


def cn(dn: str) -> str:
    m = re.search(r"CN\s*=\s*([^,/]+)", dn)
    return (m.group(1) if m else dn).strip()


def handshake(host: str, extra: list) -> dict | None:
    name, _, port = host.partition(":")
    cmd = ["openssl", "s_client", "-connect", f"{name}:{port or 443}", "-servername", name,
           "-showcerts", *extra]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    pems = PEM_RE.findall(p.stdout)
    if not pems:
        return None  # handshake refused: no cert of this kind on offer
    chain = [describe_cert(x) for x in pems]
    leaf = chain[0]
    proto = re.search(r"Protocol\s*:\s*(\S+)", p.stdout) or re.search(r"New, (TLSv[\d.]+)", p.stdout)
    return {
        "key": leaf["key"],
        "bits": leaf["bits"],
        "issuer": leaf["issuer"],
        "protocol": proto.group(1) if proto else None,
        # Any RSA key or RSA signature anywhere in the served chain?
        "rsaInChain": any(c["key"] == "RSA" or (c["sig"] or "").lower().find("rsa") >= 0 for c in chain),
        "chain": [f'{c["subject"]} [{c["key"]}-{c["bits"]}, {c["sig"]}]' for c in chain],
    }


def probe(host: str) -> dict:
    res = {name: handshake(host, args) for name, args in PROBES.items()}
    rsa = res["rsa"] if res["rsa"] and "error" not in res["rsa"] else None
    ecdsa = res["ecdsa"] if res["ecdsa"] and "error" not in res["ecdsa"] else None
    if all(r is None or "error" in r for r in res.values()):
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
    return {"status": r["status"], **{k: s(r[k]) for k in PROBES}}


def main():
    hosts = [h.strip() for h in HOSTS_FILE.read_text().splitlines()
             if h.strip() and not h.startswith("#")]
    if len(sys.argv) > 1:
        hosts = sys.argv[1:]
    data = json.loads(DATA_FILE.read_text()) if DATA_FILE.exists() else {"hosts": {}}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    for host in hosts:
        r = probe(host)
        entry = data["hosts"].setdefault(host, {"history": []})
        s = summary(r)
        # Don't record transient network failures as a change.
        if s["status"] != "unreachable" and (not entry["history"] or entry["history"][-1]["summary"] != s):
            entry["history"].append({"since": now, "summary": s})
        entry["latest"] = {"checked": now, **r}
        print(f"{host:28} {s}", flush=True)
    data["lastRun"] = now
    DATA_FILE.parent.mkdir(exist_ok=True)
    DATA_FILE.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

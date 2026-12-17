#!/usr/bin/env python3
"""Probe hosts and record which certificate types they present.

For each host we do five handshakes with the openssl CLI:
  default - a normal modern client (what a browser would typically get)
  rsa     - a client that only accepts RSA signatures (does an RSA cert still exist?)
  ecdsa   - a client that only accepts ECDSA signatures (is there an EC alternative?)
  rsakex  - TLS 1.2 offering only static-RSA key exchange (no forward secrecy:
            recorded traffic is decryptable by whoever factors the server's key)
  pqcert  - TLS 1.3 accepting only ML-DSA signatures (is there a post-quantum cert?).
            Needs OpenSSL 3.5+; with an older openssl it's recorded as an error.

The signature_algorithms extension (TLS 1.2 and 1.3) plus the TLS 1.2 cipher
list steer the server's certificate selection, so a dual-cert server answers
each probe with the matching cert, and an RSA-only server fails the ecdsa probe.

Plus one probe that doesn't use openssl:
  pq      - a TLS 1.3 ClientHello offering only post-quantum hybrid key exchange
            groups (ML-KEM), sent over a plain socket. OpenSSL only learned these
            groups in 3.5, so we build the hello ourselves and don't depend on it.
            It carries an empty key_share, so a server that supports one of the
            groups must answer with a HelloRetryRequest naming it, and we never
            need to do any ML-KEM maths. One that doesn't support them sends an alert.
"""
import base64
import functools
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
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
    "pqcert": ["-tls1_3", "-sigalgs", "mldsa65:mldsa87:mldsa44"],
}
NEEDS_OPENSSL_35 = {"pqcert"}

# Post-quantum signature keys, as openssl 3.5+ names them; older openssl prints the bare OID.
PQ_SIG_OIDS = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
               "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
               **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)}}

# Hybrid post-quantum key exchange groups (draft-ietf-tls-ecdhe-mlkem), as code point -> name.
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
# A HelloRetryRequest is a ServerHello with this fixed "random" (RFC 8446 4.1.3).
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
TLS13_CIPHERS = [0x1301, 0x1302, 0x1303]
TLS13_SIGALGS = [0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
PUBKEY_RE = re.compile(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", re.S)


@functools.cache
def openssl_version() -> tuple:
    out = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def pq_sig_name(alg: str | None) -> str | None:
    """'ML-DSA-65' for any spelling of a post-quantum signature algorithm, else None."""
    if not alg:
        return None
    if alg in PQ_SIG_OIDS:
        return PQ_SIG_OIDS[alg]
    m = re.fullmatch(r"(?i)(?:id-)?ml-?dsa-?(44|65|87)", alg)
    if m:
        return f"ML-DSA-{m.group(1)}"
    return "SLH-DSA" if re.match(r"(?i)(?:id-)?slh-?dsa", alg) else None


def describe_cert(pem: str) -> dict:
    def x509(*args):
        return subprocess.run(["openssl", "x509", "-noout", "-text", *args], input=pem,
                              capture_output=True, text=True, timeout=TIMEOUT).stdout
    out = x509("-pubkey")
    if "Public Key Algorithm" not in out:  # openssl that can't load the key (ML-DSA on < 3.5) prints nothing
        out = x509()
    alg = re.search(r"Public Key Algorithm: (\S+)", out)
    bits = re.search(r"Public-Key: \((\d+) bit\)", out)
    sig = re.search(r"Signature Algorithm: (\S+)", out)
    subj = re.search(r"Subject: (.*)", out)
    issuer = re.search(r"Issuer: (.*)", out)
    nb = re.search(r"Not Before\s*:\s*(.+?GMT)", out)
    pub = PUBKEY_RE.search(out)
    alg = alg.group(1) if alg else "unknown"
    key = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC", "ED25519": "Ed25519"}.get(alg) or pq_sig_name(alg) or alg
    sig = sig.group(1) if sig else None
    return {
        "key": key,
        "bits": int(bits.group(1)) if bits else None,
        "sig": pq_sig_name(sig) or sig,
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
        # Every key and signature in the served chain post-quantum?
        "pqChain": all(pq_sig_name(c["key"]) and pq_sig_name(c["sig"]) for c in chain),
        "chain": [f'{c["subject"]} [{c["key"]}{"" if c["bits"] is None else "-" + str(c["bits"])}, {c["sig"]}]'
                  for c in chain],
    }


def _vec(size: int, b: bytes) -> bytes:
    """A TLS variable-length vector: length in `size` bytes, then the bytes."""
    return len(b).to_bytes(size, "big") + b


def _u16s(xs) -> bytes:
    return b"".join(struct.pack("!H", x) for x in xs)


def client_hello(name: str, groups=tuple(PQ_GROUPS)) -> bytes:
    """A TLS 1.3-only ClientHello record offering just `groups`, with an empty key_share."""
    def ext(t, body):
        return struct.pack("!H", t) + _vec(2, body)
    exts = [
        ext(43, _vec(1, _u16s([0x0304]))),      # supported_versions: TLS 1.3 only
        ext(10, _vec(2, _u16s(groups))),        # supported_groups
        ext(51, _vec(2, b"")),                  # key_share: none, so the server must pick via HRR
        ext(13, _vec(2, _u16s(TLS13_SIGALGS))), # signature_algorithms
    ]
    try:
        ipaddress.ip_address(name)
    except ValueError:
        exts.insert(0, ext(0, _vec(2, b"\x00" + _vec(2, name.encode("idna")))))  # server_name
    body = (b"\x03\x03" + os.urandom(32) + _vec(1, os.urandom(32)) + _vec(2, _u16s(TLS13_CIPHERS))
            + b"\x01\x00" + _vec(2, b"".join(exts)))
    return b"\x16\x03\x01" + _vec(2, b"\x01" + _vec(3, body))


def first_message(raw: bytes):
    """Pick the server's first word out of the bytes it has sent so far:
    ("alert", description), ("handshake", first handshake message), ("garbage", None)
    if it isn't speaking TLS, or None if more bytes are needed."""
    hs, i = b"", 0
    while len(raw) >= i + 5:
        typ, ln = raw[i], int.from_bytes(raw[i + 3:i + 5], "big")
        if typ not in (21, 22) or raw[i + 1] != 3:
            return ("garbage", None)
        frag = raw[i + 5:i + 5 + ln]
        if len(frag) < ln:
            return None
        i += 5 + ln
        if typ == 21:
            return ("alert", frag[1] if len(frag) > 1 else None)
        hs += frag
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            return ("handshake", hs[:4 + int.from_bytes(hs[1:4], "big")])
    return None


def pq_group(msg: bytes) -> str | None:
    """The PQ group a TLS 1.3 ServerHello (or HelloRetryRequest) settles on, else None."""
    try:
        if msg[0] != 2:
            return None
        p = 4 + 2 + 32                     # header, legacy_version, random
        p += 1 + msg[p] + 2 + 1            # session id, cipher suite, compression
        end = p + 2 + int.from_bytes(msg[p:p + 2], "big")
        p += 2
        version = group = None
        while p + 4 <= end:
            t, ln = struct.unpack("!HH", msg[p:p + 4])
            body = msg[p + 4:p + 4 + ln]
            p += 4 + ln
            if t == 43:
                version = int.from_bytes(body[:2], "big")
            elif t == 51:                  # HRR: selected_group. ServerHello: the share's group.
                group = int.from_bytes(body[:2], "big")
        return PQ_GROUPS.get(group) if version == 0x0304 else None
    except (IndexError, struct.error):
        return None


def pq_exchange(sock, name: str) -> tuple[bytes, tuple | None]:
    """Send the PQ-only hello and read until the server's first message (or EOF)."""
    sock.sendall(client_hello(name))
    raw = b""
    while (msg := first_message(raw)) is None:
        chunk = sock.recv(16384)
        if not chunk:
            break
        raw += chunk
    return raw, msg


def pq_handshake(host: str, retry: bool = True) -> dict | None:
    """Will the server do a post-quantum hybrid key exchange? {"group": name} if so,
    None if it refused (alert, hung up, or no TLS 1.3), {"error": ...} if the network
    got in the way. Same rules as handshake() for telling those apart."""
    name, _, port = host.partition(":")
    try:
        sock = socket.create_connection((name, int(port or 443)), timeout=TIMEOUT)
    except TimeoutError:
        return {"error": "timeout"}
    except OSError:
        return {"error": "network"}  # DNS, connection refused...
    try:
        with sock:
            _, msg = pq_exchange(sock, name)
    except TimeoutError:
        return {"error": "timeout"}
    except ConnectionResetError:  # reset after reading our hello: retry once, then call it a refusal
        return pq_handshake(host, retry=False) if retry else None
    except OSError:
        return {"error": "network"}
    group = pq_group(msg[1]) if msg and msg[0] == "handshake" else None
    return {"group": group} if group else None


def rsa_certs(r: dict) -> list:
    """RSA leaves the host handed out: to the RSA-only client, and to the static-RSA one.
    Some sites (Netflix) refuse ECDHE-RSA but still serve an RSA cert for static RSA."""
    return [p for p in (r["rsa"], r["rsakex"]) if p and "error" not in p and p["key"] == "RSA"]


def probe(host: str) -> dict:
    new_openssl = openssl_version() >= (3, 5)
    res = {name: handshake(host, args) if new_openssl or name not in NEEDS_OPENSSL_35 else {"error": "openssl < 3.5"}
           for name, args in PROBES.items()}
    res["pq"] = pq_handshake(host)
    ecdsa = res["ecdsa"]
    rsa_bits = min(((p["bits"] or 0) for p in rsa_certs(res)), default=None)
    pqcert = res["pqcert"] if res["pqcert"] and "error" not in res["pqcert"] else None
    # One failed probe would otherwise read as "dropped that cert type", so treat the
    # whole run as unreachable (and unrecorded) unless every probe got a real answer.
    # (rsakex, pqcert and pq are left out: a box that silently drops those hellos would
    # never be reachable.)
    certs = [res[k] for k in ("default", "rsa", "ecdsa")]
    if any(r and "error" in r for r in certs) or all(r is None for r in certs):
        status = "unreachable"
    elif rsa_bits is not None and rsa_bits <= 2048:
        status = "rsa2048"          # still hands out RSA-2048 to anyone who asks
    elif rsa_bits is not None:
        status = "rsa-large"        # RSA, but bigger than 2048
    elif (ecdsa or pqcert) and not (ecdsa or pqcert)["rsaInChain"]:
        status = "clean"            # no RSA leaf, and an RSA-free chain (shown as "RSA-free")
    else:
        status = "no-rsa-leaf"      # no RSA leaf, but RSA still somewhere in the chain
    return {"status": status, **res}


def summary(r: dict) -> dict:
    """The fields whose change is worth recording in history."""
    def s(p):
        return None if not p else ("error" if "error" in p else
                                f'{p["key"]}{"" if p["bits"] is None else "-" + str(p["bits"])}{"*" if p["rsaInChain"] else ""}')
    return {"status": r["status"], **{k: s(r[k]) for k in ("default", "rsa", "ecdsa")},
            # Accepted or not (None = probe errored); the negotiated cipher stays in "latest"
            # so a cipher swap isn't a "change".
            "rsaKex": None if r["rsakex"] and "error" in r["rsakex"] else bool(r["rsakex"]),
            # PQ hybrid group the server agreed to, False if it refused, None if the probe errored.
            "pqKex": None if r["pq"] and "error" in r["pq"] else (r["pq"] or {}).get("group", False),
            # Fully post-quantum chain served to a client that asks for one: its leaf key, False if
            # not, None if the probe errored. main() drops False so the field only appears once a
            # site has one (adding it everywhere would log a change for every host).
            "pqCert": None if r["pqcert"] and "error" in r["pqcert"]
            else (r["pqcert"]["key"] if r["pqcert"] and r["pqcert"]["pqChain"] else False)}


def track_rsa_key(entry: dict, r: dict, now: str):
    """Log each distinct RSA leaf key a host has served. Keys are matched against all
    previously seen ones, so a CDN alternating between two known keys adds nothing."""
    rsa = next(iter(rsa_certs(r)), None)  # the RSA-only probe's, else the static-RSA one's
    if r["status"] == "unreachable" or not rsa or not rsa["spki"]:
        return
    keys = entry.setdefault("rsaKeys", [])
    k = next((k for k in keys if k["spki"] == rsa["spki"]), None)
    if not k:
        k = {"spki": rsa["spki"], "bits": rsa["bits"], "firstSeen": now}
        keys.append(k)
    k["lastSeen"] = now
    k["notBefore"] = rsa["notBefore"]


def correct_static_rsa_history(entry: dict, status: str):
    """Until static-RSA certs counted towards the status, a site whose only RSA cert came with
    static RSA key exchange (Netflix) was recorded as RSA-free or No RSA leaf. Accepting static
    RSA needs an RSA cert, so give those entries the RSA status seen now, instead of logging a
    change that never happened. (The key size back then isn't known; today's is assumed.)"""
    if status not in ("rsa2048", "rsa-large"):
        return
    for h in entry["history"]:
        if h["summary"]["status"] in ("clean", "no-rsa-leaf") and h["summary"].get("rsaKex"):
            h["summary"]["status"] = status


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
        for k in ("rsaKex", "pqKex", "pqCert"):
            if s[k] is None and entry["history"]:  # probe errored: assume no change
                s[k] = entry["history"][-1]["summary"].get(k)
        if not s["pqCert"]:
            del s["pqCert"]
        prev = entry["history"][-1]["summary"] if entry["history"] else None
        # The static-RSA probe errored and was the only one that could have seen an RSA cert:
        # keep the previous RSA status rather than flip to RSA-free for a day.
        if (prev and r["rsakex"] and "error" in r["rsakex"] and s["status"] in ("clean", "no-rsa-leaf")
                and prev["status"] in ("rsa2048", "rsa-large")):
            s["status"] = prev["status"]
        correct_static_rsa_history(entry, s["status"])
        # Don't record transient network failures as a change.
        if s["status"] != "unreachable" and (not entry["history"] or entry["history"][-1]["summary"] != s):
            entry["history"].append({"since": now, "summary": s})
        track_rsa_key(entry, r, now)
        entry["latest"] = {"checked": now, **r}
        print(f"{host:28} {s}", flush=True)
    if one_off:
        return
    data["lastRun"] = now
    # The current host list, so the page can tell hosts dropped from hosts.txt (kept for
    # their history) from ones still being probed.
    data["watching"] = hosts
    DATA_FILE.parent.mkdir(exist_ok=True)
    DATA_FILE.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Regenerate the openssl s_client fixtures in tests/fixtures/.

Everything runs against 127.0.0.1 with throwaway certificates, so the captured
output is real openssl output without depending on any outside host:

  ok_rsa       RSA-2048 self-signed leaf, TLS 1.3
  ok_ec_chain  EC P-256 leaf issued by an RSA CA (RSA in the chain), TLS 1.2
  refused      server has only an RSA cert, client only accepts ECDSA
  reset        server accepts the connection, reads the ClientHello, then sends RST
  conn_refused nothing listening on the port
  dns          name that does not resolve

Each fixture is saved as <name>.stdout and <name>.stderr. Run from anywhere:
    python3 tests/make_fixtures.py
Timeouts aren't captured: probe.py sees those as subprocess.TimeoutExpired.

The PQ key exchange probe doesn't use openssl s_client, so for it we save the raw
bytes the server sent back to probe.py's own ClientHello, as <name>.bin:

  pq_hrr       Go TLS server (supports X25519MLKEM768): HelloRetryRequest picking it
  pq_no_group  openssl s_server (3.0, no ML-KEM): handshake_failure alert
  pq_tls12     openssl s_server limited to TLS 1.2: protocol_version alert

pq_hrr needs Go 1.24+ (`go run tests/pq_server.go`); it's skipped if go isn't installed.

Post-quantum certificates, as PEM (tests/test_probe.py wraps them in s_client-style output,
since only OpenSSL 3.5+ can serve them; on 3.5+ the tests also do a real handshake):

  mldsa_chain.pem   ML-DSA-65 leaf signed by an ML-DSA-87 CA, then the CA
  mldsa_ec_ca.pem   ML-DSA-44 leaf signed by an EC P-256 CA, then the CA

These need the Python `cryptography` package (47+, for ML-DSA); skipped without it.
"""
import datetime
import shutil
import socket
import sys
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "fixtures"
sys.path.insert(0, str(HERE.parent))
import probe  # noqa: E402


def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=True, **kw)


def s_client(port, *extra, host="localhost"):
    return subprocess.run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
                           "-showcerts", *extra], input="", capture_output=True, text=True, timeout=15)


def save(name, p):
    (OUT / f"{name}.stdout").write_text(p.stdout)
    (OUT / f"{name}.stderr").write_text(p.stderr)


def s_server(port, *args):
    p = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-quiet", *args],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    return p


def save_pq(name, port):
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        raw, msg = probe.pq_exchange(sock, "localhost")
    assert msg and msg[0] != "garbage", (name, raw)
    (OUT / f"{name}.bin").write_bytes(raw)


def make_pq_certs():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    def cert(cn, key, issuer_cn, issuer_key, digest, ca):
        b = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        return b.sign(issuer_key, digest).public_bytes(serialization.Encoding.PEM)

    ca = mldsa.MLDSA87PrivateKey.generate()
    leaf = mldsa.MLDSA65PrivateKey.generate()
    (OUT / "mldsa_chain.pem").write_bytes(
        cert("pq.example.test", leaf, "Fixture ML-DSA CA", ca, None, False)
        + cert("Fixture ML-DSA CA", ca, "Fixture ML-DSA CA", ca, None, True))
    ca = ec.generate_private_key(ec.SECP256R1())
    leaf = mldsa.MLDSA44PrivateKey.generate()
    (OUT / "mldsa_ec_ca.pem").write_bytes(
        cert("pq-leaf.example.test", leaf, "Fixture EC CA", ca, hashes.SHA256(), False)
        + cert("Fixture EC CA", ca, "Fixture EC CA", ca, hashes.SHA256(), True))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        # RSA-2048 self-signed leaf
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d / "rsa.key",
            "-out", d / "rsa.crt", "-days", "3650", "-subj", "/CN=rsa.example.test")
        # RSA CA, and an EC leaf it signs
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d / "ca.key",
            "-out", d / "ca.crt", "-days", "3650", "-subj", "/O=Fixture/CN=Fixture RSA CA")
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", d / "ec.key", "-out", d / "ec.csr", "-subj", "/CN=ec.example.test")
        run("openssl", "x509", "-req", "-in", d / "ec.csr", "-CA", d / "ca.crt", "-CAkey", d / "ca.key",
            "-CAcreateserial", "-out", d / "ec.crt", "-days", "3650", "-sha256")

        port = free_port()
        srv = s_server(port, "-cert", d / "rsa.crt", "-key", d / "rsa.key")
        try:
            save("ok_rsa", s_client(port))
            save("refused", s_client(port, "-sigalgs", "ecdsa_secp256r1_sha256",
                                     "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"))
            save_pq("pq_no_group", port)
        finally:
            srv.terminate()

        port = free_port()
        srv = s_server(port, "-cert", d / "rsa.crt", "-key", d / "rsa.key", "-tls1_2")
        try:
            save_pq("pq_tls12", port)
        finally:
            srv.terminate()

        port = free_port()
        srv = s_server(port, "-cert", d / "ec.crt", "-key", d / "ec.key", "-cert_chain", d / "ca.crt")
        try:
            save("ok_ec_chain", s_client(port, "-tls1_2"))
        finally:
            srv.terminate()

    # Accept, read the ClientHello, then close with SO_LINGER 0 so the client sees a reset.
    with socket.socket() as ls:
        ls.bind(("127.0.0.1", 0))
        ls.listen()
        port = ls.getsockname()[1]

        def rst():
            c, _ = ls.accept()
            c.recv(4096)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
        t = threading.Thread(target=rst)
        t.start()
        save("reset", s_client(port))
        t.join()

    if shutil.which("go"):
        port = free_port()
        srv = subprocess.Popen(["go", "run", HERE / "pq_server.go", str(port)], stdout=subprocess.PIPE, text=True)
        try:
            srv.stdout.readline()  # "ready"
            save_pq("pq_hrr", port)
        finally:
            srv.terminate()
    else:
        print("go not found: leaving pq_hrr fixture as it is", file=sys.stderr)

    try:
        make_pq_certs()
    except ImportError:
        print("cryptography with ML-DSA not found: leaving mldsa_*.pem fixtures as they are", file=sys.stderr)

    save("conn_refused", s_client(free_port()))
    save("dns", s_client(443, host="nonexistent.invalid"))


if __name__ == "__main__":
    main()

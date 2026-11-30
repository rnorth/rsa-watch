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
"""
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

OUT = Path(__file__).resolve().parent / "fixtures"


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

    save("conn_refused", s_client(free_port()))
    save("dns", s_client(443, host="nonexistent.invalid"))


if __name__ == "__main__":
    main()

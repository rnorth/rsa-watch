"""Check probe.py's reading of openssl output (and raw TLS replies) against captured fixtures.

`openssl s_client` is replaced by the fixtures in tests/fixtures/ (regenerate with
tests/make_fixtures.py); `openssl x509` still runs for real, so describe_cert() is
tested against the installed openssl's -text output.

Run with: python3 -m unittest discover tests
"""
import hashlib
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT))
import probe  # noqa: E402

real_run = subprocess.run


def fixture(name):
    return (FIXTURES / f"{name}.stdout").read_text(), (FIXTURES / f"{name}.stderr").read_text()


class FakeSClient:
    """Stands in for subprocess.run: s_client calls replay fixtures in order, anything else runs."""

    def __init__(self, *names):
        self.names = list(names)
        self.calls = 0

    def __call__(self, cmd, *args, **kw):
        if cmd[:2] != ["openssl", "s_client"]:
            return real_run(cmd, *args, **kw)
        self.calls += 1
        name = self.names.pop(0)
        if name == "timeout":
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        out, err = fixture(name)
        return subprocess.CompletedProcess(cmd, 0 if name.startswith("ok") else 1, out, err)


def handshake_with(*names, retry=True):
    fake = FakeSClient(*names)
    with mock.patch.object(probe.subprocess, "run", fake):
        return probe.handshake("example.test", [], retry=retry), fake


def pems(name):
    return probe.PEM_RE.findall(fixture(name)[0])


def spki_sha256(pem):
    """SPKI hash computed independently of probe.py's PEM parsing."""
    pub = real_run(["openssl", "x509", "-noout", "-pubkey"], input=pem, capture_output=True, text=True).stdout
    der = real_run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub.encode(), capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()


class HandshakeClassification(unittest.TestCase):
    def test_success_returns_cert_details(self):
        r, _ = handshake_with("ok_rsa")
        self.assertEqual(r["key"], "RSA")
        self.assertEqual(r["bits"], 2048)
        self.assertEqual(r["issuer"], "rsa.example.test")
        self.assertEqual(r["protocol"], "TLSv1.3")  # from "New, TLSv1.3": 3.0 prints no Protocol line here
        self.assertEqual(r["cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertTrue(r["rsaInChain"])
        self.assertEqual(r["spki"], spki_sha256(pems("ok_rsa")[0]))

    def test_ec_leaf_with_rsa_ca_in_chain(self):
        r, _ = handshake_with("ok_ec_chain")
        self.assertEqual(r["key"], "EC")
        self.assertEqual(r["bits"], 256)
        self.assertEqual(r["issuer"], "Fixture RSA CA")
        self.assertEqual(r["protocol"], "TLSv1.2")
        self.assertEqual(r["cipher"], "ECDHE-ECDSA-AES256-GCM-SHA384")
        self.assertTrue(r["rsaInChain"])  # leaf is EC but signed by, and served with, an RSA CA
        self.assertEqual(len(r["chain"]), 2)
        self.assertTrue(r["chain"][0].startswith("ec.example.test [EC-256, "))
        self.assertTrue(r["chain"][1].startswith("Fixture RSA CA [RSA-2048, "))

    def test_refusal_is_none(self):
        r, fake = handshake_with("refused")
        self.assertIsNone(r)
        self.assertEqual(fake.calls, 1)

    def test_reset_is_retried_once_then_counts_as_refusal(self):
        r, fake = handshake_with("reset", "reset")
        self.assertIsNone(r)
        self.assertEqual(fake.calls, 2)

    def test_reset_then_success_uses_the_retry(self):
        r, fake = handshake_with("reset", "ok_rsa")
        self.assertEqual(r["key"], "RSA")
        self.assertEqual(fake.calls, 2)

    def test_reset_without_retry_is_refusal(self):
        r, fake = handshake_with("reset", retry=False)
        self.assertIsNone(r)
        self.assertEqual(fake.calls, 1)

    def test_connection_refused_is_network_error(self):
        r, fake = handshake_with("conn_refused")
        self.assertEqual(r, {"error": "network"})
        self.assertEqual(fake.calls, 1)

    def test_dns_failure_is_network_error(self):
        r, _ = handshake_with("dns")
        self.assertEqual(r, {"error": "network"})

    def test_timeout(self):
        r, _ = handshake_with("timeout")
        self.assertEqual(r, {"error": "timeout"})


class DescribeCert(unittest.TestCase):
    def test_rsa_leaf(self):
        c = probe.describe_cert(pems("ok_rsa")[0])
        self.assertEqual(c["key"], "RSA")
        self.assertEqual(c["bits"], 2048)
        self.assertEqual(c["subject"], "rsa.example.test")
        self.assertEqual(c["issuer"], "rsa.example.test")
        self.assertIn("rsa", c["sig"].lower())
        self.assertRegex(c["notBefore"], r"^\d{4}-\d{2}-\d{2}$")

    def test_ec_leaf(self):
        leaf, ca = pems("ok_ec_chain")
        c = probe.describe_cert(leaf)
        self.assertEqual(c["key"], "EC")
        self.assertEqual(c["bits"], 256)
        self.assertEqual(c["subject"], "ec.example.test")
        self.assertEqual(c["issuer"], "Fixture RSA CA")
        self.assertIn("rsa", c["sig"].lower())  # signed by the RSA CA
        self.assertEqual(c["spki"], spki_sha256(leaf))
        self.assertEqual(probe.describe_cert(ca)["key"], "RSA")

    def test_not_before_matches_s_client_header(self):
        # s_client prints "v:NotBefore: Nov 30 23:06:21 2026 GMT" above each cert.
        m = re.search(r"v:NotBefore: (.+?GMT)", fixture("ok_rsa")[0])
        self.assertEqual(probe.describe_cert(pems("ok_rsa")[0])["notBefore"], probe.iso_date(m.group(1)))


class FakeSocket:
    """Stands in for a connected socket: replays a .bin fixture, `step` bytes per recv()."""

    def __init__(self, data, step=16384, exc=None):
        self.data, self.step, self.exc, self.sent = data, step, exc, b""

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        if self.exc:
            raise self.exc
        chunk, self.data = self.data[:min(n, self.step)], self.data[min(n, self.step):]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def pq_with(*replies):
    """Run pq_handshake against a series of connections; each reply is fixture bytes,
    a FakeSocket, or an exception for create_connection to raise."""
    replies, socks = list(replies), []

    def connect(addr, timeout=None):
        r = replies.pop(0)
        if isinstance(r, Exception):
            raise r
        socks.append(r if isinstance(r, FakeSocket) else FakeSocket(r))
        return socks[-1]
    with mock.patch.object(probe.socket, "create_connection", connect):
        return probe.pq_handshake("example.test"), socks


def pq_fixture(name):
    return (FIXTURES / f"{name}.bin").read_bytes()


class PQKeyExchange(unittest.TestCase):
    def test_hello_retry_request_naming_mlkem_is_pq(self):
        r, socks = pq_with(pq_fixture("pq_hrr"))
        self.assertEqual(r, {"group": "X25519MLKEM768"})
        self.assertEqual(socks[0].sent[:1], b"\x16")  # sent a handshake record

    def test_reply_split_across_reads(self):
        r, _ = pq_with(FakeSocket(pq_fixture("pq_hrr"), step=1))
        self.assertEqual(r, {"group": "X25519MLKEM768"})

    def test_handshake_failure_alert_is_refusal(self):
        self.assertIsNone(pq_with(pq_fixture("pq_no_group"))[0])

    def test_tls12_only_server_is_refusal(self):
        self.assertIsNone(pq_with(pq_fixture("pq_tls12"))[0])

    def test_hang_up_is_refusal(self):
        self.assertIsNone(pq_with(b"")[0])

    def test_non_tls_reply_is_refusal(self):
        self.assertIsNone(pq_with(b"HTTP/1.1 400 Bad Request\r\n\r\n")[0])

    def test_reset_is_retried_once_then_counts_as_refusal(self):
        r, socks = pq_with(FakeSocket(b"", exc=ConnectionResetError()), FakeSocket(b"", exc=ConnectionResetError()))
        self.assertIsNone(r)
        self.assertEqual(len(socks), 2)

    def test_reset_then_success_uses_the_retry(self):
        r, _ = pq_with(FakeSocket(b"", exc=ConnectionResetError()), pq_fixture("pq_hrr"))
        self.assertEqual(r, {"group": "X25519MLKEM768"})

    def test_connect_failures_are_errors(self):
        self.assertEqual(pq_with(ConnectionRefusedError())[0], {"error": "network"})
        self.assertEqual(pq_with(socket.gaierror())[0], {"error": "network"})
        self.assertEqual(pq_with(TimeoutError())[0], {"error": "timeout"})
        self.assertEqual(pq_with(FakeSocket(b"", exc=TimeoutError()))[0], {"error": "timeout"})

    def test_server_hello_with_classical_group_is_not_pq(self):
        # Swap the HRR's selected group (last two bytes) for x25519.
        msg = probe.first_message(pq_fixture("pq_hrr"))[1]
        self.assertEqual(probe.pq_group(msg), "X25519MLKEM768")
        self.assertIsNone(probe.pq_group(msg[:-2] + b"\x00\x1d"))
        self.assertIsNone(probe.pq_group(msg[:20]))  # truncated: no crash

    def test_client_hello_offers_only_pq_groups_and_no_key_shares(self):
        hello = probe.client_hello("example.test")
        self.assertEqual(hello[:3], b"\x16\x03\x01")
        self.assertEqual(int.from_bytes(hello[3:5], "big"), len(hello) - 5)
        self.assertIn(b"example.test", hello)
        groups = probe._vec(2, probe._u16s(probe.PQ_GROUPS))
        self.assertIn(b"\x00\x0a" + probe._vec(2, groups), hello)   # supported_groups
        self.assertIn(b"\x00\x33\x00\x02\x00\x00", hello)          # key_share, empty list
        self.assertNotIn(b"127.0.0.1", probe.client_hello("127.0.0.1"))  # no SNI for an IP


def pq_pems(name):
    return probe.PEM_RE.findall((FIXTURES / f"{name}.pem").read_text())


def s_client_output(pems):
    """Minimal s_client-style stdout around a served chain: what handshake() reads."""
    return ("CONNECTED(00000003)\n---\nCertificate chain\n" + "\n".join(pems)
            + "\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")


def handshake_serving(pems):
    def run(cmd, *args, **kw):
        if cmd[:2] != ["openssl", "s_client"]:
            return real_run(cmd, *args, **kw)
        return subprocess.CompletedProcess(cmd, 0, s_client_output(pems), "")
    with mock.patch.object(probe.subprocess, "run", run):
        return probe.handshake("example.test", probe.PROBES["pqcert"])


class PQCertificates(unittest.TestCase):
    def test_pq_sig_name(self):
        for alg in ("ML-DSA-65", "id-ml-dsa-65", "mldsa65", "2.16.840.1.101.3.4.3.18"):
            self.assertEqual(probe.pq_sig_name(alg), "ML-DSA-65", alg)
        self.assertEqual(probe.pq_sig_name("SLH-DSA-SHA2-128s"), "SLH-DSA")
        self.assertEqual(probe.pq_sig_name("2.16.840.1.101.3.4.3.20"), "SLH-DSA")
        for alg in ("rsaEncryption", "id-ecPublicKey", "ecdsa-with-SHA256", "ED25519", None):
            self.assertIsNone(probe.pq_sig_name(alg), alg)

    def test_describe_mldsa_cert(self):
        leaf, ca = pq_pems("mldsa_chain")
        c = probe.describe_cert(leaf)
        self.assertEqual((c["key"], c["sig"]), ("ML-DSA-65", "ML-DSA-87"))
        self.assertEqual(c["subject"], "pq.example.test")
        self.assertEqual(c["issuer"], "Fixture ML-DSA CA")
        self.assertRegex(c["notBefore"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(probe.describe_cert(ca)["key"], "ML-DSA-87")

    def test_fully_pq_chain(self):
        r = handshake_serving(pq_pems("mldsa_chain"))
        self.assertEqual(r["key"], "ML-DSA-65")
        self.assertTrue(r["pqChain"])
        self.assertFalse(r["rsaInChain"])
        self.assertEqual(r["chain"][0], "pq.example.test [ML-DSA-65, ML-DSA-87]")

    def test_pq_leaf_under_ec_ca_is_not_a_pq_chain(self):
        r = handshake_serving(pq_pems("mldsa_ec_ca"))
        self.assertEqual(r["key"], "ML-DSA-44")
        self.assertFalse(r["pqChain"])

    def test_classical_chain_is_not_pq(self):
        r, _ = handshake_with("ok_ec_chain")
        self.assertFalse(r["pqChain"])


def cert_probe(key, rsa_in_chain=False, pq_chain=False, bits=256):
    return {"key": key, "bits": bits, "rsaInChain": rsa_in_chain, "pqChain": pq_chain, "spki": None}


def fake_probes(**over):
    """probe.probe() with handshakes replaced: an EC-only, RSA-free site unless overridden."""
    ec = cert_probe("EC")
    res = {"default": ec, "rsa": None, "ecdsa": ec, "rsakex": None, "pqcert": None, **over}
    calls = []

    def hs(host, args, retry=True):
        name = next(k for k, v in probe.PROBES.items() if v is args)
        calls.append(name)
        return res[name]
    return hs, calls


class Status(unittest.TestCase):
    def run_probe(self, version=(3, 5), **over):
        hs, calls = fake_probes(**over)
        with mock.patch.object(probe, "handshake", hs), mock.patch.object(probe, "openssl_version", lambda: version), \
                mock.patch.object(probe, "pq_handshake", lambda h: {"group": "X25519MLKEM768"}):
            return probe.probe("example.test"), calls

    def test_rsa_free(self):
        self.assertEqual(self.run_probe()[0]["status"], "clean")

    def test_pq_only_site_is_rsa_free(self):
        ml = cert_probe("ML-DSA-65", pq_chain=True, bits=None)
        self.assertEqual(self.run_probe(default=ml, ecdsa=None, pqcert=ml)[0]["status"], "clean")

    def test_pqcert_refusal_or_error_does_not_make_unreachable(self):
        self.assertEqual(self.run_probe(pqcert={"error": "network"})[0]["status"], "clean")

    def test_rsa_cert_only_for_static_rsa_still_counts(self):
        # Netflix: refuses the ECDHE-RSA client, but serves RSA-2048 for static RSA key exchange.
        r, _ = self.run_probe(rsakex=cert_probe("RSA", rsa_in_chain=True, bits=2048))
        self.assertEqual(r["status"], "rsa2048")
        r, _ = self.run_probe(rsakex=cert_probe("RSA", rsa_in_chain=True, bits=4096))
        self.assertEqual(r["status"], "rsa-large")

    def test_smallest_rsa_key_decides(self):
        r, _ = self.run_probe(rsa=cert_probe("RSA", True, bits=4096), rsakex=cert_probe("RSA", True, bits=2048))
        self.assertEqual(r["status"], "rsa2048")

    def test_static_rsa_error_is_ignored_for_status(self):
        self.assertEqual(self.run_probe(rsakex={"error": "timeout"})[0]["status"], "clean")

    def test_old_openssl_skips_pqcert(self):
        r, calls = self.run_probe(version=(3, 0))
        self.assertEqual(r["pqcert"], {"error": "openssl < 3.5"})
        self.assertNotIn("pqcert", calls)
        self.assertEqual(r["status"], "clean")


class Summary(unittest.TestCase):
    def result(self, pq=None, pqcert=None):
        none = None
        return {"status": "clean", "default": none, "rsa": none, "ecdsa": none, "rsakex": none, "pq": pq,
                "pqcert": pqcert}

    def test_pq_kex(self):
        self.assertEqual(probe.summary(self.result({"group": "X25519MLKEM768"}))["pqKex"], "X25519MLKEM768")
        self.assertIs(probe.summary(self.result(None))["pqKex"], False)
        self.assertIsNone(probe.summary(self.result({"error": "timeout"}))["pqKex"])

    def test_pq_cert(self):
        s = lambda p: probe.summary(self.result(pqcert=p))["pqCert"]
        self.assertEqual(s(cert_probe("ML-DSA-65", pq_chain=True)), "ML-DSA-65")
        self.assertIs(s(cert_probe("ML-DSA-44", pq_chain=False)), False)  # classical CA in the chain
        self.assertIs(s(None), False)
        self.assertIsNone(s({"error": "openssl < 3.5"}))


class History(unittest.TestCase):
    """main(): what lands in history.json."""

    def run_main(self, data, result):
        return self.run_main_entry(data, result)["history"]

    def result(self, pqcert=None, rsakex=None, status="clean"):
        ec = {**cert_probe("EC"), "chain": [], "notBefore": None}
        return {"status": status, "default": ec, "rsa": None, "ecdsa": ec, "rsakex": rsakex,
                "pq": {"group": "X25519MLKEM768"}, "pqcert": pqcert}

    def run_main_entry(self, data, result):
        """Run main() on one host with history `data` and probe result `result`; returns its entry."""
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "hosts.txt").write_text("example.test\n")
            (d / "history.json").write_text(json.dumps(data))
            with mock.patch.object(probe, "HOSTS_FILE", d / "hosts.txt"), \
                    mock.patch.object(probe, "DATA_FILE", d / "history.json"), \
                    mock.patch.object(probe, "probe", lambda h: result), \
                    mock.patch.object(sys, "argv", ["probe.py"]), mock.patch("builtins.print"):
                probe.main()
            return json.loads((d / "history.json").read_text())["hosts"]["example.test"]

    def static_rsa_cert(self):
        return {**cert_probe("RSA", rsa_in_chain=True, bits=2048), "chain": [], "notBefore": "2026-11-01",
                "spki": "ab" * 32}

    def test_static_rsa_only_site_history_is_corrected_not_changed(self):
        # Recorded as RSA-free before static-RSA certs counted; now seen as RSA-2048.
        prev = self.prev(rsaKex=True)
        prev["hosts"]["example.test"]["history"].insert(0, {"since": "2026-11-29T00:00Z",
                                                            "summary": {**prev["hosts"]["example.test"]["history"][0]["summary"], "pqKex": None}})
        e = self.run_main_entry(prev, self.result(rsakex=self.static_rsa_cert(), status="rsa2048"))
        self.assertEqual([h["summary"]["status"] for h in e["history"]], ["rsa2048", "rsa2048"])  # no new entry
        self.assertEqual(e["rsaKeys"][0]["spki"], "ab" * 32)  # its RSA key is tracked too

    def test_static_rsa_error_keeps_rsa_status(self):
        h = self.run_main(self.prev(status="rsa2048", rsaKex=True), self.result(rsakex={"error": "timeout"}))
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["summary"]["status"], "rsa2048")

    def test_sites_that_refuse_static_rsa_stay_rsa_free(self):
        h = self.run_main(self.prev(), self.result())
        self.assertEqual([x["summary"]["status"] for x in h], ["clean"])

    def prev(self, **extra):
        s = {"status": "clean", "default": "EC-256", "rsa": None, "ecdsa": "EC-256", "rsaKex": False,
             "pqKex": "X25519MLKEM768", **extra}
        return {"hosts": {"example.test": {"history": [{"since": "2026-12-01T00:00Z", "summary": s}]}}}

    def test_no_pq_cert_adds_nothing(self):
        # pqCert stays out of the summary while False, so existing history doesn't sprout a change.
        self.assertEqual(len(self.run_main(self.prev(), self.result(None))), 1)

    def test_pq_cert_appearing_is_a_change(self):
        h = self.run_main(self.prev(), self.result({**cert_probe("ML-DSA-65", pq_chain=True), "chain": []}))
        self.assertEqual(len(h), 2)
        self.assertEqual(h[-1]["summary"]["pqCert"], "ML-DSA-65")

    def test_pq_cert_probe_error_keeps_previous(self):
        h = self.run_main(self.prev(pqCert="ML-DSA-65"), self.result({"error": "timeout"}))
        self.assertEqual(len(h), 1)


@unittest.skipUnless(probe.openssl_version() >= (3, 5), "needs OpenSSL 3.5+ for ML-DSA in TLS")
class PQCertHandshake(unittest.TestCase):
    """A real ML-DSA handshake against openssl s_server (runs in CI on ubuntu-latest)."""

    def serve(self, d, keyspec):
        run = lambda *c: real_run(c, capture_output=True, text=True, check=True)
        run("openssl", "req", "-x509", "-newkey", keyspec, "-nodes", "-keyout", d / "k.pem",
            "-out", d / "c.pem", "-days", "30", "-subj", "/CN=localhost")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-quiet",
                                "-cert", d / "c.pem", "-key", d / "k.pem"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            srv.terminate()
            srv.wait(timeout=5)  # reap it, or Python warns the subprocess "is still running"
        self.addCleanup(stop)
        time.sleep(1)
        return f"localhost:{port}"

    def test_mldsa_server(self):
        with tempfile.TemporaryDirectory() as d:
            r = probe.handshake(self.serve(Path(d), "ML-DSA-65"), probe.PROBES["pqcert"])
        self.assertEqual(r["key"], "ML-DSA-65")
        self.assertTrue(r["pqChain"])
        self.assertEqual(r["protocol"], "TLSv1.3")

    def test_classical_server_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(probe.handshake(self.serve(Path(d), "rsa:2048"), probe.PROBES["pqcert"]))


class Helpers(unittest.TestCase):
    def test_iso_date_handles_padded_day(self):
        self.assertEqual(probe.iso_date("Oct  3 00:00:00 2026 GMT"), "2026-10-03")

    def test_cn(self):
        self.assertEqual(probe.cn("C = US, O = Let's Encrypt, CN = R11"), "R11")
        self.assertEqual(probe.cn("/C=US/O=DigiCert Inc/CN=DigiCert Global G2"), "DigiCert Global G2")
        self.assertEqual(probe.cn("O = No Common Name"), "O = No Common Name")


if __name__ == "__main__":
    unittest.main()

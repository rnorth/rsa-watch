"""Check probe.py's reading of openssl output against captured fixtures.

`openssl s_client` is replaced by the fixtures in tests/fixtures/ (regenerate with
tests/make_fixtures.py); `openssl x509` still runs for real, so describe_cert() is
tested against the installed openssl's -text output.

Run with: python3 -m unittest discover tests
"""
import hashlib
import re
import subprocess
import sys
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


class Helpers(unittest.TestCase):
    def test_iso_date_handles_padded_day(self):
        self.assertEqual(probe.iso_date("Oct  3 00:00:00 2026 GMT"), "2026-10-03")

    def test_cn(self):
        self.assertEqual(probe.cn("C = US, O = Let's Encrypt, CN = R11"), "R11")
        self.assertEqual(probe.cn("/C=US/O=DigiCert Inc/CN=DigiCert Global G2"), "DigiCert Global G2")
        self.assertEqual(probe.cn("O = No Common Name"), "O = No Common Name")


if __name__ == "__main__":
    unittest.main()

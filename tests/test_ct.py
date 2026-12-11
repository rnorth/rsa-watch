"""Check how ct.py reads crt.sh JSON and infers key types from issuer names.

Run with: python3 -m unittest discover tests
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ct  # noqa: E402


def row(serial, names, issuer, nb="2024-01-01T00:00:00", na="2024-03-31T23:59:59", ca=1, common=None):
    return {"issuer_ca_id": ca, "issuer_name": issuer, "common_name": common or names.split("\n")[0],
            "name_value": names, "serial_number": serial, "not_before": nb, "not_after": na}


class InferKey(unittest.TestCase):
    def test_known_issuers(self):
        cases = {
            "R3": "RSA", "R11": "RSA", "E5": "EC", "Let's Encrypt Authority X3": "RSA",
            "WE1": "EC", "WR2": "RSA", "GTS CA 1C3": "RSA", "GTS CA 1P5": "RSA",
            "Sectigo ECC Domain Validation Secure Server CA": "EC",
            "Sectigo RSA Domain Validation Secure Server CA": "RSA",
            "DigiCert Global G3 TLS ECC SHA384 2020 CA1": "EC",
            "DigiCert TLS Hybrid ECC SHA384 2020 CA1": "EC",
            "DigiCert TLS RSA SHA256 2020 CA1": "RSA",
            "Amazon RSA 2048 M02": "RSA", "Amazon ECDSA 256 M02": "EC",
            "Cloudflare Inc ECC CA-3": "EC",
        }
        for issuer, key in cases.items():
            with self.subTest(issuer):
                self.assertEqual(ct.infer_key(issuer), key)

    def test_unknown_issuers(self):
        for issuer in (None, "", "GlobalSign Atlas R3 DV TLS CA 2024 Q1", "Entrust Certification Authority - L1K"):
            with self.subTest(issuer):
                self.assertIsNone(ct.infer_key(issuer))


class Covers(unittest.TestCase):
    def test_exact_and_wildcard(self):
        self.assertTrue(ct.covers("example.com", "example.com"))
        self.assertTrue(ct.covers("Example.com", "EXAMPLE.COM."))
        self.assertTrue(ct.covers("www.example.com", "*.example.com"))
        self.assertFalse(ct.covers("example.com", "*.example.com"))       # wildcards don't cover the apex
        self.assertFalse(ct.covers("a.b.example.com", "*.example.com"))   # ...or more than one label
        self.assertFalse(ct.covers("example.com", "api.example.com"))


class Issuances(unittest.TestCase):
    def test_filters_dedupes_and_sorts(self):
        rows = [
            row("02", "example.com\nwww.example.com", "C=US, O=Let's Encrypt, CN=E5", nb="2024-06-01T00:00:00",
                na="2024-08-30T00:00:00"),
            row("01", "*.example.com\nexample.com", "C=US, O=Let's Encrypt, CN=R3"),
            row("01", "*.example.com\nexample.com", "C=US, O=Let's Encrypt, CN=R3"),  # cert + precert
            row("03", "api.example.com", "C=US, O=Let's Encrypt, CN=R3"),             # crt.sh matched loosely
            row("04", "*.example.com", "C=US, O=Example, CN=Mystery CA", nb="2025-01-01T00:00:00"),
        ]
        self.assertEqual(ct.issuances(rows, "example.com"), [
            {"notBefore": "2024-01-01", "notAfter": "2024-03-31", "issuer": "R3", "key": "RSA"},
            {"notBefore": "2024-06-01", "notAfter": "2024-08-30", "issuer": "E5", "key": "EC"},
        ])
        self.assertEqual([i["issuer"] for i in ct.issuances(rows, "www.example.com")], ["R3", "E5", "Mystery CA"])

    def test_same_serial_from_different_cas_is_two_certs(self):
        rows = [row("01", "example.com", "CN=R3", ca=1), row("01", "example.com", "CN=E5", ca=2)]
        self.assertEqual(len(ct.issuances(rows, "example.com")), 2)

    def test_summary(self):
        certs = ct.issuances([
            row("1", "example.com", "CN=R3", nb="2023-01-01T00:00:00"),
            row("2", "example.com", "CN=R10", nb="2024-01-01T00:00:00"),
            row("3", "example.com", "CN=E5", nb="2024-06-01T00:00:00"),
            row("4", "example.com", "CN=Mystery CA", nb="2025-01-01T00:00:00"),
        ], "example.com")
        self.assertEqual(ct.summary(certs), {
            "RSA": {"count": 2, "first": "2023-01-01", "last": "2024-01-01"},
            "EC": {"count": 1, "first": "2024-06-01", "last": "2024-06-01"},
            "unknown": {"count": 1, "first": "2025-01-01", "last": "2025-01-01"},
        })


if __name__ == "__main__":
    unittest.main()

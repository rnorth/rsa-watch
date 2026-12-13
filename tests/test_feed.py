"""Check feed.py's status labels and change detection.

Run with: python3 -m unittest discover tests
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import feed  # noqa: E402


def sm(status="clean", default="EC-256", **extra):
    return {"status": status, "default": default, "rsa": None, "ecdsa": "EC-256", "rsaKex": False, **extra}


class Shown(unittest.TestCase):
    def test_rsa_free_splits_by_pq(self):
        self.assertEqual(feed.shown(sm()), "clean")
        self.assertEqual(feed.shown(sm(pqKex=False)), "clean")
        self.assertEqual(feed.shown(sm(pqKex="X25519MLKEM768")), "pq-ready")
        self.assertEqual(feed.shown(sm(pqKex="X25519MLKEM768", pqCert="ML-DSA-65")), "quantum-safe")

    def test_pq_cert_without_pq_kex_is_just_rsa_free(self):
        self.assertEqual(feed.shown(sm(pqKex=False, pqCert="ML-DSA-65")), "clean")

    def test_pq_does_not_lift_sites_with_rsa(self):
        self.assertEqual(feed.shown(sm("rsa2048", "EC-256", pqKex="X25519MLKEM768")), "rsa2048")
        self.assertEqual(feed.shown(sm("no-rsa-leaf", pqKex="X25519MLKEM768")), "no-rsa-leaf")
        self.assertEqual(feed.shown(sm("rsa2048", "RSA-2048*")), "rsa2048-all")


def data(*summaries):
    return {"hosts": {"example.test": {"history": [
        {"since": f"2026-12-0{i + 1}T00:00Z", "summary": s} for i, s in enumerate(summaries)]}}}


class Changes(unittest.TestCase):
    def test_gaining_pq_kex_when_rsa_free_is_one_status_entry(self):
        c = feed.changes(data(sm(pqKex=False), sm(pqKex="X25519MLKEM768")))
        self.assertEqual([x["title"] for x in c], ["RSA-free → PQ-ready"])

    def test_gaining_pq_kex_elsewhere_is_a_pq_entry(self):
        c = feed.changes(data(sm("rsa2048", pqKex=False), sm("rsa2048", pqKex="X25519MLKEM768")))
        self.assertEqual([x["kind"] for x in c], ["pq"])

    def test_first_pq_observation_is_not_a_change(self):
        self.assertEqual(feed.changes(data(sm("rsa2048"), sm("rsa2048", pqKex="X25519MLKEM768"))), [])

    def test_quantum_safe(self):
        c = feed.changes(data(sm(pqKex="X25519MLKEM768"), sm(pqKex="X25519MLKEM768", pqCert="ML-DSA-65")))
        self.assertEqual([x["title"] for x in c], ["PQ-ready → Quantum safe"])


if __name__ == "__main__":
    unittest.main()

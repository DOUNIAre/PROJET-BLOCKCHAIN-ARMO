"""Tests for the teammates' from-scratch Ed25519 (RFC 8032 vectors + cross-check with the library)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crypto_interface as ci
from crypto import eddsa_scratch as ed


class TestRFC8032(unittest.TestCase):
    def test_vectors(self):
        for v in ed.VECTEURS_RFC8032:
            a, pk, prefix = ed.generate_keypair(bytes.fromhex(v["seed"]))
            msg = bytes.fromhex(v["msg"])
            sig = ed.sign(a, pk, prefix, msg)
            self.assertEqual(pk.hex(), v["pk"], v["nom"])
            self.assertEqual(sig.hex(), v["sig"], v["nom"])
            self.assertTrue(ed.verify(pk, msg, bytes.fromhex(v["sig"])), v["nom"])


class TestScratchVsLibrary(unittest.TestCase):
    def tearDown(self):
        ci.set_eddsa_backend("scratch")

    def test_same_keys_same_signatures_and_cross_verify(self):
        for i in range(3):
            seed = os.urandom(32).hex()
            msg = b"cross check %d" % i
            ci.set_eddsa_backend("scratch")
            _a, pub_s, _p = ed.generate_keypair(bytes.fromhex(seed))
            sig_s = ci.sign(ci.EDDSA, seed, msg)
            ci.set_eddsa_backend("library")
            sig_l = ci.sign(ci.EDDSA, seed, msg)
            self.assertEqual(sig_s, sig_l)                         # EdDSA is deterministic
            self.assertTrue(ci.verify(ci.EDDSA, pub_s.hex(), msg, sig_s))   # library verifies ours
            ci.set_eddsa_backend("scratch")
            self.assertTrue(ci.verify(ci.EDDSA, pub_s.hex(), msg, sig_l))   # ours verifies library's


if __name__ == "__main__":
    unittest.main()

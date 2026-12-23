"""Tests for the teammates' from-scratch ECDSA (secp256k1): correctness, RFC 6979, low-s, cross-checks."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import crypto_interface as ci
from crypto import ecdsa_scratch as sc

N = sc.N


def reference_rfc6979(priv_hex: str, msg: bytes) -> str:
    """Deterministic (RFC 6979) ECDSA signature from the reference library, low-s normalised."""
    sk = ec.derive_private_key(int(priv_hex, 16), ec.SECP256K1())
    r, s = decode_dss_signature(sk.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    if s > N // 2:
        s = N - s
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


class TestScratchECDSA(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        priv, pub = sc.generate_keypair("ecdsa")
        sig = sc.sign("ecdsa", priv, b"msg")
        self.assertTrue(sc.verify("ecdsa", pub, b"msg", sig))
        self.assertFalse(sc.verify("ecdsa", pub, b"msG", sig))

    def test_rfc6979_matches_reference(self):
        """The nonce must be RFC 6979 (HMAC-SHA256): same signature as the reference library."""
        for _ in range(3):
            priv = (int.from_bytes(os.urandom(32), "big") % (N - 1) + 1).to_bytes(32, "big").hex()
            msg = os.urandom(24)
            self.assertEqual(sc.sign("ecdsa", priv, msg), reference_rfc6979(priv, msg))

    def test_known_vector_private_key_1(self):
        """Widely published secp256k1 vector: d = 1, message 'Satoshi Nakamoto' (r value)."""
        sig = sc.sign("ecdsa", (1).to_bytes(32, "big").hex(), b"Satoshi Nakamoto")
        self.assertEqual(sig[:64],
                         "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8")

    def test_deterministic(self):
        priv, _ = sc.generate_keypair("ecdsa")
        self.assertEqual(sc.sign("ecdsa", priv, b"a"), sc.sign("ecdsa", priv, b"a"))

    def test_low_s_enforced(self):
        priv, pub = sc.generate_keypair("ecdsa")
        sig = bytes.fromhex(sc.sign("ecdsa", priv, b"m"))
        s = int.from_bytes(sig[32:], "big")
        self.assertLessEqual(s, N // 2)
        high = (sig[:32] + (N - s).to_bytes(32, "big")).hex()
        self.assertFalse(sc.verify("ecdsa", pub, b"m", high))


class TestInterfaceBackends(unittest.TestCase):
    def tearDown(self):
        ci.set_ecdsa_backend("scratch")

    def test_keys_and_signatures_interoperate(self):
        for signer in ("scratch", "library"):
            for verifier in ("scratch", "library"):
                ci.set_ecdsa_backend("scratch")
                priv, pub = ci.generate_keypair(ci.ECDSA)
                ci.set_ecdsa_backend(signer)
                sig = ci.sign(ci.ECDSA, priv, b"x")
                ci.set_ecdsa_backend(verifier)
                self.assertTrue(ci.verify(ci.ECDSA, pub, b"x", sig), (signer, verifier))
                self.assertFalse(ci.verify(ci.ECDSA, pub, b"y", sig), (signer, verifier))

    def test_public_key_is_33_bytes_compressed(self):
        _, pub = ci.generate_keypair(ci.ECDSA)
        self.assertEqual(len(bytes.fromhex(pub)), 33)
        self.assertIn(pub[:2], ("02", "03"))

    def test_library_key_verifies_with_scratch(self):
        ci.set_ecdsa_backend("library")
        priv, pub = ci.generate_keypair(ci.ECDSA)
        sig = ci.sign(ci.ECDSA, priv, b"z")
        ci.set_ecdsa_backend("scratch")
        self.assertTrue(ci.verify(ci.ECDSA, pub, b"z", sig))


if __name__ == "__main__":
    unittest.main()

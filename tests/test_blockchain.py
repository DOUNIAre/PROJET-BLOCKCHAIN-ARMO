"""Run from the project root:   python -m unittest discover -s tests -v"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import crypto_interface as ci
from blockchain import Blockchain, ValidationError, BLOCK_REWARD
from merkle import merkle_root
from wallet import Wallet


def make_chain():
    a, b = Wallet(ci.ECDSA, "A"), Wallet(ci.EDDSA, "B")
    m = Wallet(ci.EDDSA, "M")
    bc = Blockchain(difficulty=2, genesis_balances={a.public_key: 100, b.public_key: 100})
    return bc, a, b, m


class TestSignatures(unittest.TestCase):
    def test_roundtrip_both_schemes(self):
        for s in ci.SCHEMES:
            priv, pub = ci.generate_keypair(s)
            sig = ci.sign(s, priv, b"hello")
            self.assertTrue(ci.verify(s, pub, b"hello", sig))
            self.assertFalse(ci.verify(s, pub, b"hellO", sig))

    def test_ecdsa_high_s_rejected(self):
        priv, pub = ci.generate_keypair(ci.ECDSA)
        sig = bytes.fromhex(ci.sign(ci.ECDSA, priv, b"msg"))
        r, s = sig[:32], int.from_bytes(sig[32:], "big")
        malleated = (r + (ci.SECP256K1_N - s).to_bytes(32, "big")).hex()
        self.assertFalse(ci.verify(ci.ECDSA, pub, b"msg", malleated))

    def test_garbage_signature(self):
        _, pub = ci.generate_keypair(ci.EDDSA)
        self.assertFalse(ci.verify(ci.EDDSA, pub, b"x", "zz"))
        self.assertFalse(ci.verify(ci.EDDSA, pub, b"x", "00" * 64))


class TestMerkle(unittest.TestCase):
    def test_deterministic_and_sensitive(self):
        h = ["aa" * 32, "bb" * 32, "cc" * 32]
        self.assertEqual(merkle_root(h), merkle_root(list(h)))
        self.assertNotEqual(merkle_root(h), merkle_root(["aa" * 32, "bb" * 32, "dd" * 32]))


class TestBlockchain(unittest.TestCase):
    def test_valid_mixed_block(self):
        bc, a, b, m = make_chain()
        bc.add_transaction(a.create_transaction(b.public_key, 10, 0))   # ECDSA
        bc.add_transaction(b.create_transaction(a.public_key, 5, 0))    # EdDSA
        bc.mine_block(m.public_key)
        self.assertEqual(bc.validate_chain(), (True, "ok"))
        self.assertEqual(bc.balance_of(a.public_key), 95)
        self.assertEqual(bc.balance_of(b.public_key), 105)
        self.assertEqual(bc.balance_of(m.public_key), BLOCK_REWARD)

    def test_tampered_amount_detected(self):
        bc, a, b, m = make_chain()
        bc.add_transaction(a.create_transaction(b.public_key, 10, 0))
        bc.mine_block(m.public_key)
        evil = copy.deepcopy(bc.chain)
        evil[1].transactions[1].amount = 99
        self.assertFalse(bc.validate_chain(evil)[0])

    def test_broken_link_detected(self):
        """Rewrite block 1 (and re-mine it): block 2 no longer points to it."""
        bc, a, b, m = make_chain()
        bc.mine_block(m.public_key)
        bc.mine_block(m.public_key)
        evil = copy.deepcopy(bc.chain)
        evil[1].timestamp += 1
        evil[1].nonce = 0
        evil[1].mine()
        ok, msg = bc.validate_chain(evil)
        self.assertFalse(ok)
        self.assertIn("prev_hash", msg)

    def test_invalid_pow_detected(self):
        bc, a, b, m = make_chain()
        bc.mine_block(m.public_key)
        evil = copy.deepcopy(bc.chain)
        evil[1].nonce += 1
        evil[1].hash = evil[1].compute_hash()
        ok, msg = bc.validate_chain(evil)
        self.assertFalse(ok)

    def test_forged_signature_rejected(self):
        bc, a, b, m = make_chain()
        tx = a.create_transaction(b.public_key, 5, 0)
        tx.amount = 50
        with self.assertRaises(ValidationError):
            bc.add_transaction(tx)

    def test_wrong_scheme_field_rejected(self):
        bc, a, b, m = make_chain()
        tx = a.create_transaction(b.public_key, 5, 0)
        tx.scheme = ci.EDDSA
        with self.assertRaises(ValidationError):
            bc.add_transaction(tx)

    def test_replay_rejected_in_mempool_and_after_mining(self):
        bc, a, b, m = make_chain()
        tx = a.create_transaction(b.public_key, 5, 0)
        bc.add_transaction(tx)
        with self.assertRaises(ValidationError):      # replay while pending
            bc.add_transaction(tx)
        bc.mine_block(m.public_key)
        with self.assertRaises(ValidationError):      # replay after confirmation
            bc.add_transaction(tx)

    def test_replay_inside_block_detected(self):
        bc, a, b, m = make_chain()
        tx = a.create_transaction(b.public_key, 5, 0)
        bc.add_transaction(tx)
        bc.mine_block(m.public_key)
        evil = copy.deepcopy(bc.chain)
        evil[1].transactions.append(copy.deepcopy(tx))     # same tx twice
        evil[1].merkle_root = evil[1].compute_merkle_root()
        evil[1].mine()
        self.assertFalse(bc.validate_chain(evil)[0])

    def test_overspend_rejected(self):
        bc, a, b, m = make_chain()
        with self.assertRaises(ValidationError):
            bc.add_transaction(a.create_transaction(b.public_key, 101, 0))

    def test_wrong_nonce_rejected(self):
        bc, a, b, m = make_chain()
        with self.assertRaises(ValidationError):
            bc.add_transaction(a.create_transaction(b.public_key, 1, 5))

    def test_chained_pending_transactions(self):
        bc, a, b, m = make_chain()
        bc.add_transaction(a.create_transaction(b.public_key, 60, 0))
        with self.assertRaises(ValidationError):           # 60 + 60 > 100
            bc.add_transaction(a.create_transaction(b.public_key, 60, 1))
        bc.add_transaction(a.create_transaction(b.public_key, 40, 1))
        bc.mine_block(m.public_key)
        self.assertEqual(bc.balance_of(a.public_key), 0)

    def test_fake_coinbase_rejected(self):
        bc, a, b, m = make_chain()
        bc.mine_block(m.public_key)
        evil = copy.deepcopy(bc.chain)
        evil[1].transactions[0].amount = 1_000_000
        evil[1].merkle_root = evil[1].compute_merkle_root()
        evil[1].mine()
        self.assertFalse(bc.validate_chain(evil)[0])


if __name__ == "__main__":
    unittest.main()

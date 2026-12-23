"""
block.py
--------
Block = header (index, timestamp, prev_hash, merkle_root, difficulty, nonce)
        + list of transactions.
The block hash covers ONLY the header; the Merkle root commits to the txs.
"""

import hashlib
import json
import time

from merkle import merkle_root
from transaction import Transaction


class Block:
    def __init__(self, index, prev_hash, transactions, difficulty,
                 timestamp=None, nonce=0):
        self.index = index
        self.prev_hash = prev_hash
        self.transactions = transactions
        self.difficulty = difficulty           # number of leading hex zeros
        self.timestamp = time.time() if timestamp is None else timestamp
        self.nonce = nonce
        self.merkle_root = self.compute_merkle_root()
        self.hash = self.compute_hash()

    def compute_merkle_root(self) -> str:
        return merkle_root([tx.tx_hash() for tx in self.transactions])

    def header_bytes(self) -> bytes:
        header = {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "nonce": self.nonce,
        }
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()

    def compute_hash(self) -> str:
        return hashlib.sha256(self.header_bytes()).hexdigest()

    def meets_difficulty(self) -> bool:
        return self.hash.startswith("0" * self.difficulty)

    def mine(self) -> None:
        """Proof of work: increment nonce until hash has `difficulty` leading zeros."""
        while True:
            self.hash = self.compute_hash()
            if self.meets_difficulty():
                return
            self.nonce += 1

    # ---- (de)serialisation -------------------------------------------
    def to_dict(self) -> dict:
        return {
            "index": self.index, "prev_hash": self.prev_hash,
            "timestamp": self.timestamp, "difficulty": self.difficulty,
            "nonce": self.nonce, "merkle_root": self.merkle_root, "hash": self.hash,
            "transactions": [t.to_dict() for t in self.transactions],
        }

    @staticmethod
    def from_dict(d: dict) -> "Block":
        b = Block(d["index"], d["prev_hash"],
                  [Transaction.from_dict(t) for t in d["transactions"]],
                  d["difficulty"], d["timestamp"], d["nonce"])
        return b

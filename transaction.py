"""
transaction.py
--------------
A transaction: sender (public key), recipient, amount, nonce, scheme, signature.
"""

import hashlib
import json
import time
from dataclasses import dataclass, field

import crypto_interface as ci

COINBASE = "COINBASE"      # special "sender" for mining rewards (no signature)
NO_SCHEME = "NONE"


@dataclass
class Transaction:
    sender: str            # public key (hex)  -- or COINBASE
    recipient: str         # public key (hex)
    amount: int
    nonce: int             # ACCOUNT nonce: 0,1,2,... per sender (anti-replay)
    scheme: str            # "ECDSA" | "EDDSA" | "NONE" (coinbase)
    timestamp: float = field(default_factory=time.time)
    signature: str = ""    # hex

    # ---- canonical serialisation -------------------------------------
    def signing_payload(self) -> bytes:
        """Exact bytes that are signed. Everything EXCEPT the signature.
        Sorted keys + no spaces => same bytes on every machine."""
        data = {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "nonce": self.nonce,
            "scheme": self.scheme,
            "timestamp": self.timestamp,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()

    def tx_hash(self) -> str:
        """Hash of the full transaction (payload + signature) -> Merkle leaf."""
        return hashlib.sha256(self.signing_payload() + self.signature.encode()).hexdigest()

    # ---- sign / verify -----------------------------------------------
    def sign(self, private_key_hex: str) -> None:
        self.signature = ci.sign(self.scheme, private_key_hex, self.signing_payload())

    def verify_signature(self) -> bool:
        if self.sender == COINBASE:
            return self.scheme == NO_SCHEME and self.signature == ""
        if self.scheme not in ci.SCHEMES:
            return False
        return ci.verify(self.scheme, self.sender, self.signing_payload(), self.signature)

    # ---- (de)serialisation -------------------------------------------
    def to_dict(self) -> dict:
        return dict(self.__dict__)

    @staticmethod
    def from_dict(d: dict) -> "Transaction":
        return Transaction(**d)

    def short(self) -> str:
        s = self.sender if self.sender == COINBASE else self.sender[:8] + "…"
        return f"[{self.scheme}] {s} -> {self.recipient[:8]}… amount={self.amount} nonce={self.nonce}"


def make_coinbase(miner_pub: str, reward: int, height: int) -> Transaction:
    """Mining reward. `nonce` = block height so that every coinbase is unique."""
    return Transaction(COINBASE, miner_pub, reward, height, NO_SCHEME, timestamp=0.0)

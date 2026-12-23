"""
wallet.py
---------
Convenience class: holds a key pair and builds signed transactions.
"""

import crypto_interface as ci
from transaction import Transaction


class Wallet:
    def __init__(self, scheme: str, name: str = ""):
        self.scheme = scheme
        self.name = name or scheme
        self.private_key, self.public_key = ci.generate_keypair(scheme)

    def create_transaction(self, recipient: str, amount: int, nonce: int) -> Transaction:
        tx = Transaction(self.public_key, recipient, amount, nonce, self.scheme)
        tx.sign(self.private_key)
        return tx

    def __repr__(self):
        return f"Wallet({self.name}, {self.scheme}, {self.public_key[:10]}…)"

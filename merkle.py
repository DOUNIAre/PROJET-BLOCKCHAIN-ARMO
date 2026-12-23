"""
merkle.py
---------
Merkle tree root over a list of transaction hashes.
Rule for an odd number of nodes: duplicate the last one (Bitcoin style).
"""

import hashlib


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(tx_hashes: list) -> str:
    if not tx_hashes:
        return _h(b"")
    level = list(tx_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])          # duplicate last if odd
        level = [
            _h(bytes.fromhex(level[i]) + bytes.fromhex(level[i + 1]))
            for i in range(0, len(level), 2)
        ]
    return level[0]

"""
blockchain.py
-------------
The chain itself: mempool, mining, full validation.

Account model (like Ethereum, not UTXO):
    balances[pubkey] -> int
    nonces[pubkey]   -> next expected account nonce (0, 1, 2, ...)

A transaction is valid iff
    1. its signature verifies with the scheme named in the tx
    2. amount > 0
    3. tx.nonce == nonces[sender]           (anti-replay + ordering)
    4. balances[sender] >= amount
"""

import json
from copy import deepcopy

from block import Block
from transaction import Transaction, COINBASE, NO_SCHEME, make_coinbase

BLOCK_REWARD = 50
GENESIS_PREV_HASH = "0" * 64


class ValidationError(Exception):
    pass


def check_and_apply_tx(tx: Transaction, balances: dict, nonces: dict, check_sig: bool = True) -> None:
    """Validate ONE normal transaction against a state and apply it in place.
    (check_sig=False is only used for txs whose signature was ALREADY verified
    when they entered the mempool - signatures are slow, so we avoid re-checking.)"""
    if tx.sender == COINBASE:
        raise ValidationError("coinbase transaction not allowed here")
    if check_sig and not tx.verify_signature():
        raise ValidationError("invalid signature")
    if not isinstance(tx.amount, int) or tx.amount <= 0:
        raise ValidationError("amount must be a positive integer")
    expected = nonces.get(tx.sender, 0)
    if tx.nonce != expected:
        raise ValidationError(f"bad nonce (got {tx.nonce}, expected {expected}) - replay?")
    if balances.get(tx.sender, 0) < tx.amount:
        raise ValidationError("insufficient balance")
    balances[tx.sender] -= tx.amount
    balances[tx.recipient] = balances.get(tx.recipient, 0) + tx.amount
    nonces[tx.sender] = expected + 1


class Blockchain:
    def __init__(self, difficulty=3, genesis_balances=None, max_block_txs=1000):
        self.difficulty = difficulty
        self.max_block_txs = max_block_txs
        self.genesis_balances = dict(genesis_balances or {})
        self.mempool = []
        self.chain = [self._make_genesis()]
        self.balances = dict(self.genesis_balances)     # confirmed state
        self.nonces = {}
        self._pending_bal = dict(self.balances)         # confirmed + mempool (kept incrementally)
        self._pending_non = {}

    # ------------------------------------------------------------------
    def _make_genesis(self) -> Block:
        g = Block(0, GENESIS_PREV_HASH, [], difficulty=0, timestamp=0.0, nonce=0)
        return g

    @property
    def last_block(self) -> Block:
        return self.chain[-1]

    # ------------------------------------------------------------------
    # Mempool
    # ------------------------------------------------------------------
    def add_transaction(self, tx: Transaction) -> None:
        """Validate against (confirmed state + mempool) and put in the mempool.
        Raises ValidationError if rejected; the state is untouched in that case."""
        check_and_apply_tx(tx, self._pending_bal, self._pending_non)
        self.mempool.append(tx)

    # ------------------------------------------------------------------
    # Mining
    # ------------------------------------------------------------------
    def mine_block(self, miner_pub: str) -> Block:
        txs = self.mempool[: self.max_block_txs]
        height = self.last_block.index + 1
        block_txs = [make_coinbase(miner_pub, BLOCK_REWARD, height)] + txs
        block = Block(height, self.last_block.hash, block_txs, self.difficulty)
        block.mine()
        # update confirmed state (signatures were already checked in add_transaction)
        bal, non = dict(self.balances), dict(self.nonces)
        for t in txs:
            check_and_apply_tx(t, bal, non, check_sig=False)
        bal[miner_pub] = bal.get(miner_pub, 0) + BLOCK_REWARD
        self.balances, self.nonces = bal, non
        self.chain.append(block)
        self.mempool = self.mempool[len(txs):]
        # rebuild the pending state from the confirmed one + what is left in the mempool
        self._pending_bal, self._pending_non = dict(bal), dict(non)
        for t in self.mempool:
            check_and_apply_tx(t, self._pending_bal, self._pending_non, check_sig=False)
        return block

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    def validate_block(self, block: Block, prev: Block, balances: dict, nonces: dict) -> None:
        """Validate `block` on top of `prev`, applying it to (balances, nonces) in place."""
        if block.index != prev.index + 1:
            raise ValidationError(f"block {block.index}: wrong index")
        if block.prev_hash != prev.hash:
            raise ValidationError(f"block {block.index}: prev_hash does not match previous block")
        if block.merkle_root != block.compute_merkle_root():
            raise ValidationError(f"block {block.index}: Merkle root does not match transactions")
        if block.hash != block.compute_hash():
            raise ValidationError(f"block {block.index}: stored hash does not match header")
        if block.difficulty < self.difficulty or not block.meets_difficulty():
            raise ValidationError(f"block {block.index}: proof of work invalid")
        if not block.transactions:
            raise ValidationError(f"block {block.index}: empty block (no coinbase)")

        cb = block.transactions[0]
        if (cb.sender != COINBASE or cb.scheme != NO_SCHEME or cb.signature != ""
                or cb.amount != BLOCK_REWARD or cb.nonce != block.index):
            raise ValidationError(f"block {block.index}: bad coinbase transaction")
        balances[cb.recipient] = balances.get(cb.recipient, 0) + cb.amount

        for tx in block.transactions[1:]:
            try:
                check_and_apply_tx(tx, balances, nonces)
            except ValidationError as e:
                raise ValidationError(f"block {block.index}: {e}")

    def validate_chain(self, chain=None):
        """Full validation from genesis. Returns (True, 'ok') or (False, reason)."""
        chain = chain if chain is not None else self.chain
        genesis = self._make_genesis()
        if chain[0].hash != genesis.hash or chain[0].prev_hash != GENESIS_PREV_HASH:
            return False, "genesis block mismatch"
        balances, nonces = dict(self.genesis_balances), {}
        try:
            for i in range(1, len(chain)):
                self.validate_block(chain[i], chain[i - 1], balances, nonces)
        except ValidationError as e:
            return False, str(e)
        return True, "ok"

    # ------------------------------------------------------------------
    # Save / load (handy for the demo)
    # ------------------------------------------------------------------
    def to_json(self) -> str:
        return json.dumps([b.to_dict() for b in self.chain], indent=2)

    def balance_of(self, pub: str) -> int:
        return self.balances.get(pub, 0)

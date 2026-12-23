"""
benchmark.py  --  run:  python benchmark.py
Compares ECDSA vs EdDSA vs mixed: keygen / sign / verify time, sizes,
and block validation throughput (transactions per second).
"""

import time

import crypto_interface as ci
from blockchain import Blockchain
from wallet import Wallet

N = 300          # number of operations per measurement
N_SCRATCH = 20        # the from-scratch code is much slower
TX_PER_BLOCK = 50


def timeit(fn, n):
    t0 = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t0) / n * 1000      # ms per op


def primitives():
    print("\n--- Primitive timings (ms / operation) and sizes ---")
    print(f"{'scheme':16} {'keygen':>9} {'sign':>9} {'verify':>9} {'priv':>6} {'pub':>6} {'sig':>6}")
    msg = b"benchmark message" * 4
    configs = [("ECDSA (lib)", ci.ECDSA, "library", N),
               ("EdDSA (lib)", ci.EDDSA, "library", N),
               ("ECDSA (scratch)", ci.ECDSA, "scratch", N_SCRATCH),
               ("EdDSA (scratch)", ci.EDDSA, "scratch", N_SCRATCH)]
    for label, scheme, backend, n in configs:
        ci.set_eddsa_backend(backend)
        ci.set_ecdsa_backend(backend)
        kg = timeit(lambda: ci.generate_keypair(scheme), n)
        priv, pub = ci.generate_keypair(scheme)
        sg = timeit(lambda: ci.sign(scheme, priv, msg), n)
        sig = ci.sign(scheme, priv, msg)
        vf = timeit(lambda: ci.verify(scheme, pub, msg, sig), n)
        print(f"{label:16} {kg:9.4f} {sg:9.4f} {vf:9.4f} "
              f"{len(priv)//2:>5}B {len(pub)//2:>5}B {len(sig)//2:>5}B")
    ci.set_eddsa_backend("scratch")
    ci.set_ecdsa_backend("scratch")


def block_validation():
    print(f"\n--- Block validation throughput ({TX_PER_BLOCK} tx per block) ---")
    cases = (("ECDSA lib", [ci.ECDSA], "library"),
             ("EdDSA lib", [ci.EDDSA], "library"),
             ("Mixed lib", [ci.ECDSA, ci.EDDSA], "library"),
             ("ECDSA scratch", [ci.ECDSA], "scratch"),
             ("EdDSA scratch", [ci.EDDSA], "scratch"),
             ("Mixed scratch", [ci.ECDSA, ci.EDDSA], "scratch"))
    for label, schemes, backend in cases:
        ci.set_eddsa_backend(backend)
        ci.set_ecdsa_backend(backend)
        wallets = [Wallet(schemes[i % len(schemes)], f"w{i}") for i in range(10)]
        genesis = {w.public_key: 10_000 for w in wallets}
        bc = Blockchain(difficulty=1, genesis_balances=genesis, max_block_txs=TX_PER_BLOCK)
        nonce = {w.public_key: 0 for w in wallets}
        for i in range(TX_PER_BLOCK):
            w = wallets[i % len(wallets)]
            to = wallets[(i + 1) % len(wallets)]
            bc.add_transaction(w.create_transaction(to.public_key, 1, nonce[w.public_key]))
            nonce[w.public_key] += 1
        bc.mine_block(wallets[0].public_key)
        t0 = time.perf_counter()
        ok, _ = bc.validate_chain()
        dt = time.perf_counter() - t0
        print(f"{label:14} valid={ok}  {dt*1000:9.1f} ms  ->  {TX_PER_BLOCK/dt:8.0f} tx/s")
    ci.set_eddsa_backend("scratch")
    ci.set_ecdsa_backend("scratch")


if __name__ == "__main__":
    primitives()
    block_validation()

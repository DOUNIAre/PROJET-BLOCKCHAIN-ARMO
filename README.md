# Blockchain with ECDSA (secp256k1) and EdDSA (Ed25519) signed transactions
Module ARMO - M1 SSI

## Structure
| File | Role |
|---|---|
| `crypto_interface.py` | ONLY place with cryptography: `generate_keypair`, `sign`, `verify`. EdDSA backend = our from-scratch code (default) or the `cryptography` library |
| `crypto/eddsa_scratch.py` | Teammates' from-scratch Ed25519 (RFC 8032) |
| `crypto/ecdsa_scratch.py` | Teammates' from-scratch ECDSA secp256k1 (RFC 6979 nonce, low-s) |
| `transaction.py` | Transaction, canonical serialisation, signing, coinbase |
| `merkle.py` | Merkle root |
| `block.py` | Block header, hash, proof of work |
| `blockchain.py` | Mempool, mining, full chain validation, balances + account nonces |
| `wallet.py` | Key pair + helper to build signed transactions |
| `comparaison.py` | Teammate's interactive script: from-scratch Ed25519 vs `cryptography` (keys, signatures, cross-verification). Run `python comparaison.py` |
| `benchmark.py` | ECDSA vs EdDSA timings, sizes, block validation throughput |
| `tests/` | Unit tests |

## Run
```
pip install -r requirements.txt
python -m unittest discover -s tests -v
python benchmark.py
```

## Backends (from scratch vs reference library)
```python
import crypto_interface as ci
ci.set_eddsa_backend("scratch")   # our code (default)
ci.set_eddsa_backend("library")   # cryptography library (fast reference)
ci.set_ecdsa_backend("scratch")   # same for ECDSA
```
Or set the environment variables `EDDSA_BACKEND=library` / `ECDSA_BACKEND=library`.
ECDSA public keys are 33-byte compressed points in the blockchain; the from-scratch code
uses 64-byte x||y internally, `crypto_interface.py` converts at the boundary. Private key = 32-byte seed, so both backends
give the same keys and the same signatures (EdDSA is deterministic).

## Interface expected from the crypto layer
```
generate_keypair(scheme) -> (private_hex, public_hex)
sign(scheme, private_hex, message_bytes) -> signature_hex
verify(scheme, public_hex, message_bytes, signature_hex) -> bool
```
scheme is "ECDSA" or "EDDSA". ECDSA: compressed 33-byte public key, 64-byte r||s, low-s enforced.
EdDSA: 32-byte public key, 64-byte signature.

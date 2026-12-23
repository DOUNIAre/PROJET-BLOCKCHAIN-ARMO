"""
crypto_interface.py
-------------------
THE ONLY FILE THAT TOUCHES CRYPTOGRAPHY.

The blockchain code only calls the 4 functions below. For now they use the
`cryptography` library (reference implementation). When the teammates finish
their from-scratch ECDSA / EdDSA, they only have to replace the bodies of
these functions (or add a new backend) -- nothing else in the project changes.

Conventions (agree on these with the team!):
  * keys and signatures are exchanged as HEX strings
  * ECDSA  : secp256k1, SHA-256, private key = 32 bytes, public key = 33 bytes
             (compressed point), signature = r||s (64 bytes), "low-s" enforced
  * EdDSA  : Ed25519, private key = 32 bytes (seed), public key = 32 bytes,
             signature = 64 bytes
  * message is raw bytes
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.exceptions import InvalidSignature
from functools import lru_cache
import os

from crypto import eddsa_scratch as _ed      # teammates' from-scratch Ed25519
from crypto import ecdsa_scratch as _ec      # teammates' from-scratch ECDSA (secp256k1)

ECDSA = "ECDSA"
EDDSA = "EDDSA"
SCHEMES = (ECDSA, EDDSA)

# Which Ed25519 implementation is used:
#   "scratch" = our own from-scratch code (crypto/eddsa_scratch.py)   <- default
#   "library" = `cryptography` reference library
# Change with set_eddsa_backend(...) or the env var EDDSA_BACKEND.
_eddsa_backend = os.environ.get("EDDSA_BACKEND", "scratch")


def set_eddsa_backend(name: str) -> None:
    global _eddsa_backend
    if name not in ("scratch", "library"):
        raise ValueError("backend must be 'scratch' or 'library'")
    _eddsa_backend = name


def get_eddsa_backend() -> str:
    return _eddsa_backend


# ECDSA backend: same idea ("scratch" = crypto/ecdsa_scratch.py, "library" = cryptography)
_ecdsa_backend = os.environ.get("ECDSA_BACKEND", "scratch")


def set_ecdsa_backend(name: str) -> None:
    global _ecdsa_backend
    if name not in ("scratch", "library"):
        raise ValueError("backend must be 'scratch' or 'library'")
    _ecdsa_backend = name


def get_ecdsa_backend() -> str:
    return _ecdsa_backend


# --- public-key format conversion -------------------------------------
# Canonical ECDSA public key in the blockchain = 33-byte COMPRESSED point (02/03 || x).
# The teammates' ECDSA uses 64 bytes (x || y), so we convert at the boundary.
# This keeps keys identical whichever backend is used.
_P = _ec.P


def _compress(xy64: bytes) -> bytes:
    x, y = xy64[:32], int.from_bytes(xy64[32:], "big")
    return bytes([2 + (y & 1)]) + x


def _decompress(c33: bytes) -> bytes:
    if len(c33) != 33 or c33[0] not in (2, 3):
        raise ValueError("bad compressed point")
    x = int.from_bytes(c33[1:], "big")
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)               # p = 3 mod 4
    if (y * y - y2) % _P != 0:
        raise ValueError("x is not on the curve")
    if (y & 1) != (c33[0] & 1):
        y = _P - y
    return c33[1:] + y.to_bytes(32, "big")


@lru_cache(maxsize=256)
def _scratch_expand(seed_hex: str):
    """seed -> (a, public_key, prefix). Cached: the expensive scalar mult is done once per key."""
    return _ed.generate_keypair(bytes.fromhex(seed_hex))

# Order n of the secp256k1 group (needed for the low-s rule)
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_HALF_N = SECP256K1_N // 2


# ----------------------------------------------------------------------
# Key generation
# ----------------------------------------------------------------------
def generate_keypair(scheme):
    """Return (private_key_hex, public_key_hex)."""
    if scheme == ECDSA and _ecdsa_backend == "scratch":
        priv_hex, pub64_hex = _ec.generate_keypair("ecdsa")
        return priv_hex, _compress(bytes.fromhex(pub64_hex)).hex()
    if scheme == ECDSA:
        sk = ec.generate_private_key(ec.SECP256K1())
        priv = sk.private_numbers().private_value.to_bytes(32, "big")
        pub = sk.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.CompressedPoint,
        )
        return priv.hex(), pub.hex()
    if scheme == EDDSA and _eddsa_backend == "scratch":
        seed = os.urandom(32)                       # private key = 32-byte seed (RFC 8032)
        _a, pub, _prefix = _scratch_expand(seed.hex())
        return seed.hex(), pub.hex()
    if scheme == EDDSA:
        sk = ed25519.Ed25519PrivateKey.generate()
        priv = sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        pub = sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return priv.hex(), pub.hex()
    raise ValueError(f"Unknown scheme: {scheme}")


# ----------------------------------------------------------------------
# Sign
# ----------------------------------------------------------------------
def sign(scheme, private_key_hex, message: bytes) -> str:
    """Return the signature as a hex string."""
    priv = bytes.fromhex(private_key_hex)
    if scheme == ECDSA and _ecdsa_backend == "scratch":
        return _ec.sign("ecdsa", private_key_hex, message)      # r||s, RFC 6979 nonce, low-s
    if scheme == ECDSA:
        sk = ec.derive_private_key(int.from_bytes(priv, "big"), ec.SECP256K1())
        der = sk.sign(message, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        if s > _HALF_N:                      # LOW-S normalisation (malleability fix)
            s = SECP256K1_N - s
        return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
    if scheme == EDDSA and _eddsa_backend == "scratch":
        a, pub, prefix = _scratch_expand(private_key_hex)
        return _ed.sign(a, pub, prefix, message).hex()
    if scheme == EDDSA:
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(priv)
        return sk.sign(message).hex()
    raise ValueError(f"Unknown scheme: {scheme}")


# ----------------------------------------------------------------------
# Verify
# ----------------------------------------------------------------------
def verify(scheme, public_key_hex, message: bytes, signature_hex: str) -> bool:
    """Return True if the signature is valid, False otherwise (never raises)."""
    try:
        pub = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
        if len(sig) != 64:
            return False
        if scheme == ECDSA and _ecdsa_backend == "scratch":
            pub64 = _decompress(pub)
            return bool(_ec.verify("ecdsa", pub64.hex(), message, signature_hex))
        if scheme == ECDSA:
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            if s > _HALF_N:                  # reject high-s signatures
                return False
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub)
            pk.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
            return True
        if scheme == EDDSA and _eddsa_backend == "scratch":
            return bool(_ed.verify(pub, message, sig))   # NB: their arg order = (pk, msg, sig)
        if scheme == EDDSA:
            pk = ed25519.Ed25519PublicKey.from_public_bytes(pub)
            pk.verify(sig, message)
            return True
        return False
    except (InvalidSignature, ValueError, TypeError):
        return False

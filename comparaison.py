import sys
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Notre implementation (crypto/eddsa_scratch.py)
from crypto.eddsa_scratch import generate_keypair, sign, verify


def choisir_seed():
    """Demande a l'utilisateur de choisir ou saisir une seed de 32 octets."""
    print("\n1. Generer une seed aleatoire")
    print("2. Saisir une seed manuellement")
    choix = input("\nVotre choix (1 ou 2) : ").strip()

    if choix == "1":
        print("\nUne seed aleatoire a ete generee.")
        return secrets.token_bytes(32)

    if choix == "2":
        print("\nSaisissez une seed de 64 caracteres hexadecimaux.")
        seed_hex = input("Seed : ").strip()
        try:
            seed = bytes.fromhex(seed_hex)
            if len(seed) != 32:
                raise ValueError
            return seed
        except ValueError:
            print("Erreur : la seed doit contenir exactement 32 octets (64 caracteres hexadecimaux).")
            sys.exit(1)

    print("Choix invalide.")
    sys.exit(1)


def crypto_verify(public_key, signature, msg):
    """Verification avec la bibliotheque cryptography -> True / False."""
    try:
        public_key.verify(signature, msg)
        return True
    except InvalidSignature:
        return False



# OPTION 1 : cryptography seule

def tester_cryptography():
    seed = choisir_seed()

    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key = private_key.public_key()
    pk = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    print("\n========== GENERATION DES CLES ==========")
    print("Seed          :", seed.hex())
    print("Cle publique  :", pk.hex())

    message = input("\nEntrez votre message : ")
    msg = message.encode("utf-8")
    signature = private_key.sign(msg)

    print("\n========== SIGNATURE ==========")
    print("Message       :", message)
    print("Signature     :", signature.hex())
    print("Taille        :", len(signature), "octets")

    print("\n========== VERIFICATION ==========")
    print("Message original :", crypto_verify(public_key, signature, msg))
    print("Message modifie  :", crypto_verify(public_key, signature, b"message modifie"))
    print("\n========================================")



# OPTION 2 : comparaison avec notre implementation

def comparer():
    seed = choisir_seed()
    print("\nSeed utilisee :", seed.hex())

    print("\n========== GENERATION DES CLES ==========")
    a, pk1, prefix = generate_keypair(seed)

    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key = private_key.public_key()
    pk2 = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    print("\n--- Notre implementation ---")
    print("Scalaire prive :", hex(a))
    print("Cle publique   :", pk1.hex())
    print("\n--- Cryptography ---")
    print("Cle publique   :", pk2.hex())

    print("\n========== COMPARAISON DES CLES ==========")
    print("Les cles publiques sont", "identiques." if pk1 == pk2 else "differentes.")

    message = input("\nEntrez le message a signer : ")
    msg = message.encode("utf-8")

    print("\n========== SIGNATURE ==========")
    signature1 = sign(a, pk1, prefix, msg)
    signature2 = private_key.sign(msg)

    print("\n--- Notre implementation ---")
    print("Signature :", signature1.hex())
    print("Taille    :", len(signature1), "octets")
    print("\n--- Cryptography ---")
    print("Signature :", signature2.hex())
    print("Taille    :", len(signature2), "octets")

    print("\n========== COMPARAISON DES SIGNATURES ==========")
    print("Les signatures sont", "identiques." if signature1 == signature2 else "differentes.")

    print("\n========== VERIFICATION ==========")
    print("\n--- Notre implementation ---")
    print("Signature valide :", verify(pk1, msg, signature1))
    print("\n--- Cryptography ---")
    print("Signature valide :", crypto_verify(public_key, signature2, msg))

    print("\n========== VERIFICATION CROISEE ==========")
    print("\nNotre implementation verifie la signature Cryptography :",
          verify(pk1, msg, signature2))
    print("Cryptography verifie notre signature :",
          crypto_verify(public_key, signature1, msg))

    print("\n========================================")
    print("          FIN DE COMPARAISON")
    print("========================================")



# PROGRAMME PRINCIPAL

def main():
    print("\n========== ED25519 ==========")
    print("1. Tester EdDSA avec la bibliotheque cryptography")
    print("2. Comparer notre implementation avec cryptography")

    choix = input("\nVotre choix (1 ou 2) : ").strip()

    if choix == "1":
        tester_cryptography()
    elif choix == "2":
        comparer()
    else:
        print("Choix invalide.")
        sys.exit(1)


if __name__ == "__main__":
    main()
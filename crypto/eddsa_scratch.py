import sys
import secrets
import hashlib


# PARAMETRES DE LA COURBE

p = 2**255 - 19
d = (-121665 * pow(121666, p - 2, p)) % p        # theoreme de Fermat
L = 2**252 + 27742317777372353535851937790883648493
B = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)
IDENTITE = (0, 1)
I = pow(2, (p - 1) // 4, p)                      # racine carree de -1



#  FONCTIONS UTILITAIRES

def inverse_modulaire(a, n):
    return pow(a, -1, n)


def sha512_int(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def point_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = d * x1 * x2 * y1 * y2 % p
    x3 = (x1 * y2 + x2 * y1) * inverse_modulaire(1 + t, p) % p
    y3 = (y1 * y2 + x1 * x2) * inverse_modulaire(1 - t, p) % p
    return (x3, y3)


def scalar_mult(k, P):
   
    Q = IDENTITE
    while k > 0:
        if k & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        k >>= 1
    return Q


#  ENCODAGE / DECODAGE

def encode_point(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode_point(data):
    if len(data) != 32:
        raise ValueError("point invalide")
    v = int.from_bytes(data, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    if y >= p:
        raise ValueError("point invalide")

    x2 = (y * y - 1) * inverse_modulaire(d * y * y + 1, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * I % p
    if (x * x - x2) % p != 0:          
        raise ValueError("point invalide")
    if x == 0 and sign == 1:          
        raise ValueError("point invalide")
    if (x & 1) != sign:
        x = p - x

    # Verification que le point est bien sur la courbe
    if (-x * x + y * y - 1 - d * x * x * y * y) % p != 0:
        raise ValueError("point hors de la courbe")
    return (x, y)


#  GENERATION DES CLES

def  generate_keypair(seed=None):
    if seed is None:
        seed = secrets.token_bytes(32)
    if len(seed) != 32:
        raise ValueError("La seed doit contenir 32 octets")

    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    prefix = h[32:]

    # Clamping
    a[0] &= 248
    a[31] &= 63
    a[31] |= 64

    a = int.from_bytes(a, "little")
    public_key = encode_point(scalar_mult(a, B))
    return a, public_key, prefix



#  SIGNATURE

def sign(a, public_key, prefix, message):
    r = sha512_int(prefix + message) % L          # nonce deterministe
    R = encode_point(scalar_mult(r, B))
    k = sha512_int(R + public_key + message) % L  
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")           



#  VERIFICATION

def verify(public_key, message, signature):
    """Retourne True si la signature est valide, False sinon."""
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False

        A = decode_point(public_key)
        R = decode_point(signature[:32])
        S = int.from_bytes(signature[32:], "little")

        if S >= L:
            return False

        # Rejet de l'identite et des points hors du sous-groupe d'ordre L
        if A == IDENTITE or R == IDENTITE:
            return False
        if scalar_mult(L, A) != IDENTITE:
            return False
        if scalar_mult(L, R) != IDENTITE:
            return False

        k = sha512_int(signature[:32] + public_key + message) % L
        gauche = scalar_mult(S, B)
        droite = point_add(R, scalar_mult(k, A))
        return gauche == droite

    except (ValueError, TypeError, OverflowError):
        return False



#  AUTO-TEST

def auto_test():
    a, pk, prefix =  generate_keypair()
    msg = "Bonjour, ceci est un test blockchain.".encode("utf-8")
    sig = sign(a, pk, prefix, msg)

    ok_valide = verify(pk, msg, sig)
    ok_modifie = verify(pk, b"Message modifie !", sig)
    ok_identite = verify(encode_point(IDENTITE), msg, sig)

    print("Signature valide acceptee      :", ok_valide)
    print("Message modifie rejete         :", not ok_modifie)
    print("Cle identite rejetee           :", not ok_identite)

    if ok_valide and not ok_modifie and not ok_identite:
        print("\nSUCCES : ED25519 FONCTIONNE CORRECTEMENT !")
        return True
    print("\nECHEC : VERIFIER L'IMPLEMENTATION.")
    return False



# VECTEURS DE TEST RFC 8032

VECTEURS_RFC8032 = [
    {
        "nom": "TEST 1 (message vide)",
        "seed": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "pk": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "msg": "",
        "sig": "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
               "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    {
        "nom": "TEST 2 (1 octet : 0x72)",
        "seed": "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "pk": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "msg": "72",
        "sig": "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
               "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
]


def test_vecteurs():
    tout_ok = True
    for v in VECTEURS_RFC8032:
        a, pk, prefix =  generate_keypair(bytes.fromhex(v["seed"]))
        msg = bytes.fromhex(v["msg"])
        sig = sign(a, pk, prefix, msg)

        ok_pk = pk.hex() == v["pk"]
        ok_sig = sig.hex() == v["sig"]
        ok_ver = verify(pk, msg, bytes.fromhex(v["sig"]))

        print(v["nom"])
        print("  Cle publique conforme :", ok_pk)
        print("  Signature conforme    :", ok_sig)
        print("  Verification RFC OK   :", ok_ver)
        tout_ok = tout_ok and ok_pk and ok_sig and ok_ver

    print("\nSUCCES : CONFORME A LA RFC 8032 !" if tout_ok
          else "\nECHEC : NON CONFORME A LA RFC 8032.")
    return tout_ok



#  PROGRAMME PRINCIPAL

def main():
    print("\n========== ED25519 ==========")
    print("1. Generer une seed aleatoire")
    print("2. Saisir une seed manuellement")
    print("3. Lancer l'auto-test")
    print("4. Tester les vecteurs RFC 8032")

    choix = input("\nVotre choix (1, 2, 3 ou 4) : ").strip()

    if choix == "4":
        sys.exit(0 if test_vecteurs() else 1)

    if choix == "3":
        sys.exit(0 if auto_test() else 1)

    if choix == "1":
        seed = secrets.token_bytes(32)
        print("\nUne seed aleatoire a ete generee.")
    elif choix == "2":
        seed_hex = input("Seed (64 caracteres hexadecimaux) : ").strip()
        try:
            seed = bytes.fromhex(seed_hex)
            if len(seed) != 32:
                raise ValueError
        except ValueError:
            print("Erreur : la seed doit contenir exactement 32 octets (64 caracteres hexadecimaux).")
            sys.exit(1)
    else:
        print("Choix invalide.")
        sys.exit(1)

    a, pk, prefix =  generate_keypair(seed)

    print("\n========== GENERATION DES CLES ==========")
    print("Seed           :", seed.hex())
    print("Scalaire prive :", hex(a))
    print("Cle publique   :", pk.hex())

    message = input("\nEntrez votre message : ")
    msg = message.encode("utf-8")

    signature = sign(a, pk, prefix, msg)

    print("\n========== SIGNATURE ==========")
    print("Message   :", message)
    print("Signature :", signature.hex())
    print("Taille    :", len(signature), "octets")

    print("\n========== VERIFICATION ==========")
    print("Message original :", verify(pk, msg, signature))
    print("Message modifie  :", verify(pk, b"message modifie", signature))
    print("\n========================================")


if __name__ == "__main__":
    main()

import hashlib
import hmac
import secrets


# =====================================================
# 1. PARAMETRES DE LA COURBE SECP256K1
# =====================================================

# Nombre premier du corps fini
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

# Ordre du sous-groupe
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Parametres de la courbe elliptique : y² = x³ + ax + b
A = 0
B = 7

# Coordonnees du point de base G
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798

GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

G = (GX, GY)


# =====================================================
# 2. OPERATIONS MATHEMATIQUES
# =====================================================

def point_add(P1, P2):
    """
    Addition de deux points sur la courbe elliptique.
    """

    if P1 is None:
        return P2

    if P2 is None:
        return P1

    x1, y1 = P1
    x2, y2 = P2

    # Cas de deux points opposes
    if x1 == x2 and (y1 + y2) % P == 0:
        return None

    # Calcul de la pente
    if P1 == P2:

        if y1 == 0:
            return None

        numerator = (3 * x1 * x1 + A) % P
        denominator = (2 * y1) % P

    else:

        numerator = (y2 - y1) % P
        denominator = (x2 - x1) % P

    slope = numerator * pow(
        denominator, P - 2, P
    ) % P

    # Calcul des nouvelles coordonnees
    x3 = (slope * slope - x1 - x2) % P

    y3 = (slope * (x1 - x3) - y1) % P

    return (x3, y3)


def scalar_mult(k, point):
    """
    Multiplication d'un point par un scalaire.
    Algorithme double-and-add.
    """

    result = None
    current = point

    while k > 0:

        if k & 1:
            result = point_add(result, current)

        current = point_add(current, current)

        k >>= 1

    return result


# =====================================================
# 3. ENCODAGE ET DECODAGE DES POINTS
# =====================================================

def encode_point(point):
    """
    Encode un point sur 64 octets.
    Format : coordonnee X + coordonnee Y.
    """

    if point is None:
        raise ValueError("Point invalide")

    x, y = point

    return (
        x.to_bytes(32, "big") +
        y.to_bytes(32, "big")
    )


def decode_point(data):
    """
    Decode un point ECDSA.
    """

    if len(data) != 64:
        raise ValueError("Taille de point invalide")

    x = int.from_bytes(data[:32], "big")
    y = int.from_bytes(data[32:], "big")

    if x >= P or y >= P:
        raise ValueError("Coordonnees invalides")

    if (y * y - (x * x * x + A * x + B)) % P != 0:
        raise ValueError("Point hors de la courbe")

    point = (x, y)

    # Verification de l'appartenance au sous-groupe
    if scalar_mult(N, point) is not None:
        raise ValueError("Point invalide")

    return point


# =====================================================
# 4. GENERATION DES CLES
# =====================================================

def generate_keypair(scheme="ecdsa"):
    """
    Genere une cle privee et une cle publique ECDSA.
    Retourne les deux cles en hexadecimal.
    """

    if scheme.lower() not in ("ecdsa", "secp256k1"):
        raise ValueError("Schema non supporte")

    # Generation du nombre prive d
    d = secrets.randbelow(N - 1) + 1

    # Calcul de la cle publique Q = d * G
    Q = scalar_mult(d, G)

    private_key = d.to_bytes(32, "big").hex()

    public_key = encode_point(Q).hex()

    return private_key, public_key


# =====================================================
# 5. SIGNATURE
# =====================================================

def sign(scheme, private_hex, message_bytes):
    """
    Signe un message avec ECDSA.
    Utilise un nonce deterministe RFC6979.
    """

    if scheme.lower() not in ("ecdsa", "secp256k1"):
        raise ValueError("Schema non supporte")

    private_bytes = bytes.fromhex(private_hex)

    if len(private_bytes) != 32:
        raise ValueError("Taille de cle privee invalide")

    d = int.from_bytes(private_bytes, "big")

    if not 1 <= d < N:
        raise ValueError("Cle privee invalide")

    # Hachage du message avec SHA-256
    z = int.from_bytes(
        hashlib.sha256(message_bytes).digest(),
        "big"
    )

    # Generation du nonce deterministe RFC6979 (HMAC-SHA256, section 3.2)
    x = d.to_bytes(32, "big")
    h1 = hashlib.sha256(message_bytes).digest()
    h1 = (int.from_bytes(h1, "big") % N).to_bytes(32, "big")   # bits2octets

    def hmac_sha256(key, data):
        return hmac.new(key, data, hashlib.sha256).digest()

    V = b'\x01' * 32
    K = b'\x00' * 32
    K = hmac_sha256(K, V + b'\x00' + x + h1)
    V = hmac_sha256(K, V)
    K = hmac_sha256(K, V + b'\x01' + x + h1)
    V = hmac_sha256(K, V)

    while True:
        V = hmac_sha256(K, V)
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            break
        K = hmac_sha256(K, V + b'\x00')
        V = hmac_sha256(K, V)

    # Calcul du point R = k * G
    R = scalar_mult(k, G)

    r = R[0] % N

    if r == 0:
        raise ValueError("Nonce invalide")

    # Calcul de s = k^-1 * (z + r*d) mod N
    s = (
        pow(k, -1, N) * (z + r * d)
    ) % N

    if s == 0:
        raise ValueError("Signature invalide")

    # Normalisation low-s
    if s > N // 2:
        s = N - s

    # Encodage de la signature (r, s)
    signature = (
        r.to_bytes(32, "big") +
        s.to_bytes(32, "big")
    )

    return signature.hex()


# =====================================================
# 6. VERIFICATION DE LA SIGNATURE
# =====================================================

def verify(scheme, public_hex, message_bytes, signature_hex):
    """
    Verifie une signature ECDSA.
    Retourne True ou False.
    """

    if scheme.lower() not in ("ecdsa", "secp256k1"):
        raise ValueError("Schema non supporte")

    try:

        public_key = bytes.fromhex(public_hex)
        signature = bytes.fromhex(signature_hex)

        # Verification des tailles
        if len(public_key) != 64 or len(signature) != 64:
            return False

        # Decodage de la cle publique
        Q = decode_point(public_key)

        # Extraction de r et s
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")

        # Verification des valeurs
        if not (1 <= r < N and 1 <= s <= N // 2):
            return False

        # Hachage du message
        z = int.from_bytes(
            hashlib.sha256(message_bytes).digest(),
            "big"
        )

        # Calcul de l'inverse de s
        w = pow(s, -1, N)

        # Calcul des coefficients
        u1 = (z * w) % N
        u2 = (r * w) % N

        # Calcul du point X = u1*G + u2*Q
        point1 = scalar_mult(u1, G)
        point2 = scalar_mult(u2, Q)

        X = point_add(point1, point2)

        if X is None:
            return False

        # Verification finale
        return X[0] % N == r

    except (ValueError, TypeError, OverflowError):
        return False


# =====================================================
# 7. TEST DE FONCTIONNEMENT
# =====================================================

if __name__ == "__main__":

    print("===== TEST ECDSA / SECP256K1 =====")

    # 1. Generation des cles
    private_key, public_key = generate_keypair("ecdsa")

    print("\n[1] Generation des cles")
    print("Cle privee :", private_key)
    print("Cle publique :", public_key)

    # 2. Creation du message
    message = "Bonjour, ceci est un test blockchain."
    message_bytes = message.encode("utf-8")

    print("\n[2] Message :", message)

    # 3. Signature
    signature = sign("ecdsa", private_key, message_bytes)

    print("\n[3] Signature generee :", signature)

    # 4. Verification de la signature
    result = verify(
        "ecdsa", public_key, message_bytes, signature
    )

    print("\n[4] Verification :", result)

    # 5. Test avec un message modifie
    modified_message = "Message modifie !".encode("utf-8")

    result_modified = verify(
        "ecdsa", public_key, modified_message, signature
    )

    print("\n[5] Verification avec message modifie :", result_modified)

    # 6. Resultat final
    if result and not result_modified:
        print("\nSUCCES : ECDSA FONCTIONNE CORRECTEMENT !")
    else:
        print("\nECHEC : VERIFIER L'IMPLEMENTATION.")

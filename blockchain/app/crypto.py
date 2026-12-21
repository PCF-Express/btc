# -*- coding: utf-8 -*-
"""
crypto.py — Couche cryptographique de la blockchain pédagogique.

Contient :
  * une implémentation complète et pure Python de la courbe secp256k1
    (arithmétique sur courbe elliptique réelle : addition, doublement,
    multiplication scalaire) ;
  * de VRAIES signatures ECDSA avec un nonce k déterministe (RFC 6979) ;
  * les primitives de hachage utilisées par Bitcoin : SHA-256, hash256
    (double SHA-256), hash160 (RIPEMD-160(SHA-256(x))) ;
  * l'encodage Base58 / Base58Check.

Aucune dépendance externe : uniquement la bibliothèque standard Python.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# Constantes de la courbe secp256k1 (SEC 2, section 2.4.1)
# ---------------------------------------------------------------------------

# p = 2^256 - 2^32 - 977  (le module du corps premier Fp)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
# L'ordre n du groupe générateur
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Le coefficient a de l'équation y² = x³ + ax + b (a = 0 pour secp256k1)
A = 0
# Le coefficient b
B = 7
# Le point générateur G (coordonnées affine)
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


class InvalidSignatureError(Exception):
    """Levée lorsqu'une vérification de signature échoue."""


# ---------------------------------------------------------------------------
# Arithmétique modulaire
# ---------------------------------------------------------------------------

def mod_inv(a: int, m: int = P) -> int:
    """Inverse modulaire de a modulo m (algorithme d'Euclide étendu).

    En Python 3.8+ on pourrait utiliser pow(a, -1, m), mais l'implémentation
    explicite reste pédagogique et fonctionne partout.
    """
    if a < 0:
        a = a % m
    g, x, _ = _extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} n'est pas inversible modulo {m}")
    return x % m


def _extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Renvoie (g, x, y) tels que a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


# ---------------------------------------------------------------------------
# Points de la courbe elliptique (coordonnées affines, None = point à l'infini)
# ---------------------------------------------------------------------------

def point_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    """Addition de deux points sur secp256k1 (formules de chord-tangent)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and (y1 + y2) % P == 0:
        # Droite verticale : les points s'annulent (p + (-p) = infini).
        return None

    if p1 == p2:
        # Doublement d'un point : pente = 3x² / 2y  (car a = 0).
        slope = (3 * x1 * x1) * mod_inv(2 * y1, P) % P
    else:
        # Addition générale : pente = (y2 - y1) / (x2 - x1).
        slope = (y2 - y1) * mod_inv(x2 - x1, P) % P

    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(scalar: int, point: Optional[Tuple[int, int]] = G) -> Optional[Tuple[int, int]]:
    """Multiplication scalaire d'un point par « double-and-add ».

    C'est l'opération centrale de la cryptographie sur courbes elliptiques :
    Q = k * G. Sa facilité de calcul dans un sens et son coût prohibitif
    dans l'autre (problème du logarithme discret) fonde la sécurité.
    """
    if scalar % N == 0 or point is None:
        return None
    result = None          # point à l'infini
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def is_on_curve(point: Optional[Tuple[int, int]]) -> bool:
    """Vérifie que le point appartient bien à secp256k1 : y² ≡ x³ + 7 (mod p)."""
    if point is None:
        return True  # le point à l'infini appartient au groupe
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


# ---------------------------------------------------------------------------
# Sérialisation des clés publiques
# ---------------------------------------------------------------------------

def compress_pubkey(pubkey: Tuple[int, int]) -> bytes:
    """Clé publique compressée (33 octets) : préfixe 02/03 + x (32 octets)."""
    x, y = pubkey
    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def decompress_pubkey(data: bytes) -> Tuple[int, int]:
    """Reconstruit le point complet à partir de la clé publique compressée.

    On connaît x et la parité de y ; on retrouve y via
    y = ±sqrt(x³ + 7) où la racine carrée s'obtient par exponentiation
    y^(p+1)/2 (p ≡ 3 mod 4 pour secp256k1).
    """
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("Clé publique compressée invalide (33 octets, préfixe 02/03 attendu)")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise ValueError("Coordonnée x hors du corps Fp")
    y_sq = (pow(x, 3, P) + B) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("x ne correspond à aucun point sur la courbe")
    if y % 2 != data[0] % 2:
        y = P - y
    point = (x, y)
    if not is_on_curve(point):
        raise ValueError("Point reconstitué hors courbe")
    return point


# ---------------------------------------------------------------------------
# ECDSA : signature et vérification (nonce déterministe RFC 6979)
# ---------------------------------------------------------------------------

def _bits2int(data: bytes) -> int:
    """Convertit un octet-array en entier (tronqué à la taille de n)."""
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - 256
    if excess > 0:
        value >>= excess
    return value


def _int2octets(value: int) -> bytes:
    return value.to_bytes(32, "big")


def rfc6979_nonce(private_key: int, msg_hash: bytes) -> int:
    """Génère le nonce k déterministe selon la RFC 6979 (HMAC-SHA256).

    Un nonce déterministe évite de dépendre d'un générateur aléatoire :
    si k était réutilisé ou prévisible, la clé privée serait recoverable.
    """
    v = b"\x01" * 32
    k = b"\x00" * 32
    h1 = msg_hash
    k = hmac.new(k, v + b"\x00" + _int2octets(private_key) + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + _int2octets(private_key) + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = _bits2int(v)
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(private_key: int, msg_hash: bytes) -> Tuple[int, int]:
    """Signe un haché de 32 octets avec ECDSA et renvoie (r, s).

    La signature est normalisée « low-s » (s <= n/2) comme sur Bitcoin,
    afin d'éliminer la malléabilité des transactions.
    """
    if not 1 <= private_key < N:
        raise ValueError("Clé privée hors de l'intervalle [1, n-1]")
    if len(msg_hash) != 32:
        raise ValueError("Le haché à signer doit faire 32 octets")

    z = _bits2int(msg_hash)
    k = rfc6979_nonce(private_key, msg_hash)
    point = point_mul(k, G)
    r = point[0] % N
    if r == 0:
        raise RuntimeError("r = 0, recommencer (impossible avec RFC 6979 en pratique)")
    k_inv = mod_inv(k, N)
    s = (k_inv * (z + r * private_key)) % N
    if s == 0:
        raise RuntimeError("s = 0, recommencer")

    # Normalisation low-s : si s > n/2, on utilise s' = n - s.
    if s > N // 2:
        s = N - s
    return r, s


def verify(public_key: Tuple[int, int], msg_hash: bytes, signature: Tuple[int, int]) -> bool:
    """Vérifie une signature ECDSA (r, s) sur un haché pour un point public Q."""
    if not is_on_curve(public_key):
        return False
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False
    if len(msg_hash) != 32:
        raise ValueError("Le haché signé doit faire 32 octets")

    z = _bits2int(msg_hash)
    s_inv = mod_inv(s, N)
    u1 = (z * s_inv) % N
    u2 = (r * s_inv) % N
    point = point_add(point_mul(u1, G), point_mul(u2, public_key))
    if point is None:
        return False
    return point[0] % N == r


def signature_to_der(r: int, s: int) -> bytes:
    """Encode une signature au format DER (celui utilisé par Bitcoin)."""
    def enc_int(value: int) -> bytes:
        out = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
        if out[0] & 0x80:
            out = b"\x00" + out
        return b"\x02" + len(out).to_bytes(1, "big") + out

    body = enc_int(r) + enc_int(s)
    return b"\x30" + len(body).to_bytes(1, "big") + body


def signature_from_der(data: bytes) -> Tuple[int, int]:
    """Décode une signature DER en (r, s) avec validation stricte."""
    if len(data) < 8 or data[0] != 0x30 or data[1] != len(data) - 2:
        raise ValueError("En-tête DER invalide")
    idx = 2
    if data[idx] != 0x02:
        raise ValueError("Premier entier DER attendu")
    r_len = data[idx + 1]
    r = int.from_bytes(data[idx + 2: idx + 2 + r_len], "big")
    idx += 2 + r_len
    if data[idx] != 0x02:
        raise ValueError("Second entier DER attendu")
    s_len = data[idx + 1]
    s = int.from_bytes(data[idx + 2: idx + 2 + s_len], "big")
    if idx + 2 + s_len != len(data):
        raise ValueError("Octets surnuméraires en fin de signature DER")
    return r, s


# ---------------------------------------------------------------------------
# Hachage : SHA-256, hash256 (double SHA-256), hash160
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    """Double SHA-256 : la fonction de hachage historique de Bitcoin."""
    return sha256(sha256(data))


def ripemd160_pure(data: bytes) -> bytes:
    """RIPEMD-160 en pur Python (repli si OpenSSL ne l'expose plus)."""
    def rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    R1 = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
          7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
          3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
          1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
          4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    R2 = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
          6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
          15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
          8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
          12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    S1 = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
          7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
          11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
          11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
          9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    S2 = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
          9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
          9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
          15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
          8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    K1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    K2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    F = [lambda x, y, z: x ^ y ^ z,
         lambda x, y, z: (x & y) | (~x & z),
         lambda x, y, z: (x | ~y) ^ z,
         lambda x, y, z: (x & z) | (y & ~z),
         lambda x, y, z: x ^ (y | ~z)]
    M = 0xFFFFFFFF

    # Padding façon MD4/MD5 : 0x80, zéros, longueur en bits en little-endian.
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += bit_len.to_bytes(8, "little")

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]

    for offset in range(0, len(msg), 64):
        X = [int.from_bytes(msg[offset + i * 4: offset + i * 4 + 4], "little") for i in range(16)]
        a1, b1, c1, d1, e1 = h
        a2, b2, c2, d2, e2 = h
        for j in range(80):
            rnd = j // 16
            # Ligne gauche : f1..f5, constantes K1, rotations S1, ordre R1.
            t = (rol((a1 + F[rnd](b1, c1, d1) + X[R1[j]] + K1[rnd]) & M, S1[j]) + e1) & M
            a1, b1, c1, d1, e1 = e1, t, b1, rol(c1, 10), d1
            # Ligne droite : f5..f1, constantes K2, rotations S2, ordre R2.
            t = (rol((a2 + F[4 - rnd](b2, c2, d2) + X[R2[j]] + K2[rnd]) & M, S2[j]) + e2) & M
            a2, b2, c2, d2, e2 = e2, t, b2, rol(c2, 10), d2
        # Combinaison des deux lignes (spécification RIPEMD-160) : les registres
        # gauche et droit sont fusionnés avec une rotation des états initiaux.
        h = [(h[1] + c1 + d2) & M,
             (h[2] + d1 + e2) & M,
             (h[3] + e1 + a2) & M,
             (h[4] + a1 + b2) & M,
             (h[0] + b1 + c2) & M]

    return b"".join(value.to_bytes(4, "little") for value in h)


try:
    # Sur la plupart des installations, OpenSSL fournit RIPEMD-160 nativement.
    hashlib.new("ripemd160", b"")
    def ripemd160(data: bytes) -> bytes:
        return hashlib.new("ripemd160", data).digest()
except Exception:  # pragma: no cover - dépend de la build OpenSSL
    def ripemd160(data: bytes) -> bytes:
        return ripemd160_pure(data)


def hash160(data: bytes) -> bytes:
    """RIPEMD-160(SHA-256(data)) : empreinte utilisée pour les adresses."""
    return ripemd160(sha256(data))


# ---------------------------------------------------------------------------
# Base58 / Base58Check
# ---------------------------------------------------------------------------

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    """Encode des octets en Base58 (alphabet de Bitcoin, sans 0/O/I/l)."""
    num = int.from_bytes(data, "big")
    encoded = []
    while num > 0:
        num, rem = divmod(num, 58)
        encoded.append(BASE58_ALPHABET[rem])
    # Chaque octet nul en tête correspond à un « 1 ».
    pad = 0
    for byte in data:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + "".join(reversed(encoded))


def base58_decode(text: str) -> bytes:
    """Décode une chaîne Base58 en octets."""
    num = 0
    for char in text:
        num = num * 58 + BASE58_ALPHABET.index(char)
    raw = num.to_bytes((num.bit_length() + 7) // 8 or 1, "big")
    pad = 0
    for char in text:
        if char == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + raw


def base58check_encode(version: int, payload: bytes) -> str:
    """Version + payload + checksum (4 premiers octets de hash256), en Base58."""
    data = bytes([version]) + payload
    checksum = hash256(data)[:4]
    return base58_encode(data + checksum)


def base58check_decode(text: str) -> Tuple[int, bytes]:
    """Décode une chaîne Base58Check ; renvoie (version, payload).

    Lève ValueError si le checksum est invalide.
    """
    raw = base58_decode(text)
    if len(raw) < 5:
        raise ValueError("Chaîne Base58Check trop courte")
    data, checksum = raw[:-4], raw[-4:]
    if hash256(data)[:4] != checksum:
        raise ValueError("Checksum Base58Check invalide")
    return data[0], data[1:]


# ---------------------------------------------------------------------------
# Génération de clés
# ---------------------------------------------------------------------------

def generate_private_key() -> int:
    """Génère une clé privée aléatoire via le générateur cryptographique de l'OS."""
    while True:
        key = int.from_bytes(os.urandom(32), "big")
        if 1 <= key < N:
            return key


def derive_public_key(private_key: int) -> Tuple[int, int]:
    """Calcule la clé publique Q = k·G (multiplication scalaire réelle)."""
    if not 1 <= private_key < N:
        raise ValueError("Clé privée hors de l'intervalle [1, n-1]")
    return point_mul(private_key, G)

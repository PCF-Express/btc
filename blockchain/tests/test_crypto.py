# -*- coding: utf-8 -*-
"""Tests de la couche cryptographique secp256k1 (ECDSA réelle)."""

import hashlib

import pytest

from app.crypto import (
    base58check_decode,
    base58check_encode,
    compress_pubkey,
    decompress_pubkey,
    derive_public_key,
    generate_private_key,
    hash160,
    hash256,
    is_on_curve,
    point_add,
    point_mul,
    ripemd160_pure,
    sha256,
    sign,
    signature_from_der,
    signature_to_der,
    verify,
    G,
    GX,
    GY,
    P,
    N,
)

N = N  # ordre du groupe, réexporté pour lisibilité des tests


class TestCourbeElliptique:
    def test_generateur_sur_courbe(self):
        assert is_on_curve(G)
        assert (GX, GY) == G

    def test_point_infini_est_neutre(self):
        assert point_add(G, None) == G
        assert point_add(None, G) == G
        # G + (−G) = point à l'infini
        assert point_add(G, (GX, (P - GY) % P)) is None

    def test_distributivite_scalaire(self):
        """Sanity check algébrique : (a+b)·G == a·G + b·G."""
        a, b = 7, 12345
        left = point_mul(a + b, G)
        right = point_add(point_mul(a, G), point_mul(b, G))
        assert left == right

    def test_mul_infini(self):
        assert point_mul(0, G) is None
        assert point_mul(N, G) is None


class TestClesPubliques:
    def test_vecteur_btc_officiel_k1(self):
        """Clé privée 1 → pubkey G (vecteur public de secp256k1)."""
        assert derive_public_key(1) == (GX, GY)

    def test_compression_aller_retour(self):
        for _ in range(3):
            point = derive_public_key(generate_private_key())
            compressed = compress_pubkey(point)
            assert len(compressed) == 33
            assert decompress_pubkey(compressed) == point

    def test_compression_invalide(self):
        with pytest.raises(ValueError):
            decompress_pubkey(b"\x04" + b"\x00" * 32)  # préfixe interdit
        with pytest.raises(ValueError):
            decompress_pubkey(b"\x02" + b"\xff" * 32)  # x hors courbe


class TestECDSA:
    MSG = sha256(b"Cryptohub")

    def test_vecteur_rfc6979_trezor(self):
        """Vecteur officiel : clé 0x1, message 'Satoshi Nakamoto'.

        Si r et s correspondent EXACTEMENT, alors l'implémentation ECDSA
        est du vrai secp256k1 interopérable avec Bitcoin.
        """
        z = sha256(b"Satoshi Nakamoto")
        r, s = sign(1, z)
        assert r == 0x934B1EA10A4B3C1757E2B0C017D0B6143CE3C9A7E6A4A49860D7A6AB210EE3D8
        assert s == 0x2442CE9D2B916064108014783E923EC36B49743E2FFA1C4496F01A512AAFD9E5

    def test_interoperabilite_lib_ecdsa(self):
        """Cross-check avec la lib `ecdsa` (test ignoré si non installée).

        Compare pubkeys compressées et signatures DER ; notre implémentation
        normalise en low-s (comme Bitcoin), on accepte donc aussi s' = n − s.
        """
        ecdsa = pytest.importorskip("ecdsa")
        from ecdsa.util import sigdecode_der, sigencode_der

        for i in range(5):
            priv = generate_private_key()
            z = sha256(f"cross-check {i}".encode())
            our_pub = compress_pubkey(derive_public_key(priv))
            our_r, our_s = sign(priv, z)

            sk = ecdsa.SigningKey.from_secret_exponent(priv, curve=ecdsa.SECP256k1)
            vk = sk.get_verifying_key()
            assert vk.to_string("compressed") == our_pub

            ref_r, ref_s = ecdsa.util.sigdecode_der(
                sk.sign_digest_deterministic(z, hashfunc=hashlib.sha256,
                                             sigencode=sigencode_der), N)
            assert our_r == ref_r
            assert our_s in (ref_s, N - ref_s)

            # Vérification croisée dans les deux sens.
            assert vk.verify_digest(signature_to_der(our_r, our_s), z,
                                    sigdecode=sigdecode_der)
            assert verify(derive_public_key(priv), z, (ref_r, ref_s))

    def test_signature_deterministe(self):
        priv = 0xC0FFEE
        assert sign(priv, self.MSG) == sign(priv, self.MSG)

    def test_verifie_et_rejette_tampering(self):
        priv = generate_private_key()
        pub = derive_public_key(priv)
        sig = sign(priv, self.MSG)
        assert verify(pub, self.MSG, sig)
        assert not verify(pub, sha256(b"autre message"), sig)
        assert not verify(pub, self.MSG, (sig[0] + 1, sig[1]))

    def test_cle_publique_differente_rejette(self):
        priv, autre = generate_private_key(), generate_private_key()
        sig = sign(priv, self.MSG)
        assert not verify(derive_public_key(autre), self.MSG, sig)

    def test_low_s_normalise(self):
        for _ in range(5):
            _, s = sign(generate_private_key(), self.MSG)
            assert s <= N // 2

    def test_der_roundtrip(self):
        priv = generate_private_key()
        r, s = sign(priv, self.MSG)
        der = signature_to_der(r, s)
        assert signature_from_der(der) == (r, s)

    def test_der_invalide_rejette(self):
        with pytest.raises(ValueError):
            signature_from_der(b"\xff\x00")
        with pytest.raises(ValueError):
            signature_from_der(b"\x30\x05\x02\x01\x01\x02\x01\x01\x00")  # octets en trop


class TestHachage:
    def test_ripemd160_valeurs_officielles(self):
        assert ripemd160_pure(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
        assert ripemd160_pure(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        assert ripemd160_pure(b"message digest").hex() == "5d0689ef49d2fae572b881b123a85ffa21595f36"

    def test_hash160_vecteur_btc(self):
        """hash160(pubkey compressée de la clé 1) — vecteur Bitcoin connu."""
        pub = compress_pubkey(G)
        assert hash160(pub).hex() == "751e76e8199196d454941c45d1b3a323f1433bd6"

    def test_hash256(self):
        data = b"block"
        assert hash256(data) == hashlib.sha256(hashlib.sha256(data).digest()).digest()


class TestBase58:
    def test_aller_retour(self):
        for payload in [b"", b"hello", b"\x00\x00\x01", b"\xff" * 25]:
            encoded = base58check_encode(0x00, payload)
            version, decoded = base58check_decode(encoded)
            assert version == 0x00 and decoded == payload

    def test_adresse_btc_connue(self):
        addr = base58check_encode(0x00, bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"))
        assert addr == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"

    def test_checksum_invalide(self):
        encoded = list(base58check_encode(0x00, b"payload"))
        # Corrompre le dernier caractère casse le checksum.
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        last = encoded[-1]
        encoded[-1] = next(c for c in alphabet if c != last)
        with pytest.raises(ValueError):
            base58check_decode("".join(encoded))

# -*- coding: utf-8 -*-
"""
wallet.py — Portefeuilles : clés privées/publiques, WIF et adresses.

Une adresse est construite exactement comme sur Bitcoin :
    hash160(clé_publique_compressée) → version 0x00 → Base58Check.
"""

from __future__ import annotations

from dataclasses import dataclass

from .crypto import (
    base58check_decode,
    base58check_encode,
    compress_pubkey,
    decompress_pubkey,
    derive_public_key,
    generate_private_key,
    hash160,
)


# Préfixes façon Bitcoin mainnet (pédagogiques, pas destinés à de vrais fonds).
WIF_VERSION = 0x80          # clé privée importable/exportable
ADDRESS_VERSION = 0x00      # adresses commençant par « 1 »
WIF_COMPRESSED_FLAG = b"\x01"


@dataclass
class Wallet:
    """Un portefeuille = une clé privée + la clé publique et l'adresse dérivées."""

    private_key: int
    public_key_hex: str
    address: str

    # ------------------------------------------------------------------
    # Création / import
    # ------------------------------------------------------------------

    @classmethod
    def create(cls) -> "Wallet":
        """Génère un nouveau portefeuille avec une clé privée aléatoire."""
        return cls.from_private_key(generate_private_key())

    @classmethod
    def from_private_key(cls, private_key: int) -> "Wallet":
        """Dérive le portefeuille complet à partir de la clé privée (Q = k·G)."""
        pubkey_point = derive_public_key(private_key)
        pubkey_hex = compress_pubkey(pubkey_point).hex()
        address = cls.pubkey_hash_to_address(hash160(compress_pubkey(pubkey_point)))
        return cls(private_key=private_key, public_key_hex=pubkey_hex, address=address)

    @classmethod
    def from_wif(cls, wif: str) -> "Wallet":
        """Importe un portefeuille depuis sa clé privée encodée en WIF."""
        version, payload = base58check_decode(wif)
        if version != WIF_VERSION:
            raise ValueError("Préfixe WIF inattendu")
        if len(payload) == 33 and payload.endswith(WIF_COMPRESSED_FLAG):
            payload = payload[:-1]
        if len(payload) != 32:
            raise ValueError("Charge utile WIF invalide")
        return cls.from_private_key(int.from_bytes(payload, "big"))

    @classmethod
    def pubkey_hash_to_address(cls, pubkey_hash: bytes) -> str:
        return base58check_encode(ADDRESS_VERSION, pubkey_hash)

    @classmethod
    def address_from_pubkey_hex(cls, pubkey_hex: str) -> str:
        """Calcule l'adresse associée à une clé publique compressée (hex)."""
        point = decompress_pubkey(bytes.fromhex(pubkey_hex))
        return cls.pubkey_hash_to_address(hash160(compress_pubkey(point)))

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    @property
    def wif(self) -> str:
        """Clé privée au format WIF compressé (Base58Check)."""
        payload = self.private_key.to_bytes(32, "big") + WIF_COMPRESSED_FLAG
        return base58check_encode(WIF_VERSION, payload)

    # ------------------------------------------------------------------
    # Utilitaires
    # ------------------------------------------------------------------

    @staticmethod
    def is_valid_address(address: str) -> bool:
        """Vérifie le format et le checksum d'une adresse."""
        if not isinstance(address, str) or not (25 <= len(address) <= 40):
            return False
        try:
            version, payload = base58check_decode(address)
        except Exception:
            return False
        return version == ADDRESS_VERSION and len(payload) == 20

    def to_dict(self, include_private: bool = False) -> dict:
        data = {"address": self.address, "public_key": self.public_key_hex}
        if include_private:
            data["private_key"] = format(self.private_key, "064x")
            data["wif"] = self.wif
        return data

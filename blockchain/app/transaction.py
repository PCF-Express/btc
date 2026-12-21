# -*- coding: utf-8 -*-
"""
transaction.py — Transactions au modèle UTXO, signées en ECDSA secp256k1.

Chaque entrée dépense un UTXO (outpoint = (txid, index)) et porte :
  * la clé publique du propriétaire, et
  * une signature ECDSA du digest de la transaction (sérialisation
    canonique sans les signatures), comme le ScriptSig de Bitcoin.

Le txid est le double SHA-256 de la sérialisation canonique sans signatures.
Les signatures sont encodées en DER puis hexadécimales.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .crypto import (
    InvalidSignatureError,
    decompress_pubkey,
    hash256,
    signature_from_der,
    signature_to_der,
    sign,
    verify,
)
from .wallet import Wallet

COINBASE_TXID = "0" * 64
COINBASE_VOUT = -1


@dataclass
class TxInput:
    """Référence à un UTXO dépensé, avec preuve de propriété (clé + signature)."""

    txid: str
    vout: int
    pubkey: str = ""       # clé publique compressée (hex), vide pour coinbase
    signature: str = ""    # signature DER hexadécimale, vide pour coinbase

    @property
    def outpoint(self) -> Tuple[str, int]:
        return (self.txid, self.vout)

    @property
    def is_coinbase(self) -> bool:
        return self.txid == COINBASE_TXID and self.vout == COINBASE_VOUT

    def to_dict(self) -> dict:
        return {"txid": self.txid, "vout": self.vout,
                "pubkey": self.pubkey, "signature": self.signature}


@dataclass
class TxOutput:
    """Montant envoyé à une adresse (en unités entières, « satoshis »)."""

    address: str
    amount: int

    def to_dict(self) -> dict:
        return {"address": self.address, "amount": self.amount}


@dataclass
class Transaction:
    """Transaction : entrées signées + sorties + frais implicites."""

    inputs: List[TxInput] = field(default_factory=list)
    outputs: List[TxOutput] = field(default_factory=list)
    timestamp: int = field(default_factory=lambda: int(time.time()))

    # ------------------------------------------------------------------
    # Sérialisation canonique
    # ------------------------------------------------------------------

    def serialize(self, include_signatures: bool = True) -> str:
        """Sérialisation canonique (JSON trié, séparateurs compacts).

        Avec include_signatures=False, on obtient exactement le message
        qui est signé — toutes les signatures sont vides.
        """
        return json.dumps({
            "inputs": [txin.to_dict() if include_signatures else
                       {**txin.to_dict(), "signature": ""} for txin in self.inputs],
            "outputs": [txout.to_dict() for txout in self.outputs],
            "timestamp": self.timestamp,
        }, sort_keys=True, separators=(",", ":"))

    @property
    def txid(self) -> str:
        """Identifiant = hash256 de la sérialisation complète (avec signatures)."""
        return hash256(self.serialize().encode("utf-8")).hex()

    @property
    def signing_digest(self) -> bytes:
        """Le haché de 32 octets réellement signé par chaque entrée."""
        return hash256(self.serialize(include_signatures=False).encode("utf-8"))

    # ------------------------------------------------------------------
    # Chiffres
    # ------------------------------------------------------------------

    @property
    def total_out(self) -> int:
        return sum(o.amount for o in self.outputs)

    @property
    def fee(self) -> int:
        """Frais = somme des entrées − somme des sorties (0 pour coinbase)."""
        if any(i.is_coinbase for i in self.inputs):
            return 0
        input_sum = self.input_sum
        if input_sum is None:
            return 0
        return input_sum - self.total_out

    input_sum: Optional[int] = None  # renseigné par la blockchain (lookup UTXO)

    # ------------------------------------------------------------------
    # Signature / vérification
    # ------------------------------------------------------------------

    def sign_input(self, index: int, wallet: Wallet) -> None:
        """Signe l'entrée index avec la clé privée du portefeuille.

        Vérifie d'abord que l'adresse dérivée de la clé publique du wallet
        correspond bien au contexte (le contrôle ultime est fait par
        verify_input qui compare avec l'adresse du sortant dépensé).
        """
        txin = self.inputs[index]
        if txin.is_coinbase:
            raise ValueError("Une transaction coinbase ne se signe pas")
        if wallet.public_key_hex != txin.pubkey:
            raise ValueError("La clé publique du wallet ne correspond pas à l'entrée")
        digest = self.signing_digest
        r, s = sign(wallet.private_key, digest)
        txin.signature = signature_to_der(r, s).hex()

    def verify_input(self, index: int, expected_address: str) -> bool:
        """Vérifie la signature de l'entrée index par rapport à l'adresse du UTXO.

        1. L'adresse dérivée de la clé publique doit être celle du UTXO dépensé
           (sinon, n'importe qui pourrait signer avec sa propre clé) ;
        2. la signature ECDSA doit être valide sur le digest de la transaction.
        """
        txin = self.inputs[index]
        if txin.is_coinbase:
            return True
        if not txin.pubkey or not txin.signature:
            return False
        try:
            pubkey_point = decompress_pubkey(bytes.fromhex(txin.pubkey))
        except Exception:
            return False
        from .wallet import Wallet as _Wallet
        if _Wallet.address_from_pubkey_hex(txin.pubkey) != expected_address:
            return False
        try:
            r, s = signature_from_der(bytes.fromhex(txin.signature))
        except Exception:
            return False
        return verify(pubkey_point, self.signing_digest, (r, s))

    # ------------------------------------------------------------------
    # Fabriques
    # ------------------------------------------------------------------

    @classmethod
    def coinbase(cls, miner_address: str, amount: int) -> "Transaction":
        """Transaction coinbase : crée de la monnaie pour le mineur."""
        return cls(inputs=[TxInput(txid=COINBASE_TXID, vout=COINBASE_VOUT)],
                   outputs=[TxOutput(address=miner_address, amount=amount)])

    def to_dict(self) -> dict:
        return {"txid": self.txid,
                "inputs": [i.to_dict() for i in self.inputs],
                "outputs": [o.to_dict() for o in self.outputs],
                "timestamp": self.timestamp,
                "fee": self.fee}

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        tx = cls(
            inputs=[TxInput(**i) for i in data["inputs"]],
            outputs=[TxOutput(**o) for o in data["outputs"]],
            timestamp=int(data.get("timestamp", 0)),
        )
        tx.input_sum = data.get("input_sum")
        return tx

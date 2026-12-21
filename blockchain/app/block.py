# -*- coding: utf-8 -*-
"""
block.py — Blocs et preuve de travail (Proof of Work).

En-tête du bloc : index, horodatage, hash du bloc précédent, racine de
Merkle, difficulté, nonce. L'identité du bloc est hash256(en-tête).
Le PoW exige que ce hash commence par `difficulty` zéros hexadécimaux.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List

from .crypto import hash256
from .merkle import merkle_root
from .transaction import Transaction


@dataclass
class Block:
    """Un bloc de la chaîne, avec ses transactions validées et son PoW."""

    index: int
    prev_hash: str
    transactions: List[Transaction] = field(default_factory=list)
    difficulty: int = 3
    nonce: int = 0
    timestamp: int = field(default_factory=lambda: int(time.time()))
    hash: str = ""

    # ------------------------------------------------------------------
    # Sérialisation de l'en-tête
    # ------------------------------------------------------------------

    def header(self, nonce: int = None) -> str:
        """En-tête canonique : le message dont on cherche le hash."""
        if nonce is None:
            nonce = self.nonce
        return (f"{self.index}|{self.timestamp}|{self.prev_hash}|"
                f"{self.merkle_root}|{self.difficulty}|{nonce}")

    @property
    def merkle_root(self) -> str:
        return merkle_root([tx.txid for tx in self.transactions])

    @property
    def block_hash(self) -> str:
        return hash256(self.header().encode("utf-8")).hex()

    # ------------------------------------------------------------------
    # Preuve de travail
    # ------------------------------------------------------------------

    @staticmethod
    def meets_target(block_hash: str, difficulty: int) -> bool:
        """Le hash doit commencer par `difficulty` zéros hexadécimaux."""
        return block_hash.startswith("0" * difficulty)

    def mine(self) -> str:
        """Miner = trouver le nonce tel que hash256(en-tête) soit « petit ».

        Chaque essai a une probabilité de 16^-difficulty de réussir :
        le travail moyen croît exponentiellement avec la difficulté.
        """
        prefix = "0" * self.difficulty
        nonce = 0
        while True:
            candidate = hash256(self.header(nonce).encode("utf-8")).hex()
            if candidate.startswith(prefix):
                self.nonce = nonce
                self.hash = candidate
                return candidate
            nonce += 1

    def is_valid_pow(self) -> bool:
        """Vérifie que le nonce publié satisfait bien la cible actuelle."""
        return self.meets_target(self.block_hash, self.difficulty)

    # ------------------------------------------------------------------
    # Persistance
    # ------------------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "hash": self.hash if self.hash else self.block_hash,
            "merkle_root": self.merkle_root,
            "difficulty": self.difficulty,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        block = cls(
            index=int(data["index"]),
            prev_hash=data["prev_hash"],
            difficulty=int(data["difficulty"]),
            nonce=int(data["nonce"]),
            timestamp=int(data["timestamp"]),
        )
        block.hash = data.get("hash", "")
        block.transactions = [Transaction.from_dict(t) for t in data["transactions"]]
        return block

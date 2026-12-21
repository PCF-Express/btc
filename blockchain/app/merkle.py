# -*- coding: utf-8 -*-
"""
merkle.py — Arbre de Merkle des transactions d'un bloc.

La racine de Merkle résume toutes les transactions en un seul haché :
modifier une seule transaction change la racine, donc l'identité du bloc.
Les nœuds à impairement sont dupliqués (comportement de Bitcoin).
"""

from __future__ import annotations

from typing import List

from .crypto import hash256


def _hash_pair(left: str, right: str) -> str:
    """Hache une paire de nœuds (les hex sont décodés puis concaténés)."""
    return hash256(bytes.fromhex(left) + bytes.fromhex(right)).hex()


def merkle_root(txids: List[str]) -> str:
    """Calcule la racine de Merkle d'une liste de txids.

    Liste vide → racine = hash256(b'') par convention.
    Liste d'un seul élément → cet élément (cas du bloc coinbase unique).
    """
    if not txids:
        return hash256(b"").hex()
    level = list(txids)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])  # duplication du dernier nœud isolé
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(txids: List[str], index: int) -> List[str]:
    """Construit le chemin d'authentification (preuve de Merkle) d'une tx.

    Permet de prouver qu'une transaction appartient au bloc sans
    télécharger toutes les transactions.
    """
    if index < 0 or index >= len(txids):
        raise IndexError("index hors de la liste de transactions")
    level = list(txids)
    proof: List[str] = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling = index ^ 1  # le voisin : pair → +1, impair → −1
        proof.append(level[sibling])
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    return proof


def verify_merkle_proof(txid: str, proof: List[str], index: int, root: str) -> bool:
    """Vérifie une preuve de Merkle : la tx appartient bien à l'arbre."""
    current = txid
    for sibling in proof:
        if index % 2 == 0:
            current = _hash_pair(current, sibling)
        else:
            current = _hash_pair(sibling, current)
        index //= 2
    return current == root

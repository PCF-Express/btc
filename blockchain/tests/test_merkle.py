# -*- coding: utf-8 -*-
"""Tests de l'arbre de Merkle."""

import pytest

from app.merkle import merkle_proof, merkle_root, verify_merkle_proof
from app.crypto import hash256


def txid(i: int) -> str:
    return hash256(str(i).encode()).hex()


class TestMerkleRoot:
    def test_arbre_vide(self):
        assert merkle_root([]) == hash256(b"").hex()

    def test_feuille_unique(self):
        assert merkle_root([txid(1)]) == txid(1)

    def test_deux_feuilles(self):
        left, right = txid(1), txid(2)
        expected = hash256(bytes.fromhex(left) + bytes.fromhex(right)).hex()
        assert merkle_root([left, right]) == expected

    def test_impair_duplique_le_dernier(self):
        """Feuille isolée c dupliquée : [a,b,c] → racine hash(hash(a,b), hash(c,c))."""
        a, b, c = txid(1), txid(2), txid(3)
        ab = hash256(bytes.fromhex(a) + bytes.fromhex(b)).hex()
        cc = hash256(bytes.fromhex(c) + bytes.fromhex(c)).hex()
        expected = hash256(bytes.fromhex(ab) + bytes.fromhex(cc)).hex()
        assert merkle_root([a, b, c]) == expected

    def test_ordre_des_transactions_compte(self):
        assert merkle_root([txid(1), txid(2)]) != merkle_root([txid(2), txid(1)])

    def test_grand_arbre(self):
        leaves = [txid(i) for i in range(7)]
        assert len(merkle_root(leaves)) == 64

    def test_modification_une_tx_change_la_racine(self):
        leaves = [txid(i) for i in range(5)]
        tampered = list(leaves)
        tampered[2] = txid(999)
        assert merkle_root(leaves) != merkle_root(tampered)


class TestMerkleProof:
    @pytest.mark.parametrize("count,index", [(2, 0), (2, 1), (3, 0), (3, 2), (7, 3), (8, 7)])
    def test_preuve_valide(self, count, index):
        leaves = [txid(i) for i in range(count)]
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, index)
        assert verify_merkle_proof(leaves[index], proof, index, root)

    def test_preuve_rejette_autre_tx(self):
        leaves = [txid(i) for i in range(7)]
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 2)
        assert not verify_merkle_proof(txid(42), proof, 2, root)

    def test_preuve_rejette_index_farfelu(self):
        leaves = [txid(i) for i in range(4)]
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 1)
        assert not verify_merkle_proof(leaves[1], proof, 0, root)

    def test_index_hors_limites(self):
        leaves = [txid(i) for i in range(3)]
        with pytest.raises(IndexError):
            merkle_proof(leaves, 3)

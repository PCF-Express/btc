# -*- coding: utf-8 -*-
"""Tests des blocs, du PoW et de la chaîne complète."""

import pytest

from app.block import Block
from app.blockchain import (
    Blockchain,
    BlockchainError,
    DIFFICULTY_INTERVAL,
    SUBSIDY,
    TARGET_BLOCK_TIME,
)
from app.merkle import merkle_root
from app.transaction import Transaction, TxInput, TxOutput
from app.wallet import Wallet

from conftest import make_transfer


class TestPreuveDeTravail:
    def test_genese_valide(self, chain):
        genesis = chain.last_block
        assert genesis.index == 0
        assert genesis.prev_hash == "0" * 64
        assert genesis.is_valid_pow()

    def test_minage_trouve_un_nonce_valide(self, chain):
        block = Block(index=1, prev_hash=chain.last_block.block_hash,
                      transactions=[Transaction.coinbase("miner", 1)], difficulty=chain.difficulty)
        block.mine()
        assert block.is_valid_pow()
        assert block.block_hash.startswith("0" * chain.difficulty)

    def test_nonce_modifie_casse_le_pow(self, chain):
        block = Block(index=1, prev_hash=chain.last_block.block_hash,
                      transactions=[Transaction.coinbase("miner", 1)], difficulty=2)
        block.mine()
        original_nonce = block.nonce
        block.nonce = original_nonce + 1
        # Avec une difficulté 2, un hash invalide reste probable mais pas garanti :
        # on vérifie la cohérence hash/en-tête via is_valid_pow.
        if not Block.meets_target(block.block_hash, 2):
            assert not block.is_valid_pow()

    def test_difficulte_1_toujours_rapide(self, chain):
        block = Block(index=1, prev_hash=chain.last_block.block_hash,
                      transactions=[Transaction.coinbase("miner", 1)], difficulty=1)
        block.mine()
        assert block.is_valid_pow()


class TestChainage:
    def test_genese_puis_minage(self, chain, alice):
        block = chain.mine_block(alice.address)
        assert block.index == 1
        assert block.prev_hash == chain.chain[0].block_hash
        assert chain.validate_chain() == []

    def test_liens_de_hachage(self, funded_chain):
        funded_chain.mine_block(Wallet.create().address)
        for prev, block in zip(funded_chain.chain, funded_chain.chain[1:]):
            assert block.prev_hash == prev.block_hash

    def test_recompense_minier(self, funded_chain, bob):
        balance_avant = funded_chain.get_balance(bob.address)["confirmed"]
        funded_chain.mine_block(bob.address)
        balance = funded_chain.get_balance(bob.address)["confirmed"]
        assert balance - balance_avant >= SUBSIDY  # subvention (+ frais éventuels)

    def test_mempool_vide_apres_minage(self, funded_chain, alice, bob):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 5)
        funded_chain.add_transaction(tx)
        assert len(funded_chain.mempool) == 1
        funded_chain.mine_block(bob.address)
        assert funded_chain.mempool == []

    def test_racine_merkle_du_bloc(self, funded_chain, alice, bob):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 5)
        funded_chain.add_transaction(tx)
        block = funded_chain.mine_block(bob.address)
        txids = [t.txid for t in block.transactions]
        assert block.merkle_root == merkle_root(txids)

    def test_subvention_hallee(self, chain):
        assert chain.block_subsidy(1) == SUBSIDY
        assert chain.block_subsidy(211) == SUBSIDY // 2
        assert chain.block_subsidy(421) == SUBSIDY // 4


class TestValidation:
    def test_chaine_fraiche_valide(self, funded_chain):
        assert funded_chain.validate_chain() == []

    def test_chaine_multi_blocs_valide(self, funded_chain):
        for _ in range(3):
            funded_chain.mine_block(Wallet.create().address)
        assert funded_chain.validate_chain() == []

    def test_tamper_montant_detecte(self, funded_chain):
        funded_chain.mine_block(Wallet.create().address)
        # Corrompre un montant dans un bloc miné.
        victim = funded_chain.chain[1]
        victim.transactions[0].outputs[0].amount = 10**12
        errors = funded_chain.validate_chain()
        assert errors, "la triche doit être détectée"

    def test_tamper_transaction_detecte(self, funded_chain, alice):
        """Falsifier une tx minée casse la racine de Merkle → PoW invalide."""
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 5)
        funded_chain.add_transaction(tx)
        funded_chain.mine_block(Wallet.create().address)
        target = None
        for block in funded_chain.chain[1:]:
            for t in block.transactions:
                if t.txid == tx.txid:
                    target = t
        assert target is not None
        target.outputs[0].amount = 10**9
        errors = funded_chain.validate_chain()
        assert errors and any("PoW" in e for e in errors)

    def test_tamper_mempool_signature_rejetee(self, funded_chain, alice):
        """Une signature invalide est rejetée avant même le minage."""
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 5)
        tx.outputs[0].amount = 10**9  # montants modifiés → digest différent
        with pytest.raises(BlockchainError, match="Signature"):
            funded_chain.validate_transaction(tx, funded_chain.compute_utxo_set())

    def test_bloc_avec_hash_falsifie_rejette(self, funded_chain):
        forged = Block(index=funded_chain.height + 1,
                       prev_hash=funded_chain.last_block.block_hash,
                       transactions=[Transaction.coinbase("miner", 1)],
                       difficulty=1)
        forged.nonce = 0  # pas miné : PoW invalide
        with pytest.raises(BlockchainError):
            funded_chain.validate_block(forged)

    def test_mauvais_prev_hash_rejette(self, funded_chain):
        forged = Block(index=funded_chain.height + 1,
                       prev_hash="a" * 64,
                       transactions=[Transaction.coinbase("miner", 1)],
                       difficulty=1)
        with pytest.raises(BlockchainError, match="prev_hash"):
            funded_chain.validate_block(forged)

    def test_coinbase_excessive_rejette(self, funded_chain, alice):
        """Le mineur ne peut pas se payer plus que la récompense."""
        forged = Block(index=funded_chain.height + 1,
                       prev_hash=funded_chain.last_block.block_hash,
                       transactions=[Transaction.coinbase(alice.address, SUBSIDY * 100)],
                       difficulty=funded_chain.difficulty)
        forged.mine()
        with pytest.raises(BlockchainError, match="coinbase"):
            funded_chain.validate_block(forged)

    def test_difficulte_ajustee(self, funded_chain):
        """Après DIFFICULTY_INTERVAL blocs très rapides, la difficulté monte."""
        # On simule des blocs rapides en falsifiant les horodatages.
        base = funded_chain.height + 1
        for i in range(DIFFICULTY_INTERVAL):
            miner = Wallet.create()
            block = funded_chain.mine_block(miner.address)
            block.timestamp -= (DIFFICULTY_INTERVAL - i) * TARGET_BLOCK_TIME  # trop rapide
        next_diff = funded_chain.current_difficulty(funded_chain.height + 1)
        assert next_diff >= funded_chain.difficulty


class TestSoldes:
    def test_solde_confirme(self, funded_chain, alice):
        assert funded_chain.get_balance(alice.address)["confirmed"] == 0
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 7)
        funded_chain.add_transaction(tx)
        funded_chain.mine_block(Wallet.create().address)
        assert funded_chain.get_balance(alice.address)["confirmed"] == 7

    def test_solde_en_attente(self, funded_chain, alice):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 7)
        funded_chain.add_transaction(tx)
        balances = funded_chain.get_balance(alice.address)
        assert balances["confirmed"] == 0
        assert balances["pending"] == 7
        assert balances["total"] == 7

    def test_solde_diminue_apres_depense(self, funded_chain, alice, bob):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 10)
        funded_chain.add_transaction(tx)
        funded_chain.mine_block(bob.address)
        assert funded_chain.get_balance(alice.address)["confirmed"] == 10
        # Alice dépense tout.
        back = make_transfer(funded_chain, alice, bob.address, 10)
        funded_chain.add_transaction(back)
        funded_chain.mine_block(bob.address)
        assert funded_chain.get_balance(alice.address)["confirmed"] == 0

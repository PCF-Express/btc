# -*- coding: utf-8 -*-
"""Tests des transactions : signature ECDSA réelle, anti-fraude, txid."""

import pytest

from app.blockchain import BlockchainError
from app.crypto import sha256
from app.transaction import COINBASE_TXID, Transaction, TxInput, TxOutput

from conftest import make_transfer


class TestSignatureDesTransactions:
    def test_transaction_valide_passe(self, funded_chain, alice):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 10)
        assert tx.txid
        utxos = funded_chain.compute_utxo_set()
        funded_chain.validate_transaction(tx, utxos)  # ne lève rien

    def test_signature_manquante_rejette(self, funded_chain, alice):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 10)
        for txin in tx.inputs:
            txin.signature = ""
        with pytest.raises(BlockchainError, match="Signature"):
            funded_chain.validate_transaction(tx, funded_chain.compute_utxo_set())

    def test_montant_modifie_rejette(self, funded_chain, alice):
        """Modifier le sortant invalide la signature (digest différent)."""
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 10)
        tx.outputs[0].amount = 10_000  # tentative de gonfler le montant
        with pytest.raises(BlockchainError, match="Signature"):
            funded_chain.validate_transaction(tx, funded_chain.compute_utxo_set())

    def test_destinataire_modifie_rejette(self, funded_chain, alice, bob):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 10)
        tx.outputs[0].address = bob.address
        utxos = funded_chain.compute_utxo_set()
        with pytest.raises(BlockchainError):
            funded_chain.validate_transaction(tx, utxos)

    def test_fausse_identite_rejette(self, funded_chain, alice, bob):
        """Bob ne peut pas dépenser les fonds d'Alice, même en signant."""
        # Alice envoie à Bob ; puis Bob tente de re-dépenser ce UTXO.
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 10)
        funded_chain.add_transaction(tx)
        block = funded_chain.mine_block(bob.address)

        stolen = Transaction(
            inputs=[TxInput(txid=tx.txid, vout=0, pubkey=bob.public_key_hex)],
            outputs=[TxOutput(address=bob.address, amount=10)],
        )
        for i in range(len(stolen.inputs)):
            stolen.sign_input(i, bob)  # signature de Bob, clé de Bob
        with pytest.raises(BlockchainError, match="Signature"):
            funded_chain.validate_transaction(stolen, funded_chain.compute_utxo_set())

    def test_double_depense_dans_mempool_rejette(self, funded_chain, alice, bob):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 5)
        funded_chain.add_transaction(tx)
        # Mêmes entrées, destinataire différent.
        double = Transaction(
            inputs=[TxInput(txid=txin.txid, vout=txin.vout, pubkey=funded_chain.miner.public_key_hex)
                    for txin in tx.inputs],
            outputs=[TxOutput(address=bob.address, amount=5)],
        )
        for i in range(len(double.inputs)):
            double.sign_input(i, funded_chain.miner)
        with pytest.raises(BlockchainError, match="Conflit"):
            funded_chain.add_transaction(double)

    def test_utxo_inexistant_rejette(self, funded_chain, alice):
        tx = Transaction(
            inputs=[TxInput(txid="f" * 64, vout=0, pubkey=funded_chain.miner.public_key_hex)],
            outputs=[TxOutput(address=alice.address, amount=1)],
        )
        for i in range(len(tx.inputs)):
            tx.sign_input(i, funded_chain.miner)
        with pytest.raises(BlockchainError, match="UTXO"):
            funded_chain.add_transaction(tx)

    def test_sorties_invalides(self, funded_chain, alice):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 5)
        tx.outputs = [TxOutput(address=alice.address, amount=0)]
        with pytest.raises(BlockchainError, match="Montant"):
            funded_chain.validate_transaction(tx, funded_chain.compute_utxo_set())

    def test_coinbase_ne_signe_pas(self, alice):
        coinbase = Transaction.coinbase(alice.address, 100)
        with pytest.raises(ValueError):
            coinbase.sign_input(0, alice)


class TestTxid:
    def test_txid_stable(self, funded_chain, alice):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 1)
        assert tx.txid == tx.txid

    def test_txid_change_avec_les_sorties(self, funded_chain, alice, bob):
        tx1 = make_transfer(funded_chain, funded_chain.miner, alice.address, 1)
        tx2 = make_transfer(funded_chain, funded_chain.miner, alice.address, 1)
        tx2.outputs[0].address = bob.address
        assert tx1.txid != tx2.txid

    def test_coinbase_outpoint(self, alice):
        coinbase = Transaction.coinbase(alice.address, 100)
        assert coinbase.inputs[0].txid == COINBASE_TXID
        assert coinbase.inputs[0].is_coinbase

    def test_aller_retour_serialisation(self, funded_chain, alice):
        tx = make_transfer(funded_chain, funded_chain.miner, alice.address, 3)
        clone = Transaction.from_dict(tx.to_dict())
        assert clone.txid == tx.txid

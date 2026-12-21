# -*- coding: utf-8 -*-
"""Configuration pytest : chemin d'import et fixtures partagées."""

import os
import sys

# Rendre le paquet `app` importable depuis le dossier blockchain/,
# et `conftest` importable comme module depuis les fichiers de test.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

from app.blockchain import Blockchain
from app.transaction import Transaction, TxInput, TxOutput
from app.wallet import Wallet


@pytest.fixture
def chain() -> Blockchain:
    """Chaîne neuve (genèse uniquement) pour chaque test."""
    return Blockchain()


@pytest.fixture
def funded_chain(chain: Blockchain) -> Blockchain:
    """Chaîne dont le bloc 1 crédite un mineur riche (50 unités)."""
    miner = Wallet.create()
    chain.mine_block(miner.address)
    chain.miner = miner  # noqa: attribute libre pour les tests
    return chain


@pytest.fixture
def alice() -> Wallet:
    return Wallet.create()


@pytest.fixture
def bob() -> Wallet:
    return Wallet.create()


def make_transfer(funded: Blockchain, sender: Wallet, recipient: str,
                  amount: int, fee: int = 0) -> Transaction:
    """Construit et signe un transfert depuis les UTXO du sender."""
    utxos = funded.compute_utxo_set()
    mine = [(op, out) for op, out in utxos.items() if out[0] == sender.address]
    selected, gathered = [], 0
    for op, (_, value) in sorted(mine, key=lambda x: -x[1][1]):
        selected.append(op)
        gathered += value
        if gathered >= amount + fee:
            break
    assert gathered >= amount + fee, "fixture : le mineur n'a pas assez de fonds"
    change = gathered - amount - fee
    outputs = [TxOutput(address=recipient, amount=amount)]
    if change > 0:
        outputs.append(TxOutput(address=sender.address, amount=change))
    tx = Transaction(inputs=[TxInput(txid=op[0], vout=op[1], pubkey=sender.public_key_hex)
                             for op in selected],
                     outputs=outputs)
    for i in range(len(tx.inputs)):
        tx.sign_input(i, sender)
    return tx

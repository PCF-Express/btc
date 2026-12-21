# -*- coding: utf-8 -*-
"""Tests de la persistance JSON (sauvegarde atomique, rechargement, détection de fraude)."""

import json
import os

import pytest

from app import storage
from app.blockchain import Blockchain
from app.storage import StorageError, exists, load_blockchain, save_blockchain
from app.wallet import Wallet

from conftest import make_transfer


@pytest.fixture
def data_file(tmp_path):
    return str(tmp_path / "chain_data.json")


class TestPersistance:
    def test_sauvegarde_puis_rechargement(self, data_file):
        bc = Blockchain()
        miner = Wallet.create()
        bc.mine_block(miner.address)
        tx = make_transfer(bc, miner, Wallet.create().address, 5)
        bc.add_transaction(tx)
        bc.mine_block(Wallet.create().address)

        path = save_blockchain(bc, data_file)
        assert path == data_file
        assert os.path.exists(data_file)

        loaded = load_blockchain(data_file)
        assert loaded.height == bc.height
        assert [b.block_hash for b in loaded.chain] == [b.block_hash for b in bc.chain]
        assert loaded.validate_chain() == []

    def test_le_fichier_est_du_json_valide(self, data_file):
        bc = Blockchain()
        save_blockchain(bc, data_file)
        with open(data_file, encoding="utf-8") as handle:
            data = json.load(handle)
        assert data["chain"][0]["index"] == 0
        assert "height" in data and "chain" in data

    def test_fichier_absent_leve(self, tmp_path):
        with pytest.raises(StorageError):
            load_blockchain(str(tmp_path / "inexistant.json"))

    def test_json_corrompu_leve(self, tmp_path):
        path = str(tmp_path / "broken.json")
        with open(path, "w") as handle:
            handle.write("{ceci n'est pas du json")
        with pytest.raises(StorageError):
            load_blockchain(path)

    def test_json_valide_mais_chaine_falsifiee_leve(self, data_file):
        bc = Blockchain()
        bc.mine_block(Wallet.create().address)
        save_blockchain(bc, data_file)
        with open(data_file, encoding="utf-8") as handle:
            data = json.load(handle)
        # On modifie un montant en réécrivant le fichier (comme un attaquant).
        data["chain"][1]["transactions"][0]["outputs"][0]["amount"] = 10**12
        with open(data_file, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        with pytest.raises(StorageError, match="invalide"):
            load_blockchain(data_file)

    def test_ecriture_atomique_sans_fichier_temporaire_restant(self, data_file):
        bc = Blockchain()
        save_blockchain(bc, data_file)
        leftovers = [f for f in os.listdir(os.path.dirname(data_file)) if f.endswith(".tmp")]
        assert leftovers == []

    def test_exists(self, data_file):
        assert not exists(data_file)
        save_blockchain(Blockchain(), data_file)
        assert exists(data_file)

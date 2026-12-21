# -*- coding: utf-8 -*-
"""Tests d'intégration de l'API FastAPI (client de test, workflow complet)."""

import os

import pytest
from fastapi.testclient import TestClient

import app.api as api_module
from app.api import app
from app.blockchain import SUBSIDY


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Client API isolé : la persistance pointe vers un fichier temporaire."""
    data_file = str(tmp_path / "api_chain.json")
    monkeypatch.setenv("BLOCKCHAIN_DATA_FILE", data_file)
    monkeypatch.setattr(api_module, "blockchain", None)  # force un rechargement
    with TestClient(app) as test_client:
        yield test_client
    if os.path.exists(data_file):
        os.unlink(data_file)


def mine_block(client, address):
    response = client.post("/mine", json={"miner_address": address})
    assert response.status_code == 200, response.text
    return response.json()


def test_endpoints_documentes(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200
    paths = response.json()["paths"]
    for expected in ["/wallets", "/wallets/{address}", "/transactions",
                     "/mempool", "/mine", "/chain", "/chain/validate",
                     "/blocks/{height}", "/stats"]:
        assert expected in paths


class TestWallets:
    def test_crea_wallet_renvoie_cles_une_fois(self, client):
        response = client.post("/wallets")
        assert response.status_code == 200
        data = response.json()
        assert data["address"].startswith("1")
        assert len(data["private_key"]) == 64
        assert data["wif"]

    def test_solde_inconnu_404(self, client):
        response = client.get("/wallets/1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
        assert response.status_code == 404

    def test_adresse_invalide_400(self, client):
        assert client.get("/wallets/pas-une-adresse").status_code == 400


class TestWorkflowComplet:
    def test_cycle_wallet_mine_transfert_mine(self, client):
        # 1. Créer deux wallets.
        richard = client.post("/wallets").json()
        paul = client.post("/wallets").json()

        # 2. Richard mine : il reçoit la subvention.
        mine_block(client, richard["address"])
        balance = client.get(f"/wallets/{richard['address']}").json()
        assert balance["confirmed"] > 0

        # 3. Richard envoie 10 unités à Paul (clé privée côté client).
        response = client.post("/transactions", json={
            "private_key": richard["private_key"],
            "to_address": paul["address"],
            "amount": 10,
            "fee": 0,
        })
        assert response.status_code == 200, response.text
        txid = response.json()["txid"]

        # 4. La tx attend dans le mempool, solde « pending » pour Paul.
        mempool = client.get("/mempool").json()
        assert mempool["count"] == 1
        paul_balance = client.get(f"/wallets/{paul['address']}").json()
        assert paul_balance["pending"] == 10

        # 5. Paul mine le bloc contenant la tx : les soldes se confirment.
        #    Il reçoit en plus la subvention de bloc (50 unités).
        mine_block(client, paul["address"])
        assert client.get("/mempool").json()["count"] == 0
        paul_balance = client.get(f"/wallets/{paul['address']}").json()
        assert paul_balance["confirmed"] == SUBSIDY + 10

        # 6. La chaîne complète est valide.
        validation = client.get("/chain/validate").json()
        assert validation["valid"] is True
        assert validation["errors"] == []

        # 7. La transaction est bien dans un bloc de la chaîne.
        chain = client.get("/chain").json()
        txids_in_chain = [t["txid"] for b in chain["chain"] for t in b["transactions"]]
        assert txid in txids_in_chain

    def test_fonds_insuffisants_400(self, client):
        wallet = client.post("/wallets").json()
        dest = client.post("/wallets").json()
        response = client.post("/transactions", json={
            "private_key": wallet["private_key"],
            "to_address": dest["address"],
            "amount": 999_999,
        })
        assert response.status_code == 400
        assert "insuffisants" in response.json()["detail"].lower()

    def test_cle_privee_invalide_400(self, client):
        dest = client.post("/wallets").json()
        response = client.post("/transactions", json={
            "private_key": "zz" * 32,
            "to_address": dest["address"],
            "amount": 1,
        })
        assert response.status_code == 400

    def test_adresse_destinataire_invalide_400(self, client):
        wallet = client.post("/wallets").json()
        mine_block(client, wallet["address"])
        response = client.post("/transactions", json={
            "private_key": wallet["private_key"],
            "to_address": "adresse-invalide",
            "amount": 1,
        })
        assert response.status_code == 400


class TestValidationEtFraude:
    def test_transaction_avec_mauvaise_cle_rejetee(self, client):
        """La tx signée avec la mauvaise clé est refusée au broadcast."""
        richard = client.post("/wallets").json()
        paul = client.post("/wallets").json()
        mine_block(client, richard["address"])

        # On forge une tx signée par Paul dépensant les fonds de Richard.
        forged = {
            "inputs": [{"txid": None, "vout": 0, "pubkey": paul["public_key"], "signature": "aa"}],
            "outputs": [{"address": paul["address"], "amount": 1}],
            "timestamp": 0,
        }
        # txid réel du UTXO de Richard :
        chain = client.get("/chain").json()
        coinbase = chain["chain"][1]["transactions"][0]
        forged["inputs"][0]["txid"] = coinbase["txid"]

        response = client.post("/transactions/raw", json={"transaction": forged})
        assert response.status_code == 422

    def test_double_depense_rejetee(self, client):
        wallet = client.post("/wallets").json()
        a = client.post("/wallets").json()
        b = client.post("/wallets").json()
        mine_block(client, wallet["address"])

        first = client.post("/transactions", json={
            "private_key": wallet["private_key"], "to_address": a["address"], "amount": 5})
        assert first.status_code == 200

        second = client.post("/transactions", json={
            "private_key": wallet["private_key"], "to_address": b["address"], "amount": 5})
        assert second.status_code == 422  # même UTXO déjà engagé dans le mempool

    def test_chaine_reste_valide_apres_plusieurs_blocs(self, client):
        for _ in range(3):
            wallet = client.post("/wallets").json()
            mine_block(client, wallet["address"])
        validation = client.get("/chain/validate").json()
        assert validation["valid"] is True

    def test_bloc_par_hauteur(self, client):
        wallet = client.post("/wallets").json()
        mine_block(client, wallet["address"])
        response = client.get("/blocks/1")
        assert response.status_code == 200
        block = response.json()
        assert block["index"] == 1
        assert block["transactions"][0]["inputs"][0]["txid"] == "0" * 64
        assert client.get("/blocks/999").status_code == 404

    def test_stats(self, client):
        wallet = client.post("/wallets").json()
        mine_block(client, wallet["address"])
        stats = client.get("/stats").json()
        assert stats["height"] >= 1
        assert stats["difficulty"] >= 1
        assert stats["total_transactions"] >= 2

    def test_mineur_invalide_400(self, client):
        assert client.post("/mine", json={"miner_address": "n'importe quoi"}).status_code == 400

# -*- coding: utf-8 -*-
"""
api.py — API REST FastAPI de la blockchain.

Lancement :
    cd blockchain && uvicorn app.api:app --reload

Endpoints :
    POST /wallets                      → créer un portefeuille
    GET  /wallets                      → lister les adresses connues
    GET  /wallets/{address}            → solde confirmé/en attente
    POST /transactions                 → créer, signer et diffuser une tx
    GET  /mempool                      → transactions en attente
    POST /mine                         → miner un bloc
    GET  /chain                        → toute la chaîne
    GET  /chain/validate               → revalider toute la chaîne
    GET  /blocks/{height}              → un bloc précis
    GET  /stats                        → statistiques réseau
"""

from __future__ import annotations

import os
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import storage
from .blockchain import Blockchain, BlockchainError
from .transaction import Transaction, TxInput, TxOutput
from .wallet import Wallet

app = FastAPI(
    title="Cryptohub Blockchain API",
    description="Blockchain pédagogique : secp256k1, Merkle, PoW, UTXO.",
    version="1.0.0",
)

# ---------------------------------------------------------------------------
# État global (rechargé depuis le JSON si un fichier existe déjà)
# ---------------------------------------------------------------------------

blockchain: Blockchain = None  # type: ignore[assignment]


def get_blockchain() -> Blockchain:
    """Charge la chaîne au premier accès (auto-persistance)."""
    global blockchain
    if blockchain is None:
        try:
            blockchain = storage.load_blockchain()
        except storage.StorageError:
            blockchain = Blockchain()
    return blockchain


def persist(blockchain: Blockchain) -> None:
    try:
        storage.save_blockchain(blockchain)
    except storage.StorageError as exc:  # pragma: no cover - I/O
        raise HTTPException(status_code=500, detail=str(exc))


# ---------------------------------------------------------------------------
# Modèles de requête
# ---------------------------------------------------------------------------

class TransactionRequest(BaseModel):
    """Création d'une transaction : on signe côté serveur avec la clé fournie."""

    private_key: str = Field(..., description="Clé privée hexadécimale de l'expéditeur")
    to_address: str = Field(..., description="Adresse du destinataire")
    amount: int = Field(..., gt=0, description="Montant en unités internes")
    fee: int = Field(0, ge=0, description="Frais pour le mineur")


class MineRequest(BaseModel):
    miner_address: str = Field(..., description="Adresse recevant la récompense")


class RawTransactionRequest(BaseModel):
    """Diffusion d'une transaction déjà signée (sérialisée en JSON)."""

    transaction: dict


# ---------------------------------------------------------------------------
# Portefeuilles
# ---------------------------------------------------------------------------

@app.post("/wallets", tags=["wallets"], summary="Créer un portefeuille")
def create_wallet():
    wallet = Wallet.create()
    return {
        "message": "Conservez la clé privée : elle ne sera plus jamais affichée.",
        **wallet.to_dict(include_private=True),
    }


@app.get("/wallets", tags=["wallets"], summary="Lister les adresses connues")
def list_wallets():
    bc = get_blockchain()
    addresses = sorted({o.address for b in bc.chain for t in b.transactions for o in t.outputs})
    return {"count": len(addresses), "addresses": addresses}


@app.get("/wallets/{address}", tags=["wallets"], summary="Solde d'une adresse")
def wallet_balance(address: str):
    if not Wallet.is_valid_address(address):
        raise HTTPException(status_code=400, detail="Adresse invalide")
    bc = get_blockchain()
    balance = bc.get_balance(address)
    if balance["total"] == 0:
        raise HTTPException(status_code=404, detail="Adresse inconnue sur cette chaîne")
    return {"address": address, **balance}


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------

def _build_and_sign_transaction(bc: Blockchain, private_key_hex: str,
                                to_address: str, amount: int, fee: int) -> Transaction:
    if not Wallet.is_valid_address(to_address):
        raise HTTPException(status_code=400, detail="Adresse du destinataire invalide")
    try:
        wallet = Wallet.from_private_key(int(private_key_hex, 16))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Clé privée invalide : {exc}")

    utxos = bc.compute_utxo_set()
    mine = [(outpoint, out) for outpoint, out in utxos.items() if out[0] == wallet.address]
    # Les plus gros UTXO d'abord (stratégie simple de sélection).
    mine.sort(key=lambda item: item[1][1], reverse=True)

    total_needed = amount + fee
    selected, gathered = [], 0
    for outpoint, (_, value) in mine:
        selected.append(outpoint)
        gathered += value
        if gathered >= total_needed:
            break
    if gathered < total_needed:
        raise HTTPException(status_code=400,
                            detail=f"Fonds insuffisants : disponible {gathered}, requis {total_needed}")

    change = gathered - total_needed
    outputs = [TxOutput(address=to_address, amount=amount)]
    if change > 0:
        outputs.append(TxOutput(address=wallet.address, amount=change))

    tx = Transaction(
        inputs=[TxInput(txid=txid, vout=vout, pubkey=wallet.public_key_hex)
                for txid, vout in selected],
        outputs=outputs,
    )
    for i in range(len(tx.inputs)):
        tx.sign_input(i, wallet)
    return tx


@app.post("/transactions", tags=["transactions"], summary="Créer, signer et diffuser une transaction")
def create_transaction(request: TransactionRequest):
    bc = get_blockchain()
    tx = _build_and_sign_transaction(bc, request.private_key, request.to_address,
                                     request.amount, request.fee)
    try:
        txid = bc.add_transaction(tx)
    except BlockchainError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    persist(bc)
    return {"message": "Transaction ajoutée au mempool", "txid": txid,
            "transaction": tx.to_dict()}


@app.post("/transactions/raw", tags=["transactions"], summary="Diffuser une transaction déjà signée")
def broadcast_raw(request: RawTransactionRequest):
    bc = get_blockchain()
    try:
        tx = Transaction.from_dict(request.transaction)
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Transaction malformée : {exc}")
    try:
        txid = bc.add_transaction(tx)
    except BlockchainError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    persist(bc)
    return {"message": "Transaction ajoutée au mempool", "txid": txid}


@app.get("/mempool", tags=["transactions"], summary="Transactions en attente")
def mempool():
    bc = get_blockchain()
    return {"count": len(bc.mempool), "transactions": [tx.to_dict() for tx in bc.mempool]}


# ---------------------------------------------------------------------------
# Minage et chaîne
# ---------------------------------------------------------------------------

@app.post("/mine", tags=["mining"], summary="Miner un bloc (preuve de travail)")
def mine(request: MineRequest):
    if not Wallet.is_valid_address(request.miner_address):
        raise HTTPException(status_code=400, detail="Adresse du mineur invalide")
    bc = get_blockchain()
    try:
        block = bc.mine_block(request.miner_address)
    except BlockchainError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    persist(bc)
    return {"message": f"Bloc {block.index} miné", "block": block.to_dict(),
            "hash": block.block_hash, "nonce": block.nonce,
            "difficulty": block.difficulty}


@app.get("/chain", tags=["chain"], summary="Toute la chaîne")
def full_chain():
    bc = get_blockchain()
    return bc.to_dict()


@app.get("/chain/validate", tags=["chain"], summary="Revalider toute la chaîne")
def validate_chain():
    bc = get_blockchain()
    errors = bc.validate_chain()
    return {"valid": not errors, "errors": errors, "height": bc.height}


@app.get("/blocks/{height}", tags=["chain"], summary="Un bloc précis")
def get_block(height: int):
    bc = get_blockchain()
    if height < 0 or height >= len(bc.chain):
        raise HTTPException(status_code=404, detail="Bloc inexistant")
    block = bc.chain[height]
    return {**block.to_dict(),
            "merkle_proof_example": _example_proof(block.index)}


def _example_proof(height: int) -> Optional[dict]:
    """Petit bonus pédagogique : une preuve de Merkle du bloc demandé."""
    bc = get_blockchain()
    from .merkle import merkle_proof, verify_merkle_proof
    block = bc.chain[height]
    txids = [tx.txid for tx in block.transactions]
    if len(txids) < 2:
        return None
    index = len(txids) - 1
    proof = merkle_proof(txids, index)
    return {"txid": txids[index], "index": index, "proof": proof,
            "valid": verify_merkle_proof(txids[index], proof, index, block.merkle_root)}


@app.get("/stats", tags=["chain"], summary="Statistiques réseau")
def stats():
    bc = get_blockchain()
    total_tx = sum(len(b.transactions) for b in bc.chain)
    last = bc.last_block
    return {"height": bc.height, "difficulty": bc.difficulty,
            "last_block_hash": last.block_hash,
            "total_transactions": total_tx,
            "mempool_size": len(bc.mempool),
            "next_subsidy": bc.block_subsidy(bc.height + 1)}

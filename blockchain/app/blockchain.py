# -*- coding: utf-8 -*-
"""
blockchain.py — La chaîne : mempool, minage, validation intégrale, UTXO.

Règles implémentées (à la manière simplifiée de Bitcoin) :
  * modèle UTXO : chaque entrée dépense un sortant non encore dépensé ;
  * la transaction coinbase crée la récompense (subvention + frais) ;
  * la subvention est divisée par deux tous les HALVING_INTERVAL blocs ;
  * la difficulté s'ajuste tous les DIFFICULTY_INTERVAL blocs pour viser
    un intervalle cible de TARGET_BLOCK_TIME secondes par bloc ;
  * validate_chain() rejoue toutes les règles : liens, PoW, racines de
    Merkle, signatures ECDSA, double-dépenses, montants.
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional, Set, Tuple

from .block import Block
from .transaction import COINBASE_TXID, Transaction

# Paramètres réseau (volontairement petits pour rester pédagogiques et rapides)
GENESIS_PREV_HASH = "0" * 64
GENESIS_MESSAGE = "Cryptohub · le bloc fondateur"
INITIAL_DIFFICULTY = 3
MAX_DIFFICULTY = 6
DIFFICULTY_INTERVAL = 8          # ajustement tous les 8 blocs
TARGET_BLOCK_TIME = 20           # secondes visées entre deux blocs
SUBSIDY = 50_0000_0000           # 50 « cryptos » en unités internes
HALVING_INTERVAL = 210
MIN_FEE = 0                      # pédagogique : frais à 0 autorisés
MAX_MEMPOOL = 10_000


class BlockchainError(Exception):
    """Règle de consensus violée."""


class Blockchain:
    """La chaîne de blocs complète, avec mempool et index UTXO en mémoire."""

    def __init__(self, difficulty: int = INITIAL_DIFFICULTY):
        self.difficulty = difficulty
        self.chain: List[Block] = []
        self.mempool: List[Transaction] = []
        self._build_genesis()

    # ------------------------------------------------------------------
    # Genèse
    # ------------------------------------------------------------------

    def _build_genesis(self) -> None:
        genesis_tx = Transaction.coinbase("genesis", 0)
        genesis = Block(index=0, prev_hash=GENESIS_PREV_HASH,
                        transactions=[genesis_tx], difficulty=self.difficulty)
        genesis.mine()
        self.chain = [genesis]

    # ------------------------------------------------------------------
    # Index UTXO
    # ------------------------------------------------------------------

    def compute_utxo_set(self) -> Dict[Tuple[str, int], Tuple[str, int]]:
        """Rejoue la chaîne et renvoie {outpoint: (adresse, montant)}."""
        utxos: Dict[Tuple[str, int], Tuple[str, int]] = {}
        for block in self.chain:
            for tx in block.transactions:
                for txin in tx.inputs:
                    utxos.pop(txin.outpoint, None)
                txid = tx.txid
                for i, txout in enumerate(tx.outputs):
                    utxos[(txid, i)] = (txout.address, txout.amount)
        return utxos

    def get_balance(self, address: str) -> Dict[str, int]:
        """Solde confirmé + solde en attente (mempool) pour une adresse."""
        utxos = self.compute_utxo_set()
        confirmed = sum(amount for _, (addr, amount) in utxos.items() if addr == address)
        pending = 0
        if self.mempool:
            # On applique les effets du mempool : sortants crédités, UTXO dépensés retirés.
            for tx in self.mempool:
                for txin in tx.inputs:
                    outpoint = txin.outpoint
                    if outpoint in utxos and utxos[outpoint][0] == address:
                        pending -= utxos[outpoint][1]
                for out in tx.outputs:
                    if out.address == address:
                        pending += out.amount
        return {"confirmed": confirmed, "pending": pending, "total": confirmed + pending}

    # ------------------------------------------------------------------
    # Mempool / transactions
    # ------------------------------------------------------------------

    @property
    def height(self) -> int:
        return self.chain[-1].index

    @property
    def last_block(self) -> Block:
        return self.chain[-1]

    def add_transaction(self, tx: Transaction) -> str:
        """Valide une transaction signée puis la place dans le mempool."""
        self.validate_transaction(tx)
        self.mempool.append(tx)
        return tx.txid

    def validate_transaction(self, tx: Transaction, utxos: Optional[dict] = None,
                             check_mempool: bool = True) -> None:
        """Validation complète d'une transaction (hors coinbase).

        check_mempool=False lors de la validation d'un bloc : les transactions
        du mempool y sont inclues et ne doivent pas se faire invalider par
        le contrôle d'antériorité.
        """
        utxos = utxos if utxos is not None else self.compute_utxo_set()
        if not tx.inputs:
            raise BlockchainError("Transaction sans entrée")
        if not tx.outputs:
            raise BlockchainError("Transaction sans sortie")
        for out in tx.outputs:
            if out.amount <= 0:
                raise BlockchainError("Montant de sortie invalide (doit être > 0)")

        seen_outpoints: Set[Tuple[str, int]] = set()
        input_sum = 0
        for i, txin in enumerate(tx.inputs):
            if txin.is_coinbase:
                raise BlockchainError("Une transaction normale ne peut pas être coinbase")
            outpoint = txin.outpoint
            if outpoint in seen_outpoints:
                raise BlockchainError("Entrée dupliquée dans la transaction")
            seen_outpoints.add(outpoint)
            if outpoint not in utxos:
                raise BlockchainError(f"UTXO dépensé inexistant ou déjà dépensé : {outpoint}")
            expected_address, amount = utxos[outpoint]
            if not tx.verify_input(i, expected_address):
                raise BlockchainError(f"Signature ECDSA invalide pour l'entrée {i}")
            input_sum += amount

        if input_sum < tx.total_out:
            raise BlockchainError("Somme des entrées inférieure aux sorties")
        if input_sum - tx.total_out < MIN_FEE:
            raise BlockchainError("Frais insuffisants")

        # Pas de double-dépense avec le mempool déjà présent (hors elle-même).
        mempool_utxos = {txin.outpoint for pending in self.mempool
                         for txin in pending.inputs if pending.txid != tx.txid}
        if check_mempool:
            overlap = seen_outpoints & mempool_utxos
            if overlap:
                raise BlockchainError(f"Conflit avec une transaction en attente : {sorted(overlap)}")

        tx.input_sum = input_sum

    # ------------------------------------------------------------------
    # Minage
    # ------------------------------------------------------------------

    def _assemble_block(self, miner_address: str, index: int) -> Block:
        block_txs = [tx for tx in self.mempool[:MAX_MEMPOOL]]
        fees = 0
        utxos = self.compute_utxo_set()
        for tx in block_txs:
            tx.input_sum = sum(utxos[i.outpoint][1] for i in tx.inputs)
            fees += tx.fee
        reward = self.block_subsidy(index) + fees
        block_txs.insert(0, Transaction.coinbase(miner_address, reward))
        return Block(index=index, prev_hash=self.last_block.block_hash,
                     transactions=block_txs, difficulty=self.current_difficulty(index))

    def current_difficulty(self, index: int) -> int:
        """Difficulté applicable au bloc index (ajustement périodique)."""
        if index < DIFFICULTY_INTERVAL or len(self.chain) < DIFFICULTY_INTERVAL:
            return self.difficulty
        if index % DIFFICULTY_INTERVAL != 0:
            return self.difficulty
        last_interval = self.chain[-DIFFICULTY_INTERVAL:]
        actual = last_interval[-1].timestamp - last_interval[0].timestamp
        expected = TARGET_BLOCK_TIME * DIFFICULTY_INTERVAL
        new_difficulty = self.difficulty
        if actual < expected // 2 and new_difficulty < MAX_DIFFICULTY:
            new_difficulty += 1          # trop rapide → plus difficile
        elif actual > expected * 2 and new_difficulty > 1:
            new_difficulty -= 1          # trop lent → plus facile
        return max(1, min(MAX_DIFFICULTY, new_difficulty))

    def block_subsidy(self, index: int) -> int:
        """Récompense de base, halvée tous les HALVING_INTERVAL blocs."""
        halvings = (index - 1) // HALVING_INTERVAL if index > 0 else 0
        return SUBSIDY >> halvings

    def mine_block(self, miner_address: str) -> Block:
        """Assemble le mempool en bloc, puis exécute la preuve de travail."""
        if not miner_address:
            raise BlockchainError("Adresse du mineur requise")
        self.difficulty = self.current_difficulty(self.height + 1)
        block = self._assemble_block(miner_address, self.height + 1)
        block.prev_hash = self.last_block.block_hash
        block.mine()
        self.validate_block(block)
        self.chain.append(block)
        mined_txids = {tx.txid for tx in block.transactions[1:]}
        self.mempool = [tx for tx in self.mempool if tx.txid not in mined_txids]
        return block

    # ------------------------------------------------------------------
    # Validation d'un bloc / de la chaîne
    # ------------------------------------------------------------------

    def validate_block(self, block: Block, prev_block: Optional[Block] = None) -> None:
        prev_block = prev_block or self.last_block
        if block.index != prev_block.index + 1:
            raise BlockchainError("Index de bloc invalide")
        if block.prev_hash != prev_block.block_hash:
            raise BlockchainError("Lien prev_hash invalide")
        if not block.is_valid_pow():
            raise BlockchainError("Preuve de travail invalide")
        if block.difficulty != self.current_difficulty(block.index):
            raise BlockchainError("Difficulté du bloc incorrecte")
        if not block.transactions or not block.transactions[0].inputs[0].is_coinbase:
            raise BlockchainError("Première transaction doit être la coinbase")

        utxos = self.compute_utxo_set()
        fees = 0
        for i, tx in enumerate(block.transactions[1:]):
            self.validate_transaction(tx, utxos, check_mempool=False)
            fees += tx.fee
            for txin in tx.inputs:
                utxos.pop(txin.outpoint, None)
            for j, out in enumerate(tx.outputs):
                utxos[(tx.txid, j)] = (out.address, out.amount)

        expected_reward = self.block_subsidy(block.index) + fees
        coinbase = block.transactions[0]
        if coinbase.total_out != expected_reward:
            raise BlockchainError(
                f"Récompense coinbase incorrecte : {coinbase.total_out} ≠ {expected_reward}")

    def validate_chain(self) -> List[str]:
        """Revalide toute la chaîne depuis la genèse. Renvoie la liste d'erreurs."""
        errors: List[str] = []
        # 1. Genèse
        genesis = self.chain[0]
        if genesis.index != 0 or genesis.prev_hash != GENESIS_PREV_HASH:
            errors.append("Genèse invalide")
        if not genesis.is_valid_pow():
            errors.append("Genèse : PoW invalide")
        # 2. Chaque bloc, dans l'ordre, avec un état UTXO reconstruit pas à pas
        utxos: Dict[Tuple[str, int], Tuple[str, int]] = {
            (genesis.transactions[0].txid, 0): ("genesis", 0)}
        for prev, block in zip(self.chain, self.chain[1:]):
            try:
                if block.prev_hash != prev.block_hash:
                    raise BlockchainError("prev_hash incorrect")
                if not block.is_valid_pow():
                    raise BlockchainError("PoW invalide")
                if not block.transactions:
                    raise BlockchainError("Bloc vide")
                fees = 0
                for tx in block.transactions[1:]:
                    self.validate_transaction(tx, utxos)
                    fees += tx.fee
                    for txin in tx.inputs:
                        utxos.pop(txin.outpoint, None)
                    for j, out in enumerate(tx.outputs):
                        utxos[(tx.txid, j)] = (out.address, out.amount)
                coinbase = block.transactions[0]
                if coinbase.total_out != self.block_subsidy(block.index) + fees:
                    raise BlockchainError("Récompense coinbase incorrecte")
                for txin in coinbase.inputs:
                    if not txin.is_coinbase:
                        raise BlockchainError("Entrée coinbase invalide")
                utxos[(coinbase.txid, 0)] = (coinbase.outputs[0].address,
                                             coinbase.outputs[0].amount)
            except BlockchainError as exc:
                errors.append(f"Bloc {block.index} : {exc}")
        return errors

    # ------------------------------------------------------------------
    # Sérialisation
    # ------------------------------------------------------------------

    def to_dict(self) -> dict:
        return {"height": self.height, "difficulty": self.difficulty,
                "mempool": [tx.to_dict() for tx in self.mempool],
                "chain": [block.to_dict() for block in self.chain]}

    @classmethod
    def from_dict(cls, data: dict) -> "Blockchain":
        bc = cls.__new__(cls)
        bc.difficulty = int(data.get("difficulty", INITIAL_DIFFICULTY))
        bc.mempool = [Transaction.from_dict(t) for t in data.get("mempool", [])]
        bc.chain = [Block.from_dict(b) for b in data["chain"]]
        return bc

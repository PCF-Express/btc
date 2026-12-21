# -*- coding: utf-8 -*-
"""
storage.py — Persistance JSON de la chaîne (écriture atomique).

La chaîne est sauvegardée dans un fichier JSON (par défaut
``chain_data.json``). L'écriture est atomique : on écrit d'abord dans un
fichier temporaire puis on remplace la destination, ce qui garantit
qu'un crash en pleine écriture ne corrompt jamais la chaîne.
"""

from __future__ import annotations

import json
import os
import tempfile
from typing import Optional

from .blockchain import Blockchain, BlockchainError

DEFAULT_DATA_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "chain_data.json")
DATA_FILE_ENV = "BLOCKCHAIN_DATA_FILE"


class StorageError(Exception):
    """Erreur de lecture/écriture de la persistance."""


def _data_file(path: Optional[str] = None) -> str:
    return path or os.environ.get(DATA_FILE_ENV, DEFAULT_DATA_FILE)


def save_blockchain(blockchain: Blockchain, path: Optional[str] = None) -> str:
    """Sérialise la chaîne en JSON avec écriture atomique. Renvoie le chemin."""
    target = _data_file(path)
    directory = os.path.dirname(os.path.abspath(target))
    os.makedirs(directory, exist_ok=True)
    payload = json.dumps(blockchain.to_dict(), indent=2, ensure_ascii=False)
    fd, tmp_path = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)  # atomique sur POSIX et Windows
    except Exception as exc:  # pragma: no cover - I/O
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise StorageError(f"Échec de sauvegarde : {exc}") from exc
    return target


def load_blockchain(path: Optional[str] = None) -> Blockchain:
    """Recharge une chaîne depuis le JSON ; lève StorageError si absente/corrompue."""
    target = _data_file(path)
    if not os.path.exists(target):
        raise StorageError(f"Aucune chaîne sauvegardée à {target}")
    try:
        with open(target, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise StorageError(f"Fichier de chaîne illisible : {exc}") from exc
    try:
        blockchain = Blockchain.from_dict(data)
    except (KeyError, ValueError, TypeError) as exc:
        raise StorageError(f"Données de chaîne invalides : {exc}") from exc
    errors = blockchain.validate_chain()
    if errors:
        raise StorageError("Chaîne rechargée invalide : " + "; ".join(errors))
    return blockchain


def exists(path: Optional[str] = None) -> bool:
    return os.path.exists(_data_file(path))

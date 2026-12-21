# Cryptohub Blockchain — blockchain pédagogique avancée

Une blockchain **complète et pédagogique** avec de **vraies signatures cryptographiques
secp256k1** (ECDSA), des portefeuilles, un arbre de Merkle, une preuve de travail
robuste, la persistance JSON, une API **FastAPI** et **101 tests intégrés**.

> Zéro dépendance cryptographique : la courbe, ECDSA, RIPEMD-160 et Base58Check
> sont implémentés en pur Python, et validés contre les vecteurs de test
> officiels (RFC 6979 / vecteurs Trezor, vecteurs Bitcoin connus).

## Fonctionnalités

| Brique | Fichier | Détails |
|---|---|---|
| Courbe secp256k1 | `app/crypto.py` | Arithmétique réelle sur courbe elliptique (addition, doublement, `Q = k·G` par double-and-add) |
| Signatures ECDSA | `app/crypto.py` | Nonce **déterministe RFC 6979** (HMAC-SHA256), encodage DER, normalisation **low-s** |
| Portefeuilles | `app/wallet.py` | Clés privée/publique, WIF compressé, adresses façon Bitcoin (`hash160` → Base58Check) |
| Transactions | `app/transaction.py` | Modèle **UTXO**, chaque entrée signée en ECDSA, txid = `hash256` de la sérialisation canonique |
| Arbre de Merkle | `app/merkle.py` | Racine (duplication de la feuille isolée), **preuves de Merkle** vérifiables |
| Blocs + PoW | `app/block.py` | `hash256(en-tête)` doit commencer par *difficulty* zéros hexadécimaux |
| Chaîne | `app/blockchain.py` | Mempool, récompense de bloc avec **halving**, **difficulté ajustable**, validation intégrale (liens, PoW, Merkle, signatures, double-dépenses, récompense) |
| Persistance | `app/storage.py` | JSON avec **écriture atomique** (fichier temporaire + `os.replace`), rechargement revalidé |
| API REST | `app/api.py` | FastAPI : wallets, transactions signées côté serveur, minage, chaîne, validation, stats |
| Tests | `tests/` | 101 tests pytest : crypto (vecteurs officiels), anti-fraude, Merkle, PoW, persistance, API |

## Installation

```bash
cd blockchain
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Lancer les tests

```bash
python3 -m pytest tests/ -v
```

## Lancer l'API

```bash
uvicorn app.api:app --reload
# → http://127.0.0.1:8000/docs  (documentation interactive Swagger)
```

## Exemple d'utilisation (curl ou /docs)

```bash
# 1. Créer un portefeuille (la clé privée ne s'affiche qu'une fois !)
curl -X POST localhost:8000/wallets

# 2. Miner un bloc (la récompense crédite votre adresse)
curl -X POST localhost:8000/mine -H 'Content-Type: application/json' \
     -d '{"miner_address": "1VOTRE...ADRESSE"}'

# 3. Envoyer 10 unités à quelqu'un
curl -X POST localhost:8000/transactions -H 'Content-Type: application/json' \
     -d '{"private_key": "VOTRE_CLE_PRIVEE_HEX", "to_address": "1DEST...", "amount": 10, "fee": 0}'

# 4. Miner pour confirmer, puis vérifier
curl localhost:8000/chain/validate
curl localhost:8000/wallets/1DEST...
```

Fichier de données : `chain_data.json` (surchargeable via la variable
d'environnement `BLOCKCHAIN_DATA_FILE`).

## Preuve que la crypto est « vraie »

* `sign()` avec la clé privée `0x1` sur le message *« Satoshi Nakamoto »* reproduit
  **exactement** les vecteurs RFC 6979/Trezor (`r` et `s` identiques bit à bit) ;
* les adresses dérivées coïncident avec les vecteurs Bitcoin publics
  (ex. clé privée `0x1` → adresse `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`) ;
* les signatures sont **interopérables** avec les bibliothèques ECDSA standards
  (test croisé, s ou n−s selon la normalisation low-s).

## Mise en garde

Projet **pédagogique** : les paramètres (difficulté initiale 3, subvention 50,
halving tous les 210 blocs) sont volontairement petits et le réseau est centralisé
(un seul fichier JSON). Ne pas utiliser pour de vrais actifs.

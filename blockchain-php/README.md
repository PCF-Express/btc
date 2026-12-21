# Cryptohub Blockchain — version PHP

Implémentation pédagogique d'une blockchain avec **vraie cryptographie secp256k1** (mêmes courbes et règles que Bitcoin), portefeuilles, transactions UTXO signées en ECDSA, arbre de Merkle, preuve de travail, persistance JSON et **API REST** — le tout en PHP pur, **zéro Composer, zéro dépendance externe**.

Cette application est le miroir PHP de la version Python (`blockchain/`) : mêmes constantes de consensus, mêmes endpoints, mêmes règles de validation.

## Fonctionnalités

- **secp256k1 en PHP pur** : arithmétique de courbe elliptique, ECDSA avec nonces déterministes **RFC 6979**, normalisation **low-s**, encodage **DER** — validée contre les vecteurs officiels (clé `0x1` « Satoshi Nakamoto », adresse `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`).
- **Big-int sans extension obligatoire** : moteur **GMP** si présent (recommandé), repli **BCMath** automatique. Valeurs manipulées en chaînes décimales partout.
- **Portefeuilles** : génération de clés, adresses P2PKH **Base58Check** (version `0x00`), import/export **WIF** compressé.
- **Transactions UTXO** : sélection automatique des UTXO, monnaie de rendu, frais, signature par entrée, vérification ECDSA, `txid` déterministe.
- **Arbre de Merkle** : duplication des nœuds isolés (comportement Bitcoin), preuves d'inclusion vérifiables.
- **Preuve de travail** : `hash256` du header, cible = `difficulty` zéros hexadécimaux, difficulté ajustée tous les 8 blocs selon le temps réel.
- **Économie** : subsidy 5 000 000 000 (50 « cryptos »), **halving tous les 210 blocs**, frais crédités au mineur.
- **Persistance JSON atomique** (fichier temporaire + `rename`), revalidation complète au rechargement.
- **API REST** : serveur intégré PHP ou Apache/Nginx, réponses JSON, codes 400/404/422.
- **CLI** : portefeuilles, envois, minage, validation, démo complète.
- **86 tests intégrés** (`tests/run_tests.php`), dont l'API testée via un **vrai serveur HTTP en sous-processus**.

## Prérequis

- PHP **8.1+** (8.2 recommandé)
- Extension **gmp** (`php-gmp`) recommandée — repli BCMath (`php-bcmath`) automatique si absente
- Extension **hash** (incluse dans le cœur de PHP ; le repli RIPEMD-160 en PHP pur existe de toute façon)

```bash
# Debian / Ubuntu
sudo apt install php-cli php-gmp
# vérifier
php -m | grep -E 'gmp|bcmath'
```

## Démarrage rapide — serveur intégré (développement)

```bash
cd blockchain-php

# API sur http://0.0.0.0:8080
php -S 0.0.0.0:8080 -t public

# autre port / autre fichier de données
BLOCKCHAIN_DATA_FILE=/var/data/chain.json php -S 0.0.0.0:9000 -t public
```

## Déploiement en production

### Apache (mod_php ou FPM)

```apache
<VirtualHost *:80>
    DocumentRoot /var/www/blockchain-php/public
    <Directory /var/www/blockchain-php/public>
        Require all granted
        # Toutes les requêtes vers le front controller
        <IfModule mod_rewrite.c>
            RewriteEngine On
            RewriteCond %{REQUEST_FILENAME} !-f
            RewriteRule ^ index.php [QSA,L]
        </IfModule>
    </Directory>
</VirtualHost>
```

```bash
sudo a2enmod rewrite && sudo systemctl reload apache2
```

### Nginx + PHP-FPM

```nginx
server {
    listen 80;
    root /var/www/blockchain-php/public;
    index index.php;

    location / {
        try_files $uri /index.php$is_args$args;
    }

    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
    }
}
```

> **Important** : servez uniquement `public/` (le front controller). `src/`, `bin/` et `tests/` ne doivent jamais être exposés.

### Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `BLOCKCHAIN_DATA_FILE` | `blockchain-php/chain_data.json` | Chemin du fichier de persistance JSON. Placez-le **hors** de `public/` en production. |

Avec Apache : `SetEnv BLOCKCHAIN_DATA_FILE /var/data/chain.json` — avec Nginx/FPM : `fastcgi_param BLOCKCHAIN_DATA_FILE /var/data/chain.json;` — en CLI : `export BLOCKCHAIN_DATA_FILE=…`.

### Droits d'écriture

Le processus PHP doit pouvoir écrire le fichier de données (et son dossier) :

```bash
sudo mkdir -p /var/data && sudo chown www-data:www-data /var/data
```

## API REST

| Méthode | Route | Description |
|---|---|---|
| `GET` | `/` | Documentation des endpoints |
| `POST` | `/wallets` | Créer un portefeuille (clé privée affichée **une seule fois**) |
| `GET` | `/wallets` | Lister les adresses actives |
| `GET` | `/wallets/{adresse}` | Solde confirmé / en attente |
| `POST` | `/transactions` | Construire, signer et diffuser une tx (`private_key`, `to_address`, `amount`, `fee`) |
| `POST` | `/transactions/raw` | Diffuser une tx déjà signée |
| `GET` | `/mempool` | Transactions en attente |
| `POST` | `/mine` | Miner un bloc (`miner_address`) |
| `GET` | `/chain` | Toute la chaîne |
| `GET` | `/chain/validate` | Revalider toute la chaîne |
| `GET` | `/blocks/{hauteur}` | Un bloc (+ preuve de Merkle) |
| `GET` | `/stats` | Statistiques réseau |

Exemples :

```bash
# Miner
curl -X POST http://localhost:8080/mine \
     -H 'Content-Type: application/json' \
     -d '{"miner_address":"1Pobxkry5UkFDtexS9UuLSRhic63YGCnTN"}'

# Envoyer des fonds (la clé privée reste côté client)
curl -X POST http://localhost:8080/transactions \
     -H 'Content-Type: application/json' \
     -d '{"private_key":"<64 hex>","to_address":"1FHjY…","amount":1000,"fee":10}'

# Valider la chaîne
curl http://localhost:8080/chain/validate
```

## CLI

```bash
php bin/console.php wallet:new            # nouveau portefeuille
php bin/console.php wallet:info <adresse> # solde
php bin/console.php send <clé_privée> <adresse> <montant> [frais]
php bin/console.php mine <adresse>        # miner un bloc
php bin/console.php chain:validate        # revalider la chaîne
php bin/console.php stats                 # statistiques
php bin/console.php demo                  # cycle complet automatisé
```

## Tests

```bash
php tests/run_tests.php
```

86 tests en 11 sections : arithmétique big-int et courbe, ECDSA (vecteurs officiels RFC 6979/Trezor, low-s, DER), hachage (SHA-256, RIPEMD-160 natif **et** repli PHP pur, Base58Check), portefeuilles/WIF, Merkle, PoW, transactions UTXO, chaîne (soldes, halving, difficulté, frais), fraude (double-dépense, blocs forgés, récompense gonflée, vol d'UTXO), persistance, et API REST complète via un vrai serveur intégré lancé en sous-processus.

## Architecture

```
blockchain-php/
├── bin/console.php        # CLI (wallet, send, mine, validate, stats, demo)
├── public/index.php       # Front controller unique de l'API REST
├── src/
│   ├── bootstrap.php      # Autoloader PSR-4 Cryptohub\ (sans Composer)
│   ├── TestHarness.php    # Serveur de test en sous-processus (usage tests)
│   ├── Wallet.php         # Clés, WIF, adresses Base58Check
│   ├── Transaction.php    # UTXO, sérialisation canonique, signature ECDSA
│   ├── Merkle.php         # Racine, preuves, vérification
│   ├── Block.php          # Header, PoW, minage
│   ├── Blockchain.php     # Consensus : mempool, halving, difficulté, validation
│   ├── Storage.php        # JSON atomique + revalidation
│   └── Crypto/
│       ├── Math.php       # GMP ou BCMath, chaînes décimales
│       ├── Secp256k1.php  # Courbe, ECDSA RFC 6979, DER, low-s
│       └── Hash.php       # sha256, hash256, ripemd160 (+ repli pur PHP), base58
└── tests/run_tests.php    # 86 tests, zéro dépendance
```

## Constantes de consensus

Identiques à la version Python (`blockchain/`) :

| Constante | Valeur |
|---|---|
| `SUBSIDY` | 5 000 000 000 |
| `HALVING_INTERVAL` | 210 blocs |
| `DIFFICULTY_INTERVAL` | 8 blocs |
| `TARGET_BLOCK_TIME` | 20 s |
| `INITIAL_DIFFICULTY` | 3 |
| `MAX_DIFFICULTY` | 6 |
| `GENESIS_PREV_HASH` | 64 × « 0 » |

## Avertissement

Projet **pédagogique** : la cryptographie est réelle et validée par des vecteurs officiels, mais le protocole n'a pas subi d'audit de sécurité. Ne l'utilisez pas pour de la valeur réelle sans revue approfondie (notamment : protection de la clé privée côté client, HTTPS, contrôle d'accès aux endpoints de minage).

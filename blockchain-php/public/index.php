<?php

declare(strict_types=1);

/**
 * public/index.php — API REST de la blockchain (point d'entrée unique).
 *
 * Fonctionne avec le serveur intégré de PHP :
 *     php -S 0.0.0.0:8080 -t public
 * (index.php est alors automatiquement le router), ou derrière
 * Apache/Nginx en réécrivant toutes les requêtes vers ce fichier.
 *
 * Endpoints :
 *   POST /wallets                → créer un portefeuille
 *   GET  /wallets                → lister les adresses connues
 *   GET  /wallets/{address}      → solde confirmé / en attente
 *   POST /transactions           → créer, signer et diffuser une tx
 *   POST /transactions/raw       → diffuser une tx déjà signée
 *   GET  /mempool                → transactions en attente
 *   POST /mine                   → miner un bloc
 *   GET  /chain                  → toute la chaîne
 *   GET  /chain/validate         → revalider toute la chaîne
 *   GET  /blocks/{height}        → un bloc précis (+ preuve de Merkle)
 *   GET  /stats                  → statistiques réseau
 */

require dirname(__DIR__) . '/src/bootstrap.php';

use Cryptohub\Blockchain;
use Cryptohub\BlockchainError;
use Cryptohub\Merkle;
use Cryptohub\Storage;
use Cryptohub\StorageError;
use Cryptohub\Transaction;
use Cryptohub\TxInput;
use Cryptohub\TxOutput;
use Cryptohub\Wallet;

// ---------------------------------------------------------------------------
// Réponses JSON
// ---------------------------------------------------------------------------

function respond(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function respondError(string $message, int $status): never
{
    respond(['error' => $message, 'status' => $status], $status);
}

// ---------------------------------------------------------------------------
// État (chaîne chargée une seule fois par requête, auto-persistée)
// ---------------------------------------------------------------------------

function blockchain(): Blockchain
{
    static $blockchain = null;
    if ($blockchain === null) {
        try {
            $blockchain = Storage::load();
        } catch (StorageError) {
            $blockchain = new Blockchain();
        }
    }
    return $blockchain;
}

function persistBlockchain(): void
{
    try {
        Storage::save(blockchain());
    } catch (StorageError $e) {
        respondError($e->getMessage(), 500);
    }
}

// ---------------------------------------------------------------------------
// Lecture de la requête
// ---------------------------------------------------------------------------

function readJsonBody(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === '' || $raw === false) {
        return [];
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        respondError('Corps JSON invalide', 400);
    }
    return $data;
}

// ---------------------------------------------------------------------------
// Construction / signature d'une transaction (clé privée côté client)
// ---------------------------------------------------------------------------

function buildAndSignTransaction(Blockchain $bc, string $privateKeyHex,
                                 string $toAddress, int $amount, int $fee): Transaction
{
    if (!Wallet::isValidAddress($toAddress)) {
        respondError('Adresse du destinataire invalide', 400);
    }
    if (!preg_match('/^[0-9a-fA-F]{64}$/', $privateKeyHex)) {
        respondError('Clé privée invalide (64 caractères hexadécimaux attendus)', 400);
    }
    try {
        $wallet = Wallet::fromPrivateKey(\Cryptohub\Crypto\Math::fromHex(strtolower($privateKeyHex)));
    } catch (\Throwable $e) {
        respondError("Clé privée invalide : {$e->getMessage()}", 400);
    }

    $utxos = $bc->computeUtxoSet();
    $mine = [];
    foreach ($utxos as $key => [$addr, $value]) {
        if ($addr === $wallet->address) {
            $mine[] = [$key, $value];
        }
    }
    usort($mine, static fn (array $a, array $b): int => $b[1] <=> $a[1]); // gros UTXO d'abord

    $needed = $amount + $fee;
    $selected = [];
    $gathered = 0;
    foreach ($mine as [$key, $value]) {
        $selected[] = $key;
        $gathered += $value;
        if ($gathered >= $needed) {
            break;
        }
    }
    if ($gathered < $needed) {
        respondError("Fonds insuffisants : disponible {$gathered}, requis {$needed}", 400);
    }

    $outputs = [new TxOutput($toAddress, $amount)];
    $change = $gathered - $needed;
    if ($change > 0) {
        $outputs[] = new TxOutput($wallet->address, $change);
    }

    $inputs = array_map(static function (string $key) use ($wallet): TxInput {
        [$txid, $vout] = explode(':', $key);
        return new TxInput($txid, (int) $vout, $wallet->publicKeyHex);
    }, $selected);

    $tx = new Transaction($inputs, $outputs);
    foreach ($tx->inputs as $i => $_) {
        $tx->signInput($i, $wallet);
    }
    return $tx;
}

// ---------------------------------------------------------------------------
// Routage
// ---------------------------------------------------------------------------

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
// Retirer un éventuel préfixe de sous-dossier de déploiement.
$scriptDir = rtrim(dirname($_SERVER['SCRIPT_NAME'] ?? ''), '/');
if ($scriptDir !== '' && str_starts_with($uri, $scriptDir)) {
    $uri = substr($uri, strlen($scriptDir));
}
$uri = '/' . trim($uri, '/');
if ($uri === '/') {
    $uri = ''; // le front peut être appelé sans chemin
}

try {
    // ---- Documentation sommaire ---------------------------------------
    if ($uri === '' || $uri === '/') {
        respond([
            'name' => 'Cryptohub Blockchain API (PHP)',
            'version' => '1.0.0',
            'endpoints' => [
                'POST /wallets', 'GET /wallets', 'GET /wallets/{address}',
                'POST /transactions', 'POST /transactions/raw', 'GET /mempool',
                'POST /mine', 'GET /chain', 'GET /chain/validate',
                'GET /blocks/{height}', 'GET /stats',
            ],
        ]);
    }

    // ---- Portefeuilles -------------------------------------------------
    if ($uri === '/wallets' && $method === 'POST') {
        $wallet = Wallet::create();
        respond([
            'message' => 'Conservez la clé privée : elle ne sera plus jamais affichée.',
            ...$wallet->toArray(includePrivate: true),
        ]);
    }

    if ($uri === '/wallets' && $method === 'GET') {
        $bc = blockchain();
        $addresses = [];
        foreach ($bc->chain as $block) {
            foreach ($block->transactions as $tx) {
                foreach ($tx->outputs as $out) {
                    $addresses[$out->address] = true;
                }
            }
        }
        $addresses = array_keys($addresses);
        sort($addresses);
        respond(['count' => count($addresses), 'addresses' => $addresses]);
    }

    if (preg_match('#^/wallets/([^/]+)$#', $uri, $m) && $method === 'GET') {
        $address = urldecode($m[1]);
        if (!Wallet::isValidAddress($address)) {
            respondError('Adresse invalide', 400);
        }
        $bc = blockchain();
        $balance = $bc->getBalance($address);
        if ($balance['total'] === 0) {
            respondError('Adresse inconnue sur cette chaîne', 404);
        }
        respond(['address' => $address, ...$balance]);
    }

    // ---- Transactions ---------------------------------------------------
    if ($uri === '/transactions' && $method === 'POST') {
        $body = readJsonBody();
        foreach (['private_key', 'to_address', 'amount'] as $field) {
            if (!isset($body[$field])) {
                respondError("Champ requis manquant : {$field}", 400);
            }
        }
        $bc = blockchain();
        $tx = buildAndSignTransaction(
            $bc,
            (string) $body['private_key'],
            (string) $body['to_address'],
            (int) $body['amount'],
            (int) ($body['fee'] ?? 0),
        );
        try {
            $txid = $bc->addTransaction($tx);
        } catch (BlockchainError $e) {
            respondError($e->getMessage(), 422);
        }
        persistBlockchain();
        respond(['message' => 'Transaction ajoutée au mempool', 'txid' => $txid,
                 'transaction' => $tx->toArray()]);
    }

    if ($uri === '/transactions/raw' && $method === 'POST') {
        $body = readJsonBody();
        if (!isset($body['transaction']) || !is_array($body['transaction'])) {
            respondError('Champ requis manquant : transaction', 400);
        }
        $bc = blockchain();
        try {
            $tx = Transaction::fromArray($body['transaction']);
        } catch (\Throwable $e) {
            respondError('Transaction malformée : ' . $e->getMessage(), 400);
        }
        try {
            $txid = $bc->addTransaction($tx);
        } catch (BlockchainError $e) {
            respondError($e->getMessage(), 422);
        }
        persistBlockchain();
        respond(['message' => 'Transaction ajoutée au mempool', 'txid' => $txid]);
    }

    if ($uri === '/mempool' && $method === 'GET') {
        $bc = blockchain();
        respond(['count' => count($bc->mempool),
                 'transactions' => array_map(static fn (Transaction $tx): array => $tx->toArray(), $bc->mempool)]);
    }

    // ---- Minage ----------------------------------------------------------
    if ($uri === '/mine' && $method === 'POST') {
        $body = readJsonBody();
        $miner = (string) ($body['miner_address'] ?? '');
        if (!Wallet::isValidAddress($miner)) {
            respondError('Adresse du mineur invalide', 400);
        }
        $bc = blockchain();
        try {
            $block = $bc->mineBlock($miner);
        } catch (BlockchainError $e) {
            respondError($e->getMessage(), 422);
        }
        persistBlockchain();
        respond([
            'message' => "Bloc {$block->index} miné",
            'block' => $block->toArray(),
            'hash' => $block->blockHash(),
            'nonce' => $block->nonce,
            'difficulty' => $block->difficulty,
        ]);
    }

    // ---- Chaîne -----------------------------------------------------------
    if ($uri === '/chain' && $method === 'GET') {
        respond(blockchain()->toArray());
    }

    if ($uri === '/chain/validate' && $method === 'GET') {
        $bc = blockchain();
        $errors = $bc->validateChain();
        respond(['valid' => $errors === [], 'errors' => $errors, 'height' => $bc->height()]);
    }

    if (preg_match('#^/blocks/(\d+)$#', $uri, $m) && $method === 'GET') {
        $bc = blockchain();
        $height = (int) $m[1];
        if ($height < 0 || $height >= count($bc->chain)) {
            respondError('Bloc inexistant', 404);
        }
        $block = $bc->chain[$height];
        $data = $block->toArray();

        // Bonus pédagogique : une preuve de Merkle du bloc demandé.
        $txids = array_map(static fn (Transaction $tx): string => $tx->txid(), $block->transactions);
        if (count($txids) >= 2) {
            $index = count($txids) - 1;
            $proof = Merkle::proof($txids, $index);
            $data['merkle_proof_example'] = [
                'txid' => $txids[$index],
                'index' => $index,
                'proof' => $proof,
                'valid' => Merkle::verifyProof($txids[$index], $proof, $index, $block->merkleRoot()),
            ];
        }
        respond($data);
    }

    if ($uri === '/stats' && $method === 'GET') {
        $bc = blockchain();
        $totalTx = 0;
        foreach ($bc->chain as $block) {
            $totalTx += count($block->transactions);
        }
        respond([
            'height' => $bc->height(),
            'difficulty' => $bc->difficulty,
            'last_block_hash' => $bc->lastBlock()->blockHash(),
            'total_transactions' => $totalTx,
            'mempool_size' => count($bc->mempool),
            'next_subsidy' => $bc->blockSubsidy($bc->height() + 1),
        ]);
    }

    respondError('Route inconnue : ' . $method . ' ' . $uri, 404);
} catch (\Throwable $e) {
    respondError('Erreur interne : ' . $e->getMessage(), 500);
}

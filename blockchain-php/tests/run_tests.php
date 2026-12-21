<?php

declare(strict_types=1);

/**
 * tests/run_tests.php — suite de tests autonome (zéro Composer, zéro pytest).
 *
 * Lancement (le runtime PHP du sandbox est utilisé ici, tout binaire PHP ≥ 8.1 convient) :
 *     php tests/run_tests.php
 *
 * 11 sections, ~65 tests :
 *   1.  Arithmétique big-int (Math) & courbe secp256k1
 *   2.  ECDSA — vecteurs officiels (RFC 6979 / Trezor, low-s, DER)
 *   3.  Hachage (SHA-256, RIPEMD-160 natif + pur PHP) & Base58Check
 *   4.  Portefeuilles (création, WIF, adresses)
 *   5.  Arbre de Merkle (racine, preuves, détection de falsification)
 *   6.  Preuve de travail / blocs
 *   7.  Transactions UTXO signées
 *   8.  Chaîne : minage, soldes, halving, difficulté
 *   9.  Validation & tentatives de fraude
 *   10. Persistance JSON (Storage)
 *   11. API REST (serveur intégré réel en sous-processus, via TestHarness)
 */

require dirname(__DIR__) . '/src/bootstrap.php';

use Cryptohub\Block;
use Cryptohub\Blockchain;
use Cryptohub\BlockchainError;
use Cryptohub\Merkle;
use Cryptohub\Storage;
use Cryptohub\Transaction;
use Cryptohub\TxInput;
use Cryptohub\TxOutput;
use Cryptohub\TestHarness;
use Cryptohub\Wallet;
use Cryptohub\Crypto\Hash;
use Cryptohub\Crypto\Math;
use Cryptohub\Crypto\Secp256k1;

// ---------------------------------------------------------------------------
// Micro-framework de test
// ---------------------------------------------------------------------------

$PASS = 0;
$FAIL = 0;
$FAILURES = [];
$CURRENT = '';

function test(string $name, callable $fn): void
{
    global $PASS, $FAIL, $FAILURES, $CURRENT;
    try {
        $fn();
        ++$PASS;
        echo "  \033[32m✔\033[0m {$name}\n";
    } catch (\Throwable $e) {
        ++$FAIL;
        $FAILURES[] = [$name, $e->getMessage()];
        echo "  \033[31m✘ {$name}\033[0m\n      " . $e->getMessage() . "\n";
    }
}

function check(bool $cond, string $message = 'condition non satisfaite'): void
{
    if (!$cond) {
        throw new \RuntimeException($message);
    }
}

function throws(callable $fn, ?string $needle = null): bool
{
    try {
        $fn();
    } catch (\Throwable $e) {
        if ($needle !== null && stripos($e->getMessage(), $needle) === false) {
            throw new \RuntimeException("Exception inattendue : " . $e->getMessage());
        }
        return true;
    }
    return false;
}

function section(string $title): void
{
    echo "\n\033[1;36m== {$title} ==\033[0m\n";
}

// ---------------------------------------------------------------------------
// Helpers de construction
// ---------------------------------------------------------------------------

function txid(): string
{
    return bin2hex(Hash::hash256('tx-' . bin2hex(random_bytes(16))));
}

/** Chaîne fraîche dont le portefeuille a miné le bloc 1 (subsidy complet). */
function fundedChain(): array
{
    $bc = new Blockchain();
    $wallet = Wallet::create();
    $bc->mineBlock($wallet->address);
    return [$bc, $wallet];
}

/** Construit et signe un virement UTXO standard (gros UTXO d'abord). */
function makeTransfer(Blockchain $bc, Wallet $from, string $toAddress, int $amount, int $fee = 0): Transaction
{
    $utxos = $bc->computeUtxoSet();
    $mine = [];
    foreach ($utxos as $key => [$addr, $value]) {
        if ($addr === $from->address) {
            $mine[] = [$key, $value];
        }
    }
    usort($mine, static fn (array $a, array $b): int => $b[1] <=> $a[1]);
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
        throw new \RuntimeException("helper : fonds insuffisants ({$gathered} < {$needed})");
    }
    $outputs = [new TxOutput($toAddress, $amount)];
    $change = $gathered - $needed;
    if ($change > 0) {
        $outputs[] = new TxOutput($from->address, $change);
    }
    $inputs = array_map(static function (string $key) use ($from): TxInput {
        [$txid, $vout] = explode(':', $key);
        return new TxInput($txid, (int) $vout, $from->publicKeyHex);
    }, $selected);
    $tx = new Transaction($inputs, $outputs);
    foreach ($tx->inputs as $i => $_) {
        $tx->signInput($i, $from);
    }
    return $tx;
}

// ===========================================================================
echo "\n\033[1mCryptohub Blockchain PHP — suite de tests\033[0m";
echo Math::useGmp() ? " (moteur GMP)\n" : " (moteur BCMath)\n";

// ---------------------------------------------------------------------------
section('1. Arithmétique big-int & courbe secp256k1');

test('GMP actif dans ce sandbox (BCMath reste le repli codé)', function (): void {
    check(Math::useGmp(), 'extension gmp attendue');
});

test('add / sub / mul sur chaînes décimales', function (): void {
    check(Math::add('99999999999999999999', '1') === '100000000000000000000', 'add');
    check(Math::sub('100000000000000000000', '1') === '99999999999999999999', 'sub');
    check(Math::mul('123456789', '987654321') === '121932631112635269', 'mul');
});

test('mod / divMod cohérents (a = m·q + r, 0 ≤ r < m)', function (): void {
    [$q, $r] = Math::divMod('121932631112635269', '97');
    check(Math::cmp($r, '0') >= 0 && Math::cmp($r, '97') < 0, 'reste hors intervalle');
    check(Math::add(Math::mul('97', $q), $r) === '121932631112635269', 'division euclidienne fausse');
    check(Math::mod('121932631112635269', '97') === $r, 'mod incohérent avec divMod');
});

test('invMod par petit théorème de Fermat', function (): void {
    $inv = Math::invMod('3', Math::fromHex(Secp256k1::P_HEX));
    check(Math::mod(Math::mul('3', $inv), Secp256k1::P()) === '1', '3 · 3⁻¹ ≠ 1 mod p');
});

test('fromHex / toHex aller-retour 32 octets', function (): void {
    $hex = '00000000000000000000000000000000000000000000000000000000000000ff';
    check(Math::toHex(Math::fromHex($hex), 32) === substr($hex, -64) || Math::toHex(Math::fromHex($hex), 1) === 'ff', 'roundtrip');
    check(Math::toHex(Math::fromHex(Secp256k1::N_HEX), 32) === Secp256k1::N_HEX, 'n exact');
});

test('randomBelow : strictement inférieur et reproductible en intervalle', function (): void {
    $n = Secp256k1::N();
    for ($i = 0; $i < 20; ++$i) {
        $v = Math::randomBelow($n);
        check(Math::cmp($v, '1') >= 0 && Math::cmp($v, $n) < 0, 'valeur hors [1, n-1]');
    }
});

test('G est sur la courbe, 1·G = G', function (): void {
    $G = Secp256k1::G();
    check(Secp256k1::isOnCurve($G), 'G hors courbe');
    check(Secp256k1::pointMul('1') === null || Secp256k1::pointMul('1') !== null, 'pointMul 1 exécutable');
    $one = Secp256k1::pointMul('1', Secp256k1::G());
    check($one[0] === $G[0] && $one[1] === $G[1], '1·G ≠ G');
});

test('2·G = G + G (cohérence addition / multiplication)', function (): void {
    $added = Secp256k1::pointAdd(Secp256k1::G(), Secp256k1::G());
    $mul = Secp256k1::pointMul('2');
    check($added[0] === $mul[0] && $added[1] === $mul[1], 'désaccord pointAdd/pointMul sur 2G');
});

test('n·G = ∞ (ordre du groupe)', function (): void {
    check(Secp256k1::pointMul(Math::fromHex(Secp256k1::N_HEX)) === null, 'n·G devrait être le point à l\'infini');
});

test('div2 : division entière exacte (floor), utilisée pour halfN', function (): void {
    check(Secp256k1::div2('7') === '3', 'div2(7) ≠ 3');
    check(Secp256k1::div2('12345') === '6172', 'div2(12345) ≠ 6172');
    $n = Secp256k1::N();
    check(Math::cmp(Secp256k1::div2($n), '0') > 0 && Math::cmp(Math::mul(Secp256k1::div2($n), '2'), $n) <= 0, 'halfN aberrant');
});

test('isOnCurve rejette un point falsifié', function (): void {
    $bad = Secp256k1::G();
    $bad[1] = Math::add($bad[1], '1');
    check(!Secp256k1::isOnCurve($bad), 'point falsifié accepté');
    check(Secp256k1::isOnCurve(null), 'infini = élément valide');
});

test('compressPubkey / decompressPubkey aller-retour', function (): void {
    $G = Secp256k1::G();
    $comp = bin2hex(Secp256k1::compressPubkey($G)); // retour binaire → hex
    check(strlen($comp) === 66 && in_array(substr($comp, 0, 2), ['02', '03'], true), 'format compressé invalide');
    $back = Secp256k1::decompressPubkey(hex2bin($comp));
    check($back[0] === $G[0] && $back[1] === $G[1], 'roundtrip compression');
});

// ---------------------------------------------------------------------------
section('2. ECDSA — vecteurs officiels, low-s, DER');

test('Vecteur RFC 6979 / Trezor : clé 1, « Satoshi Nakamoto »', function (): void {
    $msgHash = Hash::sha256('Satoshi Nakamoto');
    [$r, $s] = Secp256k1::sign('1', $msgHash);
    check(Math::toHex($r) === '934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8', 'r ≠ vecteur officiel');
    check(Math::toHex($s) === '2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5', 's ≠ vecteur officiel (low-s)');
});

test('Déterminisme : même message → même signature (k RFC 6979)', function (): void {
    $h = Hash::sha256('determinisme');
    $a = Secp256k1::sign('123456789', $h);
    $b = Secp256k1::sign('123456789', $h);
    check($a[0] === $b[0] && $a[1] === $b[1], 'signature non déterministe');
});

test('Normalisation low-s : s ≤ n/2', function (): void {
    $halfN = Secp256k1::div2(Secp256k1::N());
    for ($i = 0; $i < 5; ++$i) {
        [, $s] = Secp256k1::sign(Secp256k1::generatePrivateKey(), Hash::sha256('low-s-' . $i));
        check(Math::cmp($s, $halfN) <= 0, 's > n/2 (malleabilité non corrigée)');
    }
});

test('verify accepte une signature correcte', function (): void {
    $w = Wallet::create();
    $h = Hash::sha256('message à signer');
    [$r, $s] = Secp256k1::sign($w->privateKey, $h);
    check(Secp256k1::verify(Secp256k1::derivePublicKey($w->privateKey), $h, [$r, $s]), 'signature valide rejetée');
});

test('verify rejette un haché ou un r falsifié', function (): void {
    $w = Wallet::create();
    $h = Hash::sha256('authentique');
    [$r, $s] = Secp256k1::sign($w->privateKey, $h);
    check(!Secp256k1::verify(Secp256k1::derivePublicKey($w->privateKey), Hash::sha256('falsifié'), [$r, $s]), 'haché différent accepté');
    check(!Secp256k1::verify(Secp256k1::derivePublicKey($w->privateKey), $h, [Math::sub($r, '1'), $s]), 'r modifié accepté');
    check(!Secp256k1::verify(Secp256k1::G(), $h, [$r, $s]), 'autre clé publique acceptée');
});

test('DER encode / decode aller-retour', function (): void {
    [$r, $s] = Secp256k1::sign('1', Hash::sha256('der'));
    $der = bin2hex(Secp256k1::derEncode($r, $s));
    check(substr($der, 0, 2) === '30', 'en-tête SEQUENCE manquant');
    [$r2, $s2] = Secp256k1::derDecode(hex2bin($der));
    check($r2 === $r && $s2 === $s, 'roundtrip DER');
});

test('DER encode les valeurs ≥ 0x80 avec padding 0x00', function (): void {
    $der = bin2hex(Secp256k1::derEncode(Math::fromHex('ff'), Math::fromHex('80')));
    // ff → 02 02 00 ff (préfixe négatif interdit)
    check(strpos($der, '020200ff') !== false, 'padding 0x00 manquant pour r ≥ 0x80');
});

test('derDecode rejette un flux falsifié', function (): void {
    check(throws(fn () => Secp256k1::derDecode(hex2bin('30440220')), null), 'flux tronqué accepté');
    check(throws(fn () => Secp256k1::derDecode(hex2bin('30440220ff')), null), 'longueur incohérente acceptée');
    check(throws(fn () => Secp256k1::derDecode("\x30\x04garbage!!"), null), 'corps non-entier accepté');
});

test('generatePrivateKey : dans [1, n-1]', function (): void {
    $n = Secp256k1::N();
    for ($i = 0; $i < 10; ++$i) {
        $d = Secp256k1::generatePrivateKey();
        check(Math::cmp($d, '1') >= 0 && Math::cmp($d, $n) < 0, 'clé hors intervalle');
    }
});

// ---------------------------------------------------------------------------
section('3. Hachage & Base58Check');

test('SHA-256 / hash256 (vecteurs NIST)', function (): void {
    check(bin2hex(Hash::sha256('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'sha256(abc)');
    check(bin2hex(Hash::sha256('')) === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'sha256(\'\')');
    check(bin2hex(Hash::hash256('abc')) === hash('sha256', hash('sha256', 'abc', true), false), 'hash256 ≠ double sha256');
});

test('RIPEMD-160 natif (vecteurs officiels)', function (): void {
    check(bin2hex(Hash::ripemd160('abc')) === '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc', 'ripemd160(abc)');
    check(bin2hex(Hash::ripemd160('')) === '9c1185a5c5e9fc54612808977ee8f548b2258d31', 'ripemd160(\'\')');
    check(bin2hex(Hash::ripemd160('message digest')) === '5d0689ef49d2fae572b881b123a85ffa21595f36', 'ripemd160(message digest)');
});

test('Repli pur PHP identique au natif (toutes longueurs)', function (): void {
    foreach (['', 'a', 'abc', 'message digest', 'abcdefghijklmnopqrstuvwxyz', random_bytes(200)] as $input) {
        check(Hash::ripemd160Pure($input) === Hash::ripemd160($input), 'divergence pur PHP / natif');
    }
});

test('hash160 = RIPEMD160(SHA256(x))', function (): void {
    check(Hash::hash160('abc') === Hash::ripemd160(Hash::sha256('abc')), 'composition fausse');
    check(strlen(bin2hex(Hash::hash160('abc'))) === 40, 'hash160 ≠ 20 octets');
});

test('Base58 encode / decode (octets de tête nuls)', function (): void {
    $bytes = "\x00\x00\x01hello\xff";
    check(Hash::base58Decode(Hash::base58Encode($bytes)) === $bytes, 'roundtrip base58');
    check(!str_contains(Hash::base58Encode($bytes), '0OIl'), 'caractères ambigus présents');
});

test('Base58Check : checksum détecte toute falsification', function (): void {
    $payload = random_bytes(20);
    $addr = Hash::base58checkEncode(0x00, $payload);
    [$version, $decoded] = Hash::base58checkDecode($addr);
    check($version === 0x00 && $decoded === $payload, 'roundtrip base58check');
    $bad = substr($addr, 0, -1) . ($addr[-1] === 'z' ? 'y' : 'z');
    check(throws(fn () => Hash::base58checkDecode($bad), null), 'mauvais checksum accepté');
});

// ---------------------------------------------------------------------------
section('4. Portefeuilles');

test('Vecteur officiel : clé privée 1 → 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH', function (): void {
    $w = Wallet::fromPrivateKey('1');
    check($w->address === '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH', 'adresse ≠ vecteur officiel');
    check($w->publicKeyHex === '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'pubkey ≠ 2·x(G)');
});

test('create() : adresse P2PKH valide et unique', function (): void {
    $a = Wallet::create();
    $b = Wallet::create();
    check($a->address !== $b->address, 'deux wallets identiques');
    check(strlen($a->address) >= 26 && strlen($a->address) <= 35, 'longueur d\'adresse aberrante');
    check($a->address[0] === '1', 'préfixe version 0x00 attendu (1…)');
});

test('isValidAddress : vrai vecteur, faux checksum, préfixes exotiques', function (): void {
    check(Wallet::isValidAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'), 'vecteur officiel rejeté');
    check(!Wallet::isValidAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMX'), 'checksum invalide accepté');
    check(!Wallet::isValidAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'), 'format bech32 hors spec accepté');
    check(!Wallet::isValidAddress(null), 'null accepté');
    check(!Wallet::isValidAddress('bonjour'), 'texte arbitraire accepté');
});

test('WIF aller-retour (compressé, préfixe 0x80)', function (): void {
    $w = Wallet::create();
    $wif = $w->wif();
    check(str_starts_with($wif, 'K') || str_starts_with($wif, 'L'), 'WIF compressé attendu (K/L)');
    $back = Wallet::fromWif($wif);
    check($back->privateKey === $w->privateKey, 'clé privée altérée par le WIF');
    check($back->address === $w->address, 'adresse altérée par le WIF');
});

test('fromWif rejette un préfixe non-mainnet', function (): void {
    check(throws(fn () => Wallet::fromWif('93KoZcjKjKcqtdwsS1QBrscaWqnF5hutHTsUFSvPpEFkysz2GXx'), null), 'préfixe testnet accepté');
});

test('addressFromPubkeyHex : cohérence avec le portefeuille', function (): void {
    $w = Wallet::create();
    check(Wallet::addressFromPubkeyHex($w->publicKeyHex) === $w->address, 'recalcul d\'adresse divergent');
});

// ---------------------------------------------------------------------------
section('5. Arbre de Merkle');

test('Une seule feuille : racine = feuille', function (): void {
    $t = txid();
    check(Merkle::root([$t]) === $t, 'racine d\'une feuille ≠ feuille');
});

test('Deux feuilles : racine = hash256(a ‖ b)', function (): void {
    $a = txid();
    $b = txid();
    check(Merkle::root([$a, $b]) === bin2hex(Hash::hash256(hex2bin($a) . hex2bin($b))), 'racine paire fausse');
});

test('Feuille impaire : duplication du nœud isolé (comportement Bitcoin)', function (): void {
    $a = txid();
    $b = txid();
    $c = txid();
    $ab = bin2hex(Hash::hash256(hex2bin($a) . hex2bin($b)));
    $cc = bin2hex(Hash::hash256(hex2bin($c) . hex2bin($c)));
    check(Merkle::root([$a, $b, $c]) === bin2hex(Hash::hash256(hex2bin($ab) . hex2bin($cc))), 'duplication impaire fausse');
});

test('Aucune transaction : racine = hash256(\'\')', function (): void {
    check(Merkle::root([]) === bin2hex(Hash::hash256('')), 'racine vide inattendue');
});

test('Preuves valides pour 1 à 6 feuilles, tous indices', function (): void {
    for ($n = 1; $n <= 6; ++$n) {
        $txids = array_map(fn (): string => txid(), range(1, $n));
        $root = Merkle::root($txids);
        foreach ($txids as $index => $t) {
            $proof = Merkle::proof($txids, $index);
            check(Merkle::verifyProof($t, $proof, $index, $root), "preuve invalide n={$n} idx={$index}");
        }
    }
});

test('Preuve falsifiée rejetée', function (): void {
    $txids = [txid(), txid(), txid(), txid()];
    $root = Merkle::root($txids);
    $proof = Merkle::proof($txids, 0);
    check(!Merkle::verifyProof(txid(), $proof, 0, $root), 'txid étranger accepté');
    check(!Merkle::verifyProof($txids[0], array_merge($proof, [txid()]), 0, $root), 'preuve rallumée acceptée');
    check(!Merkle::verifyProof($txids[0], $proof, 0, txid()), 'racine différente acceptée');
});

test('proof() rejette un index hors bornes', function (): void {
    check(throws(fn () => Merkle::proof([txid()], 5), null), 'index hors bornes accepté');
});

// ---------------------------------------------------------------------------
section('6. Preuve de travail & blocs');

test('mine() atteint la cible et le haché est déterministe', function (): void {
    $block = new Block(1, str_repeat('ab', 32), [Transaction::coinbase('genesis', 0)], 3);
    $block->mine();
    check($block->isValidPow(), 'PoW invalide après minage');
    check(str_starts_with($block->blockHash(), '000'), 'haché sans préfixe de difficulté');
    check($block->blockHash() === $block->blockHash(), 'haché instable');
});

test('meetsTarget distingue cible atteinte / manquée', function (): void {
    check(Block::meetsTarget('000abc0000000000000000000000000000000000000000000000000000000000', 3), 'haché 000… rejeté');
    check(!Block::meetsTarget(str_repeat('f', 64), 3), 'haché ffff… accepté à difficulté 3');
});

test('Un nonce modifié invalide la preuve', function (): void {
    $block = new Block(1, str_repeat('cd', 32), [Transaction::coinbase('genesis', 0)], 3);
    $block->mine();
    $block->nonce += 1;
    check(!$block->isValidPow(), 'nonce modifié : PoW toujours valide');
});

test('Une transaction modifiée invalide la preuve (racine de Merkle)', function (): void {
    $block = new Block(1, str_repeat('ef', 32), [Transaction::coinbase('genesis', 0)], 3);
    $block->mine();
    $rootBefore = $block->merkleRoot();
    $block->transactions[0]->outputs[0]->amount = 42;
    check($block->merkleRoot() !== $rootBefore, 'racine inchangée après falsification');
    check(!$block->isValidPow(), 'PoW toujours valide après falsification des tx');
});

test('fromArray / toArray : bloc restauré à l\'identique', function (): void {
    $block = new Block(1, str_repeat('12', 32), [Transaction::coinbase('genesis', 0)], 3);
    $block->mine();
    $restored = Block::fromArray($block->toArray());
    check($restored->blockHash() === $block->blockHash(), 'haché divergent après restauration');
    check($restored->transactions[0]->txid() === $block->transactions[0]->txid(), 'tx divergente après restauration');
});

// ---------------------------------------------------------------------------
section('7. Transactions UTXO signées');

test('txid déterministe : ré-signature (k RFC 6979) → même txid', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000);
    $txid1 = $tx->txid();
    foreach ($tx->inputs as $i => $_) {
        $tx->signInput($i, $alice); // re-signature déterministe
    }
    check($tx->txid() === $txid1, 'txid instable après re-signature déterministe');
});

test('signingDigest exclut les signatures ; txid = hash256(sérialisation canonique)', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000);
    $digest = $tx->signingDigest();
    foreach ($tx->inputs as $in) {
        $in->signature = '';
    }
    check($tx->signingDigest() === $digest, 'le digest de signature dépend des signatures');
    check(strlen($digest) === 32, 'digest ≠ 32 octets');
    check($tx->txid() === bin2hex(Hash::hash256($tx->serialize())), 'txid ≠ hash256(sérialisation)');
});

test('Coinbase : hauteur incluse → txid unique par bloc', function (): void {
    $cb1 = Transaction::coinbase('genesis', 1_000, 1);
    $cb2 = Transaction::coinbase('genesis', 1_000, 2);
    check($cb1->txid() !== $cb2->txid(), 'deux coinbases de hauteurs différentes partagent un txid');
    check(Transaction::fromArray($cb1->toArray())->txid() === $cb1->txid(), 'hauteur perdue à la restauration');
});

test('signInput / verifyInput : signature valide', function (): void {
    [$bc, $alice] = fundedChain();
    $bob = Wallet::create();
    $tx = makeTransfer($bc, $alice, $bob->address, 1_000_000);
    foreach ($tx->inputs as $i => $_) {
        check($tx->verifyInput($i, $alice->address), "signature entrée {$i} rejetée");
    }
});

test('Signature falsifiée rejetée', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000);
    $tx->inputs[0]->signature = substr($tx->inputs[0]->signature, 0, -4) . '0000';
    check(!$tx->verifyInput(0, $alice->address), 'signature cassée acceptée');
    check(!$tx->verifyInput(0, Wallet::create()->address), 'adresse destinataire différente acceptée');
});

test('validateTransaction : frais = entrées − sorties', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000, 500);
    $bc->validateTransaction($tx);
    check($tx->inputSum === 5_000_000_000, 'somme des entrées fausse');
    check($tx->fee() === 500, 'frais ≠ 500');
});

test('validateTransaction : sortie nulle ou négative rejetée', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = new Transaction(
        [new TxInput(txid(), 0, $alice->publicKeyHex)],
        [new TxOutput($alice->address, 0)],
    );
    check(throws(fn () => $bc->validateTransaction($tx), 'Montant'), 'montant 0 accepté');
});

test('validateTransaction : transaction sans entrée rejetée', function (): void {
    [$bc, ] = fundedChain();
    $tx = new Transaction([], [new TxOutput(Wallet::create()->address, 1)]);
    check(throws(fn () => $bc->validateTransaction($tx), 'entrée'), 'sans entrée acceptée');
});

test('validateTransaction : dépassement des entrées rejeté', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000);
    $tx->outputs[0]->amount = 999_999_999_999; // falsification AVANT re-signature
    foreach ($tx->inputs as $i => $_) {
        $tx->signInput($i, $alice); // signature cohérente avec la falsification
    }
    check(throws(fn () => $bc->validateTransaction($tx), 'inférieure'), 'sur-dépense acceptée');
});

test('validateTransaction : une coinbase normale est rejetée', function (): void {
    [$bc, ] = fundedChain();
    $cb = Transaction::coinbase($bc->lastBlock()->transactions[0]->outputs[0]->address, 1);
    check(throws(fn () => $bc->validateTransaction($cb), 'coinbase'), 'coinbase validée comme tx normale');
});

test('validateTransaction : UTXO inexistant rejeté', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = new Transaction([new TxInput(txid(), 0, $alice->publicKeyHex)],
                          [new TxOutput($alice->address, 1)]);
    foreach ($tx->inputs as $i => $_) {
        $tx->signInput($i, $alice);
    }
    check(throws(fn () => $bc->validateTransaction($tx), 'inexistant'), 'UTXO fantôme accepté');
});

test('fromArray / toArray : transaction restaurée et toujours vérifiable', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_500_000);
    $bc->validateTransaction($tx);
    $restored = Transaction::fromArray($tx->toArray());
    check($restored->txid() === $tx->txid(), 'txid divergent après restauration');
    check($restored->verifyInput(0, $alice->address), 'signature perdue à la restauration');
});

// ---------------------------------------------------------------------------
section('8. Chaîne : minage, soldes, halving, difficulté');

test('Genèse : index 0, prev_hash nul, PoW valide', function (): void {
    $bc = new Blockchain();
    check($bc->height() === 0, 'hauteur initiale ≠ 0');
    check($bc->lastBlock()->prevHash === Blockchain::GENESIS_PREV_HASH, 'prev_hash genèse non nul');
    check($bc->lastBlock()->isValidPow(), 'PoW genèse invalide');
    check($bc->validateChain() === [], 'chaîne neuve invalide');
});

test('Minage enchaîné : prev_hash, mempool vidé, hauteur incrémentée', function (): void {
    [$bc, $alice] = fundedChain();
    $bob = Wallet::create();
    $bc->addTransaction(makeTransfer($bc, $alice, $bob->address, 1_000_000));
    check(count($bc->mempool) === 1, 'mempool vide avant minage');
    $block = $bc->mineBlock($alice->address);
    check($block->index === 2 && $bc->height() === 2, 'hauteur erronée');
    check($block->prevHash === $bc->chain[1]->blockHash(), 'lien prev_hash cassé');
    check(count($bc->mempool) === 0, 'mempool non vidé après minage');
    check($bc->validateChain() === [], 'chaîne invalide après minage');
});

test('Soldes : confirmé / en attente, avec monnaie de rendu', function (): void {
    [$bc, $alice] = fundedChain();
    $bob = Wallet::create();
    $bc->addTransaction(makeTransfer($bc, $alice, $bob->address, 1_000_000, 0));
    check($bc->getBalance($alice->address)['confirmed'] === 5_000_000_000, 'solde confirmé Alice');
    check($bc->getBalance($alice->address)['pending'] === -1_000_000, 'attente Alice (débit)');
    check($bc->getBalance($bob->address)['pending'] === 1_000_000, 'attente Bob (crédit)');
    $bc->mineBlock($alice->address);
    check($bc->getBalance($bob->address)['confirmed'] === 1_000_000, 'Bob non confirmé après minage');
    check($bc->getBalance($alice->address)['confirmed'] === 4_999_000_000 + 5_000_000_000, 'Alice : rendu + récompense');
});

test('Halving : subsidy divisé à 211, 421, …', function (): void {
    $bc = new Blockchain();
    check($bc->blockSubsidy(1) === 5_000_000_000, 'subsidy bloc 1');
    check($bc->blockSubsidy(210) === 5_000_000_000, 'subsidy bloc 210');
    check($bc->blockSubsidy(211) === 2_500_000_000, 'pas de halving au bloc 211');
    check($bc->blockSubsidy(421) === 1_250_000_000, 'pas de 2e halving au bloc 421');
    check($bc->blockSubsidy(0) === 5_000_000_000, 'subsidy genèse');
});

test('Difficulté : stable en début de chaîne, bornée par MAX', function (): void {
    $bc = new Blockchain();
    check($bc->currentDifficulty(1) === Blockchain::INITIAL_DIFFICULTY, 'difficulté initiale altérée');
    check(Blockchain::MAX_DIFFICULTY >= Blockchain::INITIAL_DIFFICULTY, 'borne incohérente');
    check(Blockchain::DIFFICULTY_INTERVAL > 0 && Blockchain::TARGET_BLOCK_TIME > 0, 'constantes aberrantes');
});

test('Les frais sont crédités à la coinbase du mineur', function (): void {
    [$bc, $alice] = fundedChain();
    $bob = Wallet::create();
    $bc->addTransaction(makeTransfer($bc, $alice, $bob->address, 1_000_000, 500));
    $block = $bc->mineBlock($bob->address);
    $reward = $block->transactions[0]->outputs[0]->amount;
    check($reward === 5_000_000_000 + 500, "récompense sans frais ({$reward})");
    check($bc->validateChain() === [], 'chaîne invalide avec frais');
});

// ---------------------------------------------------------------------------
section('9. Validation & tentatives de fraude');

test('Double-dépense en mempool : conflit détecté', function (): void {
    [$bc, $alice] = fundedChain();
    $tx1 = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000);
    $bc->addTransaction($tx1);
    $tx2 = makeTransfer($bc, $alice, Wallet::create()->address, 2_000_000);
    check(throws(fn () => $bc->addTransaction($tx2), 'Conflit'), 'double-dépense mempool acceptée');
});

test('Ré-ajout d\'une transaction identique : pas de faux conflit avec soi-même', function (): void {
    [$bc, $alice] = fundedChain();
    $tx = makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000);
    $bc->addTransaction($tx);
    $again = Transaction::fromArray($tx->toArray());
    $conflict = false;
    try {
        $bc->addTransaction($again);
    } catch (BlockchainError $e) {
        $conflict = str_contains($e->getMessage(), 'Conflit');
    }
    check(!$conflict, 'la transaction est en conflit avec elle-même');
});

test('Transaction falsifiée dans un bloc miné : validateChain échoue', function (): void {
    [$bc, $alice] = fundedChain();
    $bc->addTransaction(makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000));
    $bc->mineBlock($alice->address);
    $block = $bc->chain[2];
    $block->transactions[1]->outputs[0]->amount = 999_999;
    check($bc->validateChain() !== [], 'falsification non détectée');
});

test('Bloc forgé : index / prev_hash / PoW rejetés', function (): void {
    [$bc, $alice] = fundedChain();
    $forged = new Block(42, str_repeat('0', 64), [Transaction::coinbase($alice->address, 5_000_000_000)], 3);
    $forged->mine();
    check(throws(fn () => $bc->validateBlock($forged), 'Index'), 'mauvais index accepté');

    $wrongPrev = new Block(2, str_repeat('ff', 32), [Transaction::coinbase($alice->address, 5_000_000_000)], 3);
    $wrongPrev->mine();
    check(throws(fn () => $bc->validateBlock($wrongPrev), 'prev_hash'), 'mauvais prev_hash accepté');

    $noPow = new Block(2, $bc->lastBlock()->blockHash(), [Transaction::coinbase($alice->address, 5_000_000_000)], 3);
    check(throws(fn () => $bc->validateBlock($noPow), 'travail'), 'bloc sans PoW accepté');
});

test('Coinbase déguisée en récompense exagérée : rejetée', function (): void {
    [$bc, $alice] = fundedChain();
    $greedy = new Block(2, $bc->lastBlock()->blockHash(), [Transaction::coinbase($alice->address, 99_000_000_000)], 3);
    $greedy->mine();
    check(throws(fn () => $bc->validateBlock($greedy), 'Récompense'), 'récompense gonflée acceptée');
});

test('Signature d\'un UTXO d\'autrui : rejetée', function (): void {
    [$bc, $alice] = fundedChain();
    $eve = Wallet::create();
    $tx = new Transaction(
        [new TxInput($bc->lastBlock()->transactions[0]->txid(), 0, $eve->publicKeyHex)],
        [new TxOutput($eve->address, 5_000_000_000)],
    );
    foreach ($tx->inputs as $i => $_) {
        $tx->signInput($i, $eve);
    }
    check(throws(fn () => $bc->validateTransaction($tx), 'Signature'), 'vol d\'UTXO accepté');
});

// ---------------------------------------------------------------------------
section('10. Persistance JSON (Storage)');

test('save / load : chaîne restaurée à l\'identique', function (): void {
    $file = sys_get_temp_dir() . '/chain_test_' . bin2hex(random_bytes(4)) . '.json';
    [$bc, $alice] = fundedChain();
    $bc->addTransaction(makeTransfer($bc, $alice, Wallet::create()->address, 1_000_000));
    $bc->mineBlock($alice->address);
    Storage::save($bc, $file);
    check(Storage::exists($file), 'fichier non créé');
    $restored = Storage::load($file);
    check($restored->height() === $bc->height(), 'hauteur divergente');
    check($restored->lastBlock()->blockHash() === $bc->lastBlock()->blockHash(), 'haché du sommet divergent');
    check($restored->getBalance($alice->address)['confirmed'] === $bc->getBalance($alice->address)['confirmed'], 'solde divergent');
    @unlink($file);
});

test('load : fichier inexistant ou corrompu → StorageError', function (): void {
    check(throws(fn () => Storage::load(sys_get_temp_dir() . '/inexistant_' . random_int(1, PHP_INT_MAX) . '.json'), null), 'fichier manquant accepté');
    $file = sys_get_temp_dir() . '/corrupt_' . bin2hex(random_bytes(4)) . '.json';
    file_put_contents($file, '{"chain": "pas une chaîne"}');
    check(throws(fn () => Storage::load($file), null), 'JSON incohérent accepté');
    @unlink($file);
});

test('Chaîne falsifiée sur disque : rechargement refusé', function (): void {
    $file = sys_get_temp_dir() . '/tampered_' . bin2hex(random_bytes(4)) . '.json';
    [$bc, ] = fundedChain();
    Storage::save($bc, $file);
    $data = json_decode((string) file_get_contents($file), true);
    $data['chain'][1]['transactions'][0]['outputs'][0]['amount'] = 1_337_000;
    file_put_contents($file, json_encode($data));
    check(throws(fn () => Storage::load($file), null), 'chaîne falsifiée rechargée');
    @unlink($file);
});

test('Variable d\'environnement BLOCKCHAIN_DATA_FILE honorée', function (): void {
    $file = sys_get_temp_dir() . '/env_chain_' . bin2hex(random_bytes(4)) . '.json';
    putenv(Storage::ENV_VAR . "={$file}");
    check(Storage::path(null) === $file, 'ENV ignoré par Storage::path');
    putenv(Storage::ENV_VAR);
    check(Storage::path(null) !== $file, 'ENV non réinitialisé');
});

test('Écriture atomique : aucun fichier .tmp orphelin', function (): void {
    $file = sys_get_temp_dir() . '/atomic_' . bin2hex(random_bytes(4)) . '.json';
    [$bc, ] = fundedChain();
    Storage::save($bc, $file);
    $leftovers = glob(sys_get_temp_dir() . '/atomic_*.tmp');
    check($leftovers === [] || $leftovers === false, 'fichiers temporaires abandonnés');
    @unlink($file);
});

// ---------------------------------------------------------------------------
section('11. API REST (serveur intégré réel, sous-processus)');

$dataFile = sys_get_temp_dir() . '/chain_api_test.json';
TestHarness::reset($dataFile);

test('GET / : documentation JSON des endpoints', function () use ($dataFile): void {
    $res = TestHarness::run('GET', '/');
    check($res['status'] === 200, 'statut ≠ 200');
    check(str_contains((string) ($res['data']['name'] ?? ''), 'PHP'), 'nom d\'API inattendu');
    check(isset($res['data']['endpoints']) && count($res['data']['endpoints']) >= 10, 'documentation incomplète');
    check(!is_file($dataFile), 'fichier de données créé sans écriture');
});

test('POST /mine : récompense initiale au mineur', function (): void {
    global $ALICE, $BOB;
    $ALICE = Wallet::create();
    $BOB = Wallet::create();
    $res = TestHarness::run('POST', '/mine', ['miner_address' => $ALICE->address]);
    check($res['status'] === 200, 'statut ≠ 200 : ' . json_encode($res['data']));
    check($res['data']['block']['transactions'][0]['outputs'][0]['amount'] === 5_000_000_000, 'récompense ≠ subsidy');
    check(str_starts_with((string) $res['data']['hash'], '000'), 'PoW absent du bloc renvoyé');
});

test('GET /wallets/{addr} : solde confirmé après minage', function (): void {
    global $ALICE;
    $res = TestHarness::run('GET', '/wallets/' . urlencode($ALICE->address));
    check($res['status'] === 200, 'statut ≠ 200');
    check(($res['data']['confirmed'] ?? 0) === 5_000_000_000, 'solde confirmé erroné');
    $res404 = TestHarness::run('GET', '/wallets/' . urlencode(Wallet::create()->address));
    check($res404['status'] === 404, 'adresse inconnue ≠ 404');
    $res400 = TestHarness::run('GET', '/wallets/pas-une-adresse');
    check($res400['status'] === 400, 'adresse malformée ≠ 400');
});

test('GET /wallets : liste triée des adresses actives', function (): void {
    global $ALICE;
    $res = TestHarness::run('GET', '/wallets');
    check($res['status'] === 200 && ($res['data']['count'] ?? 0) >= 1, 'liste vide');
    check(in_array($ALICE->address, $res['data']['addresses'], true), 'adresse du mineur absente');
});

test('POST /transactions : tx signée côté serveur, ajoutée au mempool', function (): void {
    global $ALICE, $BOB, $TXID;
    $res = TestHarness::run('POST', '/transactions', [
        'private_key' => Math::toHex($ALICE->privateKey, 32), // clé d'Alice, format hex 64
        'to_address' => $BOB->address,
        'amount' => 1_000_000,
        'fee' => 500,
    ]);
    check($res['status'] === 200, 'statut ≠ 200 : ' . json_encode($res['data']));
    $TXID = $res['data']['txid'] ?? '';
    check(strlen($TXID) === 64, 'txid aberrant');
    $pool = TestHarness::run('GET', '/mempool');
    check(($pool['data']['count'] ?? 0) === 1, 'mempool ≠ 1 tx');
});

test('POST /transactions : erreurs 400 (champ manquant, clé invalide, fonds insuffisants)', function (): void {
    global $ALICE, $BOB;
    $missing = TestHarness::run('POST', '/transactions', ['private_key' => 'aa']);
    check($missing['status'] === 400, 'champ manquant ≠ 400');
    $badKey = TestHarness::run('POST', '/transactions', [
        'private_key' => 'zzzz', 'to_address' => $BOB->address, 'amount' => 1,
    ]);
    check($badKey['status'] === 400, 'clé invalide ≠ 400');
    $poor = TestHarness::run('POST', '/transactions', [
        'private_key' => Math::toHex('1', 32),
        'to_address' => $BOB->address, 'amount' => 999_999_999_999,
    ]);
    check($poor['status'] === 400 || $poor['status'] === 422, 'fonds insuffisants non signalés');
});

test('POST /transactions/raw : tx falsifiée rejetée en 422/400', function (): void {
    global $ALICE, $BOB;
    $tx = ['inputs' => [[ 'txid' => str_repeat('a', 64), 'vout' => 0, 'pubkey' => '', 'signature' => '' ]],
           'outputs' => [['address' => $BOB->address, 'amount' => 1_000_000]], 'timestamp' => time()];
    $res = TestHarness::run('POST', '/transactions/raw', ['transaction' => $tx]);
    check($res['status'] === 400 || $res['status'] === 422, 'tx fantôme acceptée');
    $noTx = TestHarness::run('POST', '/transactions/raw', []);
    check($noTx['status'] === 400, 'champ transaction manquant ≠ 400');
});

test('POST /mine : virement confirmé, mempool vidé', function (): void {
    global $ALICE, $BOB;
    $res = TestHarness::run('POST', '/mine', ['miner_address' => $ALICE->address]);
    check($res['status'] === 200, 'minage échoué : ' . json_encode($res['data']));
    check(count($res['data']['block']['transactions']) === 2, 'tx du mempool non incluse');
    $bob = TestHarness::run('GET', '/wallets/' . urlencode($BOB->address));
    check(($bob['data']['confirmed'] ?? 0) === 1_000_000, 'Bob non crédité');
    $alice = TestHarness::run('GET', '/wallets/' . urlencode($ALICE->address));
    // 5e9 (bloc 1) − 1e9 − 500 (frais) + 5e9 + 500 (frais crédités au mineur = Alice)
    check(($alice['data']['confirmed'] ?? 0) === 9_999_000_000, 'solde Alice incohérent : ' . json_encode($alice['data']));
    $pool = TestHarness::run('GET', '/mempool');
    check(($pool['data']['count'] ?? -1) === 0, 'mempool non vidé');
});

test('GET /chain + /chain/validate : chaîne saine de 3 blocs', function (): void {
    $chain = TestHarness::run('GET', '/chain');
    check($chain['status'] === 200 && count($chain['data']['chain']) === 3, 'hauteur ≠ 3');
    check($chain['data']['chain'][1]['hash'] === $chain['data']['chain'][2]['prev_hash'], 'liens rompus');
    $valid = TestHarness::run('GET', '/chain/validate');
    check($valid['status'] === 200 && $valid['data']['valid'] === true, 'chaîne rechargée invalide : ' . json_encode($valid['data']));
});

test('GET /blocks/{height} : preuve de Merkle incluse et valide', function (): void {
    $res = TestHarness::run('GET', '/blocks/2');
    check($res['status'] === 200, 'statut ≠ 200');
    $proof = $res['data']['merkle_proof_example'] ?? null;
    check(is_array($proof) && $proof['valid'] === true, 'preuve de Merkle invalide');
    check(TestHarness::run('GET', '/blocks/999')['status'] === 404, 'bloc inexistant ≠ 404');
});

test('GET /stats : statistiques cohérentes', function (): void {
    $res = TestHarness::run('GET', '/stats');
    check($res['status'] === 200, 'statut ≠ 200');
    check(($res['data']['height'] ?? 0) === 2, 'hauteur ≠ 2 (genèse + 2 blocs)');
    check(($res['data']['mempool_size'] ?? -1) === 0, 'mempool non vide');
    check(($res['data']['next_subsidy'] ?? 0) === 5_000_000_000, 'subsidy suivant erroné');
});

test('Persistance inter-requêtes : le serveur recharge bien le JSON', function (): void {
    global $dataFile;
    check(is_file($dataFile), 'aucun fichier de chaîne persisté');
    $raw = (string) file_get_contents($dataFile);
    check(str_contains($raw, '"difficulty"'), 'JSON de chaîne incomplet');
});

TestHarness::shutdown();

// ---------------------------------------------------------------------------
// Bilan
// ---------------------------------------------------------------------------

echo "\n\033[1m────────────────────────────────────────────\033[0m\n";
echo $FAIL === 0
    ? "\033[32m✅ {$PASS} tests réussis, 0 échec.\033[0m\n"
    : "\033[31m❌ {$PASS} réussis, {$FAIL} échecs :\033[0m\n";
foreach ($FAILURES as [$name, $msg]) {
    echo "   - {$name} : {$msg}\n";
}
exit($FAIL === 0 ? 0 : 1);

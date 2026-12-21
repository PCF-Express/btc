<?php

declare(strict_types=1);

namespace Cryptohub;

/**
 * Blockchain — la chaîne : mempool, minage, validation intégrale, UTXO.
 *
 * Règles (à la manière simplifiée de Bitcoin) :
 *  - modèle UTXO : chaque entrée dépense un sortant non encore dépensé ;
 *  - la transaction coinbase crée la récompense (subvention + frais) ;
 *  - la subvention est divisée par deux tous les HALVING_INTERVAL blocs ;
 *  - la difficulté s'ajuste tous les DIFFICULTY_INTERVAL blocs ;
 *  - validateChain() rejoue toutes les règles et remonte chaque fraude.
 */
final class Blockchain
{
    public const GENESIS_PREV_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    public const INITIAL_DIFFICULTY = 3;
    public const MAX_DIFFICULTY = 6;
    public const DIFFICULTY_INTERVAL = 8;
    public const TARGET_BLOCK_TIME = 20;      // secondes visées entre deux blocs
    public const SUBSIDY = 5_000_000_000;     // 50 « cryptos » en unités internes
    public const HALVING_INTERVAL = 210;
    public const MAX_MEMPOOL = 10_000;

    public int $difficulty = self::INITIAL_DIFFICULTY;

    /** @var Block[] */
    public array $chain = [];

    /** @var Transaction[] */
    public array $mempool = [];

    public function __construct(int $difficulty = self::INITIAL_DIFFICULTY)
    {
        $this->difficulty = $difficulty;
        $this->buildGenesis();
    }

    private function buildGenesis(): void
    {
        $genesisTx = Transaction::coinbase('genesis', 0);
        $genesis = new Block(0, self::GENESIS_PREV_HASH, [$genesisTx], $this->difficulty);
        $genesis->mine();
        $this->chain = [$genesis];
    }

    // ------------------------------------------------------------------
    // Index UTXO
    // ------------------------------------------------------------------

    /** Rejoue la chaîne et renvoie outpoint → [adresse, montant]. */
    public function computeUtxoSet(): array
    {
        $utxos = [];
        foreach ($this->chain as $block) {
            foreach ($block->transactions as $tx) {
                foreach ($tx->inputs as $txin) {
                    unset($utxos[$txin->txid . ':' . $txin->vout]);
                }
                $txid = $tx->txid();
                foreach ($tx->outputs as $i => $txout) {
                    $utxos[$txid . ':' . $i] = [$txout->address, $txout->amount];
                }
            }
        }
        return $utxos;
    }

    /** @return array{confirmed:int, pending:int, total:int} */
    public function getBalance(string $address): array
    {
        $utxos = $this->computeUtxoSet();
        $confirmed = 0;
        foreach ($utxos as [$addr, $amount]) {
            if ($addr === $address) {
                $confirmed += $amount;
            }
        }
        $pending = 0;
        foreach ($this->mempool as $tx) {
            foreach ($tx->inputs as $txin) {
                $key = $txin->txid . ':' . $txin->vout;
                if (isset($utxos[$key]) && $utxos[$key][0] === $address) {
                    $pending -= $utxos[$key][1];
                }
            }
            foreach ($tx->outputs as $out) {
                if ($out->address === $address) {
                    $pending += $out->amount;
                }
            }
        }
        return ['confirmed' => $confirmed, 'pending' => $pending, 'total' => $confirmed + $pending];
    }

    // ------------------------------------------------------------------
    // Mempool / transactions
    // ------------------------------------------------------------------

    public function height(): int
    {
        return $this->chain[count($this->chain) - 1]->index;
    }

    public function lastBlock(): Block
    {
        return $this->chain[count($this->chain) - 1];
    }

    public function addTransaction(Transaction $tx): string
    {
        $this->validateTransaction($tx);
        $this->mempool[] = $tx;
        return $tx->txid();
    }

    /**
     * Validation complète d'une transaction (hors coinbase).
     *
     * @param array<string, array{0:string,1:int}>|null $utxos
     */
    public function validateTransaction(Transaction $tx, ?array $utxos = null, bool $checkMempool = true): void
    {
        $utxos = $utxos ?? $this->computeUtxoSet();
        if ($tx->inputs === []) {
            throw new BlockchainError('Transaction sans entrée');
        }
        if ($tx->outputs === []) {
            throw new BlockchainError('Transaction sans sortie');
        }
        foreach ($tx->outputs as $out) {
            if ($out->amount <= 0) {
                throw new BlockchainError('Montant de sortie invalide (doit être > 0)');
            }
        }

        $seen = [];
        $inputSum = 0;
        foreach ($tx->inputs as $i => $txin) {
            if ($txin->txid === Transaction::COINBASE_TXID) {
                throw new BlockchainError('Une transaction normale ne peut pas être coinbase');
            }
            $key = $txin->txid . ':' . $txin->vout;
            if (isset($seen[$key])) {
                throw new BlockchainError('Entrée dupliquée dans la transaction');
            }
            $seen[$key] = true;
            if (!isset($utxos[$key])) {
                throw new BlockchainError("UTXO dépensé inexistant ou déjà dépensé : {$key}");
            }
            [$expectedAddress, $amount] = $utxos[$key];
            if (!$tx->verifyInput($i, $expectedAddress)) {
                throw new BlockchainError("Signature ECDSA invalide pour l'entrée {$i}");
            }
            $inputSum += $amount;
        }

        if ($inputSum < $tx->totalOut()) {
            throw new BlockchainError('Somme des entrées inférieure aux sorties');
        }

        // Pas de double-dépense avec le mempool déjà présent (hors elle-même).
        if ($checkMempool) {
            $ownTxid = $tx->txid();
            foreach ($this->mempool as $pending) {
                if ($pending->txid() === $ownTxid) {
                    continue;
                }
                foreach ($pending->inputs as $txin) {
                    $key = $txin->txid . ':' . $txin->vout;
                    if (isset($seen[$key])) {
                        throw new BlockchainError("Conflit avec une transaction en attente : {$key}");
                    }
                }
            }
        }

        $tx->inputSum = $inputSum;
    }

    // ------------------------------------------------------------------
    // Minage
    // ------------------------------------------------------------------

    private function assembleBlock(string $minerAddress, int $index): Block
    {
        $blockTxs = array_slice($this->mempool, 0, self::MAX_MEMPOOL);
        $utxos = $this->computeUtxoSet();
        $fees = 0;
        foreach ($blockTxs as $tx) {
            $sum = 0;
            foreach ($tx->inputs as $txin) {
                $sum += $utxos[$txin->txid . ':' . $txin->vout][1];
            }
            $tx->inputSum = $sum;
            $fees += $tx->fee();
        }
        $reward = $this->blockSubsidy($index) + $fees;
        // La hauteur dans la coinbase garantit son unicité (deux blocs minés
        // dans la même seconde auraient sinon le même txid et leurs récompenses
        // se confondraient dans l'index UTXO — règle Bitcoin/BIP34).
        array_unshift($blockTxs, Transaction::coinbase($minerAddress, $reward, $index));
        return new Block($index, $this->lastBlock()->blockHash(), $blockTxs,
                         $this->currentDifficulty($index));
    }

    public function currentDifficulty(int $index): int
    {
        if ($index < self::DIFFICULTY_INTERVAL || count($this->chain) < self::DIFFICULTY_INTERVAL) {
            return $this->difficulty;
        }
        if ($index % self::DIFFICULTY_INTERVAL !== 0) {
            return $this->difficulty;
        }
        $interval = array_slice($this->chain, -self::DIFFICULTY_INTERVAL);
        $actual = $interval[count($interval) - 1]->timestamp - $interval[0]->timestamp;
        $expected = self::TARGET_BLOCK_TIME * self::DIFFICULTY_INTERVAL;
        if ($actual < intdiv($expected, 2) && $this->difficulty < self::MAX_DIFFICULTY) {
            return $this->difficulty + 1;   // trop rapide → plus difficile
        }
        if ($actual > $expected * 2 && $this->difficulty > 1) {
            return $this->difficulty - 1;   // trop lent → plus facile
        }
        return $this->difficulty;
    }

    public function blockSubsidy(int $index): int
    {
        $halvings = $index > 0 ? intdiv($index - 1, self::HALVING_INTERVAL) : 0;
        return self::SUBSIDY >> $halvings;
    }

    /** Assemble le mempool en bloc, puis exécute la preuve de travail. */
    public function mineBlock(string $minerAddress): Block
    {
        if ($minerAddress === '') {
            throw new BlockchainError('Adresse du mineur requise');
        }
        $this->difficulty = $this->currentDifficulty($this->height() + 1);
        $block = $this->assembleBlock($minerAddress, $this->height() + 1);
        $block->prevHash = $this->lastBlock()->blockHash();
        $block->mine();
        $this->validateBlock($block);
        $this->chain[] = $block;

        $mined = [];
        foreach (array_slice($block->transactions, 1) as $tx) {
            $mined[$tx->txid()] = true;
        }
        $this->mempool = array_values(array_filter(
            $this->mempool,
            static fn (Transaction $tx): bool => !isset($mined[$tx->txid()])
        ));
        return $block;
    }

    // ------------------------------------------------------------------
    // Validation d'un bloc / de la chaîne
    // ------------------------------------------------------------------

    public function validateBlock(Block $block, ?Block $prevBlock = null): void
    {
        $prevBlock = $prevBlock ?? $this->lastBlock();
        if ($block->index !== $prevBlock->index + 1) {
            throw new BlockchainError('Index de bloc invalide');
        }
        if ($block->prevHash !== $prevBlock->blockHash()) {
            throw new BlockchainError('Lien prev_hash invalide');
        }
        if (!$block->isValidPow()) {
            throw new BlockchainError('Preuve de travail invalide');
        }
        if ($block->difficulty !== $this->currentDifficulty($block->index)) {
            throw new BlockchainError('Difficulté du bloc incorrecte');
        }
        if ($block->transactions === [] || !$block->transactions[0]->isCoinbase()) {
            throw new BlockchainError('Première transaction doit être la coinbase');
        }

        $utxos = $this->computeUtxoSet();
        $fees = 0;
        foreach (array_slice($block->transactions, 1) as $tx) {
            $this->validateTransaction($tx, $utxos, checkMempool: false);
            $fees += $tx->fee();
            foreach ($tx->inputs as $txin) {
                unset($utxos[$txin->txid . ':' . $txin->vout]);
            }
            foreach ($tx->outputs as $j => $out) {
                $utxos[$tx->txid() . ':' . $j] = [$out->address, $out->amount];
            }
        }

        $coinbase = $block->transactions[0];
        $expectedReward = $this->blockSubsidy($block->index) + $fees;
        if ($coinbase->totalOut() !== $expectedReward) {
            throw new BlockchainError(sprintf(
                'Récompense coinbase incorrecte : %d ≠ %d', $coinbase->totalOut(), $expectedReward));
        }
    }

    /** Revalide toute la chaîne depuis la genèse. @return string[] erreurs */
    public function validateChain(): array
    {
        $errors = [];
        $genesis = $this->chain[0];
        if ($genesis->index !== 0 || $genesis->prevHash !== self::GENESIS_PREV_HASH) {
            $errors[] = 'Genèse invalide';
        }
        if (!$genesis->isValidPow()) {
            $errors[] = 'Genèse : PoW invalide';
        }

        $utxos = [$genesis->transactions[0]->txid() . ':0' => ['genesis', 0]];
        $count = count($this->chain);
        for ($i = 1; $i < $count; $i++) {
            $prev = $this->chain[$i - 1];
            $block = $this->chain[$i];
            try {
                if ($block->prevHash !== $prev->blockHash()) {
                    throw new BlockchainError('prev_hash incorrect');
                }
                if (!$block->isValidPow()) {
                    throw new BlockchainError('PoW invalide');
                }
                if ($block->transactions === []) {
                    throw new BlockchainError('Bloc vide');
                }
                $fees = 0;
                foreach (array_slice($block->transactions, 1) as $tx) {
                    $this->validateTransaction($tx, $utxos, checkMempool: false);
                    $fees += $tx->fee();
                    foreach ($tx->inputs as $txin) {
                        unset($utxos[$txin->txid . ':' . $txin->vout]);
                    }
                    foreach ($tx->outputs as $j => $out) {
                        $utxos[$tx->txid() . ':' . $j] = [$out->address, $out->amount];
                    }
                }
                $coinbase = $block->transactions[0];
                if ($coinbase->totalOut() !== $this->blockSubsidy($block->index) + $fees) {
                    throw new BlockchainError('Récompense coinbase incorrecte');
                }
                foreach ($coinbase->inputs as $txin) {
                    if ($txin->txid !== Transaction::COINBASE_TXID) {
                        throw new BlockchainError('Entrée coinbase invalide');
                    }
                }
                $utxos[$coinbase->txid() . ':0'] = [$coinbase->outputs[0]->address, $coinbase->outputs[0]->amount];
            } catch (BlockchainError $e) {
                $errors[] = "Bloc {$block->index} : " . $e->getMessage();
            }
        }
        return $errors;
    }

    // ------------------------------------------------------------------
    // Sérialisation
    // ------------------------------------------------------------------

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'height' => $this->height(),
            'difficulty' => $this->difficulty,
            'mempool' => array_map(static fn (Transaction $tx): array => $tx->toArray(), $this->mempool),
            'chain' => array_map(static fn (Block $b): array => $b->toArray(), $this->chain),
        ];
    }

    public static function fromArray(array $data): self
    {
        $bc = new self();
        $bc->difficulty = (int) ($data['difficulty'] ?? self::INITIAL_DIFFICULTY);
        $bc->mempool = array_map(
            static fn (array $t): Transaction => Transaction::fromArray($t),
            $data['mempool'] ?? []
        );
        $bc->chain = array_map(
            static fn (array $b): Block => Block::fromArray($b),
            $data['chain']
        );
        return $bc;
    }
}

/** Règle de consensus violée. */
final class BlockchainError extends \RuntimeException
{
}

<?php

declare(strict_types=1);

namespace Cryptohub;

use Cryptohub\Crypto\Hash;

/**
 * Block — bloc avec preuve de travail.
 *
 * En-tête : index | timestamp | prev_hash | merkle_root | difficulty | nonce
 * hash256(en-tête) doit commencer par `difficulty` zéros hexadécimaux.
 */
final class Block
{
    /**
     * @param Transaction[] $transactions
     */
    public function __construct(
        public int $index,
        public string $prevHash,
        public array $transactions = [],
        public int $difficulty = Blockchain::INITIAL_DIFFICULTY,
        public int $nonce = 0,
        public int $timestamp = 0,
        public string $hash = '',
    ) {
        if ($this->timestamp === 0) {
            $this->timestamp = time();
        }
    }

    public function merkleRoot(): string
    {
        return Merkle::root(array_map(static fn (Transaction $tx): string => $tx->txid(), $this->transactions));
    }

    public function header(?int $nonce = null): string
    {
        return sprintf('%d|%d|%s|%s|%d|%d',
            $this->index, $this->timestamp, $this->prevHash,
            $this->merkleRoot(), $this->difficulty, $nonce ?? $this->nonce);
    }

    public function blockHash(): string
    {
        return bin2hex(Hash::hash256($this->header()));
    }

    public static function meetsTarget(string $hash, int $difficulty): bool
    {
        return str_starts_with($hash, str_repeat('0', $difficulty));
    }

    /** Miner = trouver le nonce tel que hash256(en-tête) soit « petit ». */
    public function mine(): string
    {
        $prefix = str_repeat('0', $this->difficulty);
        $nonce = 0;
        while (true) {
            $candidate = bin2hex(Hash::hash256($this->header($nonce)));
            if (str_starts_with($candidate, $prefix)) {
                $this->nonce = $nonce;
                $this->hash = $candidate;
                return $candidate;
            }
            $nonce++;
        }
    }

    public function isValidPow(): bool
    {
        return self::meetsTarget($this->blockHash(), $this->difficulty);
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'index' => $this->index,
            'prev_hash' => $this->prevHash,
            'hash' => $this->hash !== '' ? $this->hash : $this->blockHash(),
            'merkle_root' => $this->merkleRoot(),
            'difficulty' => $this->difficulty,
            'nonce' => $this->nonce,
            'timestamp' => $this->timestamp,
            'transactions' => array_map(static fn (Transaction $tx): array => $tx->toArray(), $this->transactions),
        ];
    }

    public static function fromArray(array $data): self
    {
        $block = new self(
            index: (int) $data['index'],
            prevHash: (string) $data['prev_hash'],
            difficulty: (int) $data['difficulty'],
            nonce: (int) $data['nonce'],
            timestamp: (int) $data['timestamp'],
        );
        $block->hash = (string) ($data['hash'] ?? '');
        $block->transactions = array_map(
            static fn (array $t): Transaction => Transaction::fromArray($t),
            $data['transactions']
        );
        return $block;
    }
}

<?php

declare(strict_types=1);

namespace Cryptohub;

use Cryptohub\Crypto\Hash;
use Cryptohub\Crypto\Secp256k1;

/**
 * Transaction — modèle UTXO, entrées signées en ECDSA secp256k1.
 *
 * txid = hash256(sérialisation canonique JSON complète).
 * Digest signé = hash256(sérialisation canonique avec signatures vides).
 */
final class Transaction
{
    public const COINBASE_TXID = '0000000000000000000000000000000000000000000000000000000000000000';
    public const COINBASE_VOUT = -1;

    /** Somme des entrées (renseignée par la blockchain lors de la validation). */
    public ?int $inputSum = null;

    /**
     * @param TxInput[]  $inputs
     * @param TxOutput[] $outputs
     */
    public function __construct(
        public array $inputs = [],
        public array $outputs = [],
        public int $timestamp = 0,
        public ?int $height = null, // réservé à la coinbase : hauteur du bloc miné
    ) {
        if ($this->timestamp === 0) {
            $this->timestamp = time();
        }
    }

    // ------------------------------------------------------------------
    // Sérialisation canonique
    // ------------------------------------------------------------------

    public function serialize(bool $includeSignatures = true): string
    {
        $inputs = array_map(static function (TxInput $in) use ($includeSignatures): array {
            $data = $in->toArray();
            if (!$includeSignatures) {
                $data['signature'] = '';
            }
            return $data;
        }, $this->inputs);
        $outputs = array_map(static fn (TxOutput $out): array => $out->toArray(), $this->outputs);

        $payload = ['inputs' => $inputs, 'outputs' => $outputs, 'timestamp' => $this->timestamp];
        if ($this->height !== null) {
            $payload['height'] = $this->height; // unicité de la coinbase (règle Bitcoin : BIP34)
        }
        self::ksortRecursive($payload);
        return json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    private static function ksortRecursive(array &$array): void
    {
        ksort($array);
        foreach ($array as &$value) {
            if (is_array($value)) {
                self::ksortRecursive($value);
            }
        }
    }

    public function txid(): string
    {
        return bin2hex(Hash::hash256($this->serialize()));
    }

    public function signingDigest(): string
    {
        return Hash::hash256($this->serialize(includeSignatures: false));
    }

    // ------------------------------------------------------------------
    // Montants
    // ------------------------------------------------------------------

    public function totalOut(): int
    {
        return array_sum(array_map(static fn (TxOutput $o): int => $o->amount, $this->outputs));
    }

    public function fee(): int
    {
        if ($this->isCoinbase() || $this->inputSum === null) {
            return 0;
        }
        return $this->inputSum - $this->totalOut();
    }

    // ------------------------------------------------------------------
    // Signature / vérification
    // ------------------------------------------------------------------

    public function isCoinbase(): bool
    {
        return count($this->inputs) === 1
            && $this->inputs[0]->txid === self::COINBASE_TXID
            && $this->inputs[0]->vout === self::COINBASE_VOUT;
    }

    /** Signe l'entrée $index avec la clé privée du portefeuille. */
    public function signInput(int $index, Wallet $wallet): void
    {
        $txin = $this->inputs[$index];
        if ($this->isCoinbase()) {
            throw new \LogicException('Une transaction coinbase ne se signe pas');
        }
        if ($wallet->publicKeyHex !== $txin->pubkey) {
            throw new \InvalidArgumentException('La clé publique du wallet ne correspond pas à l\'entrée');
        }
        [$r, $s] = Secp256k1::sign($wallet->privateKey, $this->signingDigest());
        $txin->signature = bin2hex(Secp256k1::derEncode($r, $s));
    }

    /** Vérifie l'entrée $index par rapport à l'adresse du sortant dépensé. */
    public function verifyInput(int $index, string $expectedAddress): bool
    {
        $txin = $this->inputs[$index];
        if ($this->isCoinbase()) {
            return true;
        }
        if ($txin->pubkey === '' || $txin->signature === '') {
            return false;
        }
        try {
            $pubKey = Secp256k1::decompressPubkey(hex2bin($txin->pubkey));
        } catch (\Throwable) {
            return false;
        }
        if (Wallet::addressFromPubkeyHex($txin->pubkey) !== $expectedAddress) {
            return false;
        }
        try {
            [$r, $s] = Secp256k1::derDecode(hex2bin($txin->signature));
        } catch (\Throwable) {
            return false;
        }
        return Secp256k1::verify($pubKey, $this->signingDigest(), [$r, $s]);
    }

    // ------------------------------------------------------------------
    // Fabriques / sérialisation
    // ------------------------------------------------------------------

    public static function coinbase(string $minerAddress, int $amount, ?int $height = null): self
    {
        return new self(
            inputs: [new TxInput(self::COINBASE_TXID, self::COINBASE_VOUT)],
            outputs: [new TxOutput($minerAddress, $amount)],
            height: $height,
        );
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $data = [
            'txid' => $this->txid(),
            'inputs' => array_map(static fn (TxInput $i): array => $i->toArray(), $this->inputs),
            'outputs' => array_map(static fn (TxOutput $o): array => $o->toArray(), $this->outputs),
            'timestamp' => $this->timestamp,
            'fee' => $this->fee(),
        ];
        if ($this->height !== null) {
            $data['height'] = $this->height;
        }
        return $data;
    }

    public static function fromArray(array $data): self
    {
        $tx = new self(
            inputs: array_map(static fn (array $i): TxInput => new TxInput(
                $i['txid'], (int) $i['vout'], $i['pubkey'] ?? '', $i['signature'] ?? ''
            ), $data['inputs']),
            outputs: array_map(static fn (array $o): TxOutput => new TxOutput(
                $o['address'], (int) $o['amount']
            ), $data['outputs']),
            timestamp: (int) ($data['timestamp'] ?? 0),
            height: isset($data['height']) ? (int) $data['height'] : null,
        );
        $tx->inputSum = isset($data['input_sum']) ? (int) $data['input_sum'] : null;
        return $tx;
    }
}

/** Référence à un UTXO dépensé, avec preuve de propriété (clé + signature). */
final class TxInput
{
    public function __construct(
        public string $txid,
        public int $vout,
        public string $pubkey = '',
        public string $signature = '',
    ) {
    }

    /** @return array{0:string,1:int} */
    public function outpoint(): array
    {
        return [$this->txid, $this->vout];
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return ['txid' => $this->txid, 'vout' => $this->vout,
                'pubkey' => $this->pubkey, 'signature' => $this->signature];
    }
}

/** Montant envoyé à une adresse (unités internes, façon satoshis). */
final class TxOutput
{
    public function __construct(
        public string $address,
        public int $amount,
    ) {
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return ['address' => $this->address, 'amount' => $this->amount];
    }
}

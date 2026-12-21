<?php

declare(strict_types=1);

namespace Cryptohub;

use Cryptohub\Crypto\Secp256k1;
use Cryptohub\Crypto\Hash;
use Cryptohub\Crypto\Math;

/**
 * Wallet — portefeuille : clés privée/publique, WIF, adresse.
 *
 * Adresse façon Bitcoin : Base58Check(version 0x00, hash160(clé publique compressée)).
 */
final class Wallet
{
    public const WIF_VERSION = 0x80;
    public const ADDRESS_VERSION = 0x00;

    private function __construct(
        public readonly string $privateKey,   // décimal
        public readonly string $publicKeyHex, // clé publique compressée (hex)
        public readonly string $address,
    ) {
    }

    public static function create(): self
    {
        return self::fromPrivateKey(Secp256k1::generatePrivateKey());
    }

    public static function fromPrivateKey(string $privateKeyDec): self
    {
        $point = Secp256k1::derivePublicKey($privateKeyDec);
        $pubHex = bin2hex(Secp256k1::compressPubkey($point));
        return new self($privateKeyDec, $pubHex, self::addressFromPubkeyHex($pubHex));
    }

    public static function fromWif(string $wif): self
    {
        [$version, $payload] = Hash::base58checkDecode($wif);
        if ($version !== self::WIF_VERSION) {
            throw new \InvalidArgumentException('Préfixe WIF inattendu');
        }
        if (strlen($payload) === 33 && str_ends_with($payload, "\x01")) {
            $payload = substr($payload, 0, -1);
        }
        if (strlen($payload) !== 32) {
            throw new \InvalidArgumentException('Charge utile WIF invalide');
        }
        return self::fromPrivateKey(Math::fromHex(bin2hex($payload)));
    }

    public static function addressFromPubkeyHex(string $pubkeyHex): string
    {
        $point = Secp256k1::decompressPubkey(hex2bin($pubkeyHex));
        return Hash::base58checkEncode(self::ADDRESS_VERSION, Hash::hash160(Secp256k1::compressPubkey($point)));
    }

    public function wif(): string
    {
        $payload = Math::decToBytes($this->privateKey, 32) . "\x01";
        return Hash::base58checkEncode(self::WIF_VERSION, $payload);
    }

    public static function isValidAddress(?string $address): bool
    {
        if (!is_string($address) || strlen($address) < 25 || strlen($address) > 40) {
            return false;
        }
        try {
            [$version, $payload] = Hash::base58checkDecode($address);
        } catch (\Throwable) {
            return false;
        }
        return $version === self::ADDRESS_VERSION && strlen($payload) === 20;
    }

    /** @return array<string, string> */
    public function toArray(bool $includePrivate = false): array
    {
        $data = ['address' => $this->address, 'public_key' => $this->publicKeyHex];
        if ($includePrivate) {
            $data['private_key'] = Math::toHex($this->privateKey, 32);
            $data['wif'] = $this->wif();
        }
        return $data;
    }
}

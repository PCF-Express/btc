<?php

declare(strict_types=1);

namespace Cryptohub\Crypto;

/**
 * Secp256k1 — courbe elliptique et signatures ECDSA réelles.
 *
 * Les points sont représentés par [x, y] en chaînes décimales, ou null
 * pour le point à l'infini (élément neutre du groupe).
 *
 * La signature ECDSA utilise un nonce k déterministe (RFC 6979, HMAC-SHA256)
 * et normalise s en « low-s » (s ≤ n/2), comme sur Bitcoin, afin d'éliminer
 * la malléabilité des transactions.
 */
final class Secp256k1
{
    /** p = 2^256 − 2^32 − 977 : le module du corps premier Fp. */
    public const P_HEX = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';
    /** n : l'ordre du groupe générateur. */
    public const N_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';
    /** b de l'équation y² = x³ + ax + b (a = 0 pour secp256k1). */
    public const B_HEX = '07';
    /** Le point générateur G. */
    public const GX_HEX = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    public const GY_HEX = '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';

    public static function P(): string { return Math::fromHex(self::P_HEX); }
    public static function N(): string { return Math::fromHex(self::N_HEX); }

    /** @return array{0:string,1:string} */
    public static function G(): array
    {
        return [Math::fromHex(self::GX_HEX), Math::fromHex(self::GY_HEX)];
    }

    // ------------------------------------------------------------------
    // Arithmétique sur les points
    // ------------------------------------------------------------------

    /** Addition de deux points (formules chord-tangent). */
    public static function pointAdd(?array $p1, ?array $p2): ?array
    {
        if ($p1 === null) { return $p2; }
        if ($p2 === null) { return $p1; }
        [$x1, $y1] = $p1;
        [$x2, $y2] = $p2;
        $p = self::P();

        if ($x1 === $x2 && Math::mod(Math::add($y1, $y2), $p) === '0') {
            return null; // droite verticale : p + (−p) = ∞
        }

        if ($x1 === $x2 && $y1 === $y2) {
            // Doublement : pente = 3x² / 2y  (a = 0 sur secp256k1)
            $slope = Math::mod(Math::mul('3', Math::mul($x1, $x1)), $p);
            $slope = Math::mul($slope, Math::invMod(Math::add($y1, $y1), $p));
        } else {
            // Addition générale : pente = (y2 − y1) / (x2 − x1)
            $slope = Math::mul(Math::sub($y2, $y1), Math::invMod(Math::sub($x2, $x1), $p));
        }
        $slope = Math::mod($slope, $p);

        $x3 = Math::mod(Math::sub(Math::sub(Math::mul($slope, $slope), $x1), $x2), $p);
        $y3 = Math::mod(Math::sub(Math::mul($slope, Math::sub($x1, $x3)), $y1), $p);
        return [$x3, $y3];
    }

    /** Multiplication scalaire k·P par double-and-add. */
    public static function pointMul(string $k, ?array $point = null): ?array
    {
        $point = $point ?? self::G();
        $n = self::N();
        if (Math::mod($k, $n) === '0') {
            return null;
        }
        $result = null;
        $addend = $point;
        $v = $k;
        while (Math::cmp($v, '0') > 0) {
            if (Math::mod($v, '2') === '1') {
                $result = self::pointAdd($result, $addend);
            }
            $addend = self::pointAdd($addend, $addend);
            $v = self::div2($v);
        }
        return $result;
    }

    /** v / 2 (division entière, le nombre est positif). */
    public static function div2(string $v): string
    {
        return Math::divMod($v, '2')[0];
    }

    /** y² ≡ x³ + 7 (mod p) ? */
    public static function isOnCurve(?array $point): bool
    {
        if ($point === null) {
            return true;
        }
        [$x, $y] = $point;
        $p = self::P();
        $left = Math::mod(Math::mul($y, $y), $p);
        $right = Math::mod(Math::add(Math::add(Math::mul($x, Math::mul($x, $x)), '0'), Math::fromHex(self::B_HEX)), $p);
        return $left === $right;
    }

    // ------------------------------------------------------------------
    // Clés publiques (sérialisation compressée 33 octets)
    // ------------------------------------------------------------------

    public static function compressPubkey(array $point): string
    {
        [$x, $y] = $point;
        $prefix = Math::mod($y, '2') === '0' ? "\x02" : "\x03";
        return $prefix . Math::decToBytes($x, 32);
    }

    public static function decompressPubkey(string $data): array
    {
        if (strlen($data) !== 33 || !in_array($data[0], ["\x02", "\x03"], true)) {
            throw new \InvalidArgumentException('Clé publique compressée invalide (préfixe 02/03 + 32 octets attendus)');
        }
        $p = self::P();
        $x = Math::fromHex(bin2hex(substr($data, 1)));
        if (Math::cmp($x, $p) >= 0) {
            throw new \InvalidArgumentException('Coordonnée x hors du corps Fp');
        }
        // y = ±√(x³+7) avec p ≡ 3 (mod 4) : racine = a^((p+1)/4)
        $ySq = Math::mod(Math::add(Math::mul($x, Math::mul($x, $x)), Math::fromHex(self::B_HEX)), $p);
        $exponent = self::div2(self::div2(Math::add($p, '1')));  // (p+1)/4
        $y = Math::powMod($ySq, $exponent, $p);
        if (Math::mod(Math::mul($y, $y), $p) !== $ySq) {
            throw new \InvalidArgumentException('x ne correspond à aucun point sur la courbe');
        }
        if (Math::mod($y, '2') !== (string) (ord($data[0]) % 2)) {
            $y = Math::mod(Math::sub($p, $y), $p);
        }
        $point = [$x, $y];
        if (!self::isOnCurve($point)) {
            throw new \InvalidArgumentException('Point reconstitué hors courbe');
        }
        return $point;
    }

    // ------------------------------------------------------------------
    // ECDSA : nonce RFC 6979, signature, vérification
    // ------------------------------------------------------------------

    /** Nonce k déterministe (RFC 6979 §3.2, HMAC-SHA256). */
    public static function rfc6979Nonce(string $privKeyDec, string $msgHash32): string
    {
        $n = self::N();
        $x = str_pad(Math::decToBytes($privKeyDec, 32), 32, "\x00", STR_PAD_LEFT);
        $h1 = $msgHash32;

        $V = str_repeat("\x01", 32);
        $K = str_repeat("\x00", 32);
        $K = hash_hmac('sha256', $V . "\x00" . $x . $h1, $K, true);
        $V = hash_hmac('sha256', $V, $K, true);
        $K = hash_hmac('sha256', $V . "\x01" . $x . $h1, $K, true);
        $V = hash_hmac('sha256', $V, $K, true);

        while (true) {
            $V = hash_hmac('sha256', $V, $K, true);
            $k = Math::fromHex(bin2hex($V));   // bits2int (haché = 256 bits comme n)
            if (Math::cmp($k, '1') >= 0 && Math::cmp($k, $n) < 0) {
                return $k;
            }
            $K = hash_hmac('sha256', $V . "\x00", $K, true);
            $V = hash_hmac('sha256', $V, $K, true);
        }
    }

    /** @return array{0:string,1:string} signature (r, s) en décimal, normalisée low-s */
    public static function sign(string $privKeyDec, string $msgHash32): array
    {
        $n = self::N();
        if (Math::cmp($privKeyDec, '1') < 0 || Math::cmp($privKeyDec, $n) >= 0) {
            throw new \InvalidArgumentException('Clé privée hors de l\'intervalle [1, n-1]');
        }
        if (strlen($msgHash32) !== 32) {
            throw new \InvalidArgumentException('Le haché à signer doit faire 32 octets');
        }
        $z = self::bits2int($msgHash32);
        $k = self::rfc6979Nonce($privKeyDec, $msgHash32);
        $point = self::pointMul($k);
        if ($point === null) {
            throw new \RuntimeException('k·G = ∞, cas impossible en pratique');
        }
        $r = Math::mod($point[0], $n);
        if ($r === '0') {
            throw new \RuntimeException('r = 0, recommencer');
        }
        $kInv = Math::invMod($k, $n);
        $s = Math::mod(Math::mul($kInv, Math::add($z, Math::mul($r, $privKeyDec))), $n);
        if ($s === '0') {
            throw new \RuntimeException('s = 0, recommencer');
        }
        // Normalisation low-s : si s > n/2, s' = n − s.
        $halfN = self::div2($n);
        if (Math::cmp($s, $halfN) > 0) {
            $s = Math::mod(Math::sub($n, $s), $n);
        }
        return [$r, $s];
    }

    public static function verify(?array $pubKey, string $msgHash32, array $sig): bool
    {
        if (!self::isOnCurve($pubKey)) {
            return false;
        }
        [$r, $s] = $sig;
        $n = self::N();
        if (Math::cmp($r, '1') < 0 || Math::cmp($r, $n) >= 0
            || Math::cmp($s, '1') < 0 || Math::cmp($s, $n) >= 0) {
            return false;
        }
        if (strlen($msgHash32) !== 32) {
            throw new \InvalidArgumentException('Le haché signé doit faire 32 octets');
        }
        $z = self::bits2int($msgHash32);
        $sInv = Math::invMod($s, $n);
        $u1 = Math::mod(Math::mul($z, $sInv), $n);
        $u2 = Math::mod(Math::mul($r, $sInv), $n);
        $point = self::pointAdd(self::pointMul($u1), self::pointMul($u2, $pubKey));
        if ($point === null) {
            return false;
        }
        return Math::mod($point[0], $n) === $r;
    }

    /** Tronque un haché de 32 octets en entier (big-endian) : bits2int. */
    private static function bits2int(string $hash32): string
    {
        return Math::fromHex(bin2hex($hash32));
    }

    // ------------------------------------------------------------------
    // Encodage DER des signatures
    // ------------------------------------------------------------------

    public static function derEncode(string $r, string $s): string
    {
        $encInt = static function (string $v): string {
            // 33 octets suffisent toujours (valeurs ≤ 256 bits) ; on retire
            // les zéros de tête puis on préserve le bit de signe DER.
            $hex = ltrim(Math::toHex($v, 33), '0');
            if ($hex === '') {
                $hex = '00';
            }
            if (strlen($hex) % 2 === 1) {
                $hex = '0' . $hex;
            }
            $bytes = hex2bin($hex);
            if (ord($bytes[0]) & 0x80) {
                $bytes = "\x00" . $bytes;
            }
            return "\x02" . chr(strlen($bytes)) . $bytes;
        };
        $body = $encInt($r) . $encInt($s);
        return "\x30" . chr(strlen($body)) . $body;
    }

    /** @return array{0:string,1:string} (r, s) en décimal */
    public static function derDecode(string $der): array
    {
        $len = strlen($der);
        if ($len < 8 || $der[0] !== "\x30" || ord($der[1]) !== $len - 2) {
            throw new \InvalidArgumentException('En-tête DER invalide');
        }
        $pos = 2;
        $readInt = static function (string $der, int &$pos): string {
            if ($der[$pos] !== "\x02") {
                throw new \InvalidArgumentException('Entier DER attendu');
            }
            $intLen = ord($der[$pos + 1]);
            $bytes = substr($der, $pos + 2, $intLen);
            $pos += 2 + $intLen;
            return Math::fromHex(bin2hex($bytes));
        };
        $r = $readInt($der, $pos);
        $s = $readInt($der, $pos);
        if ($pos !== $len) {
            throw new \InvalidArgumentException('Octets surnuméraires en fin de signature DER');
        }
        return [$r, $s];
    }

    // ------------------------------------------------------------------
    // Génération de clés
    // ------------------------------------------------------------------

    public static function generatePrivateKey(): string
    {
        return Math::randomBelow(self::N());
    }

    /** Q = k·G : clé publique dérivée (point). */
    public static function derivePublicKey(string $privKeyDec): ?array
    {
        $n = self::N();
        if (Math::cmp($privKeyDec, '1') < 0 || Math::cmp($privKeyDec, $n) >= 0) {
            throw new \InvalidArgumentException('Clé privée hors de l\'intervalle [1, n-1]');
        }
        return self::pointMul($privKeyDec);
    }
}

<?php

declare(strict_types=1);

namespace Cryptohub\Crypto;

/**
 * Hash — primitives de hachage de la blockchain.
 *
 *  - sha256 / hash256 (double SHA-256, convention Bitcoin) ;
 *  - hash160 = RIPEMD-160(SHA-256(x)), avec implémentation RIPEMD-160
 *    pure PHP en repli (hash('ripemd160') est absent de certaines builds
 *    d'OpenSSL, notamment PHP 8.3+/OpenSSL 3 par défaut) ;
 *  - Base58 / Base58Check (alphabet Bitcoin), sans dépendance big-int :
 *    l'arithmétique est faite directement sur les octets.
 */
final class Hash
{
    public static function sha256(string $data): string
    {
        return hash('sha256', $data, true);
    }

    public static function hash256(string $data): string
    {
        return hash('sha256', self::sha256($data), true);
    }

    public static function ripemd160(string $data): string
    {
        if (in_array('ripemd160', hash_algos(), true)) {
            return hash('ripemd160', $data, true);
        }
        return self::ripemd160Pure($data);
    }

    public static function hash160(string $data): string
    {
        return self::ripemd160(self::sha256($data));
    }

    // ------------------------------------------------------------------
    // RIPEMD-160 en pur PHP (spécification Hans Dobbertin et al., 1996)
    // ------------------------------------------------------------------

    public static function ripemd160Pure(string $data): string
    {
        $M = 0xFFFFFFFF;

        $rol = static fn (int $x, int $n): int => (($x << $n) | ($x >> (32 - $n))) & $M;

        $f = [
            static fn (int $x, int $y, int $z): int => $x ^ $y ^ $z,
            static fn (int $x, int $y, int $z): int => ($x & $y) | ((~$x & $M) & $z),
            static fn (int $x, int $y, int $z): int => (($x | (~$y & $M)) & $M) ^ $z,
            static fn (int $x, int $y, int $z): int => ($x & $z) | ((~$z & $M) & $y),
            static fn (int $x, int $y, int $z): int => $x ^ (($y | (~$z & $M)) & $M),
        ];

        $rL = [[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
               [7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8],
               [3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12],
               [1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2],
               [4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]];
        $rR = [[5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12],
               [6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2],
               [15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13],
               [8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14],
               [12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]];
        $sL = [[11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8],
               [7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12],
               [11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5],
               [11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12],
               [9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]];
        $sR = [[8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6],
               [9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11],
               [9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5],
               [15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8],
               [8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]];
        $kL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E];
        $kR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000];

        // Padding façon MD4 : 0x80, zéros, longueur en bits (little-endian 64 bits).
        $msg = $data;
        $bitLen = strlen($msg) * 8;
        $msg .= "\x80";
        while (strlen($msg) % 64 !== 56) {
            $msg .= "\x00";
        }
        for ($i = 0; $i < 8; $i++) {
            $msg .= chr(($bitLen >> (8 * $i)) & 0xFF);
        }

        $h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

        for ($off = 0, $len = strlen($msg); $off < $len; $off += 64) {
            $X = [];
            for ($i = 0; $i < 16; $i++) {
                $X[$i] = unpack('V', substr($msg, $off + $i * 4, 4))[1];
            }

            $al = $h[0]; $bl = $h[1]; $cl = $h[2]; $dl = $h[3]; $el = $h[4];
            $ar = $h[0]; $br = $h[1]; $cr = $h[2]; $dr = $h[3]; $er = $h[4];

            for ($j = 0; $j < 80; $j++) {
                $rnd = intdiv($j, 16);
                // Ligne gauche : f1..f5
                $t = ($rol(($al + $f[$rnd]($bl, $cl, $dl) + $X[$rL[$rnd][$j % 16]] + $kL[$rnd]) & $M, $sL[$rnd][$j % 16]) + $el) & $M;
                $al = $el; $el = $dl; $dl = $rol($cl, 10); $cl = $bl; $bl = $t;
                // Ligne droite : f5..f1
                $t = ($rol(($ar + $f[4 - $rnd]($br, $cr, $dr) + $X[$rR[$rnd][$j % 16]] + $kR[$rnd]) & $M, $sR[$rnd][$j % 16]) + $er) & $M;
                $ar = $er; $er = $dr; $dr = $rol($cr, 10); $cr = $br; $br = $t;
            }

            // Combinaison des deux lignes (rotation des registres initiaux).
            $new = [
                ($h[1] + $cl + $dr) & $M,
                ($h[2] + $dl + $er) & $M,
                ($h[3] + $el + $ar) & $M,
                ($h[4] + $al + $br) & $M,
                ($h[0] + $bl + $cr) & $M,
            ];
            $h = $new;
        }

        return pack('V5', ...$h);
    }

    // ------------------------------------------------------------------
    // Base58 / Base58Check (arithmétique par octets, sans big-int)
    // ------------------------------------------------------------------

    public const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

    public static function base58Encode(string $bytes): string
    {
        $zeros = 0;
        while ($zeros < strlen($bytes) && $bytes[$zeros] === "\x00") {
            $zeros++;
        }
        $digits = [];                       // little-endian en base 58
        foreach (str_split($bytes) as $byte) {
            $carry = ord($byte);
            for ($i = 0; $i < count($digits) || $carry !== 0; $i++) {
                $carry += ($digits[$i] ?? 0) << 8;
                $digits[$i] = $carry % 58;
                $carry = intdiv($carry, 58);
            }
        }
        $out = str_repeat('1', $zeros);
        for ($i = count($digits) - 1; $i >= 0; $i--) {
            $out .= self::BASE58_ALPHABET[$digits[$i]];
        }
        return $out === '' ? '' : $out;
    }

    public static function base58Decode(string $text): string
    {
        $map = array_flip(str_split(self::BASE58_ALPHABET));
        $zeros = 0;
        while ($zeros < strlen($text) && $text[$zeros] === '1') {
            $zeros++;
        }
        $bytes = [];                        // little-endian en base 256
        for ($i = $zeros, $n = strlen($text); $i < $n; $i++) {
            if (!isset($map[$text[$i]])) {
                throw new \InvalidArgumentException("Caractère Base58 invalide : {$text[$i]}");
            }
            $carry = $map[$text[$i]];
            for ($j = 0; $j < count($bytes) || $carry !== 0; $j++) {
                $carry += ($bytes[$j] ?? 0) * 58;
                $bytes[$j] = $carry & 0xFF;
                $carry >>= 8;
            }
        }
        $result = str_repeat("\x00", $zeros);
        for ($i = count($bytes) - 1; $i >= 0; $i--) {
            $result .= chr($bytes[$i]);
        }
        return $result;
    }

    public static function base58checkEncode(int $version, string $payload): string
    {
        $data = chr($version) . $payload;
        $checksum = substr(self::hash256($data), 0, 4);
        return self::base58Encode($data . $checksum);
    }

    /** @return array{0:int,1:string} [version, payload] */
    public static function base58checkDecode(string $text): array
    {
        $raw = self::base58Decode($text);
        if (strlen($raw) < 5) {
            throw new \InvalidArgumentException('Chaîne Base58Check trop courte');
        }
        $data = substr($raw, 0, -4);
        $checksum = substr($raw, -4);
        if (substr(self::hash256($data), 0, 4) !== $checksum) {
            throw new \InvalidArgumentException('Checksum Base58Check invalide');
        }
        return [ord($data[0]), substr($data, 1)];
    }
}

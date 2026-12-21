<?php

declare(strict_types=1);

namespace Cryptohub\Crypto;

/**
 * Math — arithmétique sur grands entiers, représentés en chaînes décimales.
 *
 * Deux moteurs selon les extensions disponibles :
 *  - GMP (préférable, rapide) : extension php-gmp ;
 *  - BCMath (repli) : extension bcmath, plus lente mais universelle.
 *
 * Toutes les méthodes sont statiques et sans état : les entrées et sorties
 * sont des chaînes décimales (ou int accepté en entrée), ce qui évite tout
 * débordement d'entier natif (secp256k1 travaille sur des nombres de 256 bits).
 */
final class Math
{
    private static ?bool $useGmp = null;

    public static function useGmp(): bool
    {
        if (self::$useGmp === null) {
            self::$useGmp = extension_loaded('gmp');
        }
        return self::$useGmp;
    }

    /** Normalise une entrée (int|string) en chaîne décimale. */
    public static function norm(int|string $v): string
    {
        return (string) $v;
    }

    public static function add(string $a, string $b): string
    {
        return self::useGmp() ? gmp_strval(gmp_add(gmp_init($a), gmp_init($b))) : bcadd($a, $b, 0);
    }

    public static function sub(string $a, string $b): string
    {
        return self::useGmp() ? gmp_strval(gmp_sub(gmp_init($a), gmp_init($b))) : bcsub($a, $b, 0);
    }

    public static function mul(string $a, string $b): string
    {
        return self::useGmp() ? gmp_strval(gmp_mul(gmp_init($a), gmp_init($b))) : bcmul($a, $b, 0);
    }

    /** Division euclidienne (comportement mathématique, pas tronquée). */
    public static function divMod(string $a, string $m): array
    {
        $r = self::mod($a, $m);
        $q = self::sub($a, $r); // exactement divisible par m
        $q = self::useGmp()
            ? gmp_strval(gmp_div_q(gmp_init($q), gmp_init($m)))
            : bcdiv($q, $m, 0);
        return [self::norm($q), $r];
    }

    public static function mod(string $a, string $m): string
    {
        if (self::useGmp()) {
            return gmp_strval(gmp_mod(gmp_init($a), gmp_init($m)));
        }
        $r = bcmod($a, $m, 0);
        if (bccomp($r, '0', 0) < 0) {
            $r = bcadd($r, $m, 0);
        }
        return $r;
    }

    /** Exponentiation modulaire : a^e mod m. */
    public static function powMod(string $a, string $e, string $m): string
    {
        if (self::useGmp()) {
            return gmp_strval(gmp_powm(gmp_init($a), gmp_init($e), gmp_init($m)));
        }
        return bcpowmod($a, $e, $m, 0);
    }

    /** Inverse modulaire par le petit théorème de Fermat : a^(p-2) mod p (p premier). */
    public static function invMod(string $a, string $p): string
    {
        $a = self::mod($a, $p);
        if ($a === '0') {
            throw new \InvalidArgumentException("Inversion de 0 modulo {$p}");
        }
        return self::powMod($a, self::sub($p, '2'), $p);
    }

    public static function cmp(string $a, string $b): int
    {
        return self::useGmp() ? gmp_cmp(gmp_init($a), gmp_init($b)) : bccomp($a, $b, 0);
    }

    /** Convertit un hexadécimal en décimal. */
    public static function fromHex(string $hex): string
    {
        $hex = strtolower(ltrim($hex, '0'));
        if ($hex === '') {
            return '0';
        }
        if (self::useGmp()) {
            return gmp_strval(gmp_init($hex, 16));
        }
        $dec = '0';
        for ($i = 0, $n = strlen($hex); $i < $n; $i++) {
            $dec = bcadd(bcmul($dec, '16', 0), (string) hexdec($hex[$i]), 0);
        }
        return $dec;
    }

    /** Convertit un décimal en hexadécimal sur $bytes octets (big-endian). */
    public static function toHex(string $dec, int $bytes = 32): string
    {
        $bin = self::decToBytes($dec, $bytes);
        return bin2hex($bin);
    }

    /** Convertit un décimal en octets big-endian de longueur fixe. */
    public static function decToBytes(string $dec, int $bytes): string
    {
        if (self::useGmp()) {
            $raw = gmp_export(gmp_init($dec));
            $raw = $raw === false ? '' : $raw;
        } else {
            $raw = '';
            $v = $dec;
            while (bccomp($v, '0', 0) > 0) {
                [$v, $r] = self::divModPair($v, '256');
                $raw = chr((int) $r) . $raw;
            }
        }
        return str_pad($raw, $bytes, "\x00", STR_PAD_LEFT);
    }

    /** Division par 256 avec reste (utilisé quand BCMath est seul disponible). */
    private static function divModPair(string $a, string $m): array
    {
        $q = bcdiv($a, $m, 0);
        $r = bcmod($a, $m, 0);
        return [$q, $r];
    }

    /** Entier aléatoire dans [1, max] à partir d'octets cryptographiquement sûrs. */
    public static function randomBelow(string $max): string
    {
        $bytes = 32;
        do {
            $v = self::fromHex(bin2hex(random_bytes($bytes)));
        } while (self::cmp($v, '0') <= 0 || self::cmp($v, $max) >= 0);
        return $v;
    }
}

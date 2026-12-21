<?php

declare(strict_types=1);

namespace Cryptohub;

use Cryptohub\Crypto\Hash;

/**
 * Merkle — arbre de Merkle des transactions d'un bloc.
 *
 * Racine = condensé unique de toutes les transactions : modifier une seule
 * transaction change la racine, donc l'identité du bloc. Les nœuds isolés
 * sont dupliqués (comportement Bitcoin). Les preuves de Merkle permettent
 * de prouver l'appartenance d'une transaction sans tout télécharger.
 */
final class Merkle
{
    /** @param string[] $txids */
    public static function root(array $txids): string
    {
        if ($txids === []) {
            return bin2hex(Hash::hash256(''));
        }
        $level = array_values($txids);
        while (count($level) > 1) {
            if (count($level) % 2 === 1) {
                $level[] = $level[count($level) - 1]; // duplication de la feuille isolée
            }
            $next = [];
            for ($i = 0, $n = count($level); $i < $n; $i += 2) {
                $next[] = bin2hex(Hash::hash256(hex2bin($level[$i]) . hex2bin($level[$i + 1])));
            }
            $level = $next;
        }
        return $level[0];
    }

    /**
     * Chemin d'authentification de la transaction $index.
     *
     * @param string[] $txids
     * @return string[]
     */
    public static function proof(array $txids, int $index): array
    {
        if ($index < 0 || $index >= count($txids)) {
            throw new \OutOfBoundsException('index hors de la liste de transactions');
        }
        $level = array_values($txids);
        $proof = [];
        while (count($level) > 1) {
            if (count($level) % 2 === 1) {
                $level[] = $level[count($level) - 1];
            }
            $sibling = $index ^ 1; // voisin : pair → +1, impair → −1
            $proof[] = $level[$sibling];
            $next = [];
            for ($i = 0, $n = count($level); $i < $n; $i += 2) {
                $next[] = bin2hex(Hash::hash256(hex2bin($level[$i]) . hex2bin($level[$i + 1])));
            }
            $level = $next;
            $index = intdiv($index, 2);
        }
        return $proof;
    }

    /** @param string[] $proof */
    public static function verifyProof(string $txid, array $proof, int $index, string $root): bool
    {
        $current = $txid;
        foreach ($proof as $sibling) {
            if ($index % 2 === 0) {
                $current = bin2hex(Hash::hash256(hex2bin($current) . hex2bin($sibling)));
            } else {
                $current = bin2hex(Hash::hash256(hex2bin($sibling) . hex2bin($current)));
            }
            $index = intdiv($index, 2);
        }
        return $current === $root;
    }
}

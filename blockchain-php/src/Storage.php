<?php

declare(strict_types=1);

namespace Cryptohub;

/**
 * Storage — persistance JSON de la chaîne (écriture atomique).
 *
 * La chaîne est sauvegardée dans un fichier JSON (par défaut
 * `chain_data.json` à la racine du projet). L'écriture est atomique :
 * fichier temporaire + rename, garantissant qu'un crash en pleine écriture
 * ne corrompt jamais la chaîne. Le rechargement revalide toute la chaîne.
 */
final class Storage
{
    public const ENV_VAR = 'BLOCKCHAIN_DATA_FILE';

    public static function defaultPath(): string
    {
        return dirname(__DIR__) . '/chain_data.json';
    }

    public static function path(?string $path = null): string
    {
        return $path ?? (getenv(self::ENV_VAR) ?: self::defaultPath());
    }

    public static function save(Blockchain $blockchain, ?string $path = null): string
    {
        $target = self::path($path);
        $dir = dirname($target);
        if (!is_dir($dir) && !mkdir($dir, 0775, true)) {
            throw new StorageError("Impossible de créer le dossier {$dir}");
        }
        $json = json_encode($blockchain->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            throw new StorageError('Échec de sérialisation JSON');
        }
        $tmp = tempnam($dir, 'chain_') . '.tmp';
        if (file_put_contents($tmp, $json, LOCK_EX) === false || !rename($tmp, $target)) {
            @unlink($tmp);
            throw new StorageError("Échec de sauvegarde vers {$target}");
        }
        return $target;
    }

    public static function load(?string $path = null): Blockchain
    {
        $target = self::path($path);
        if (!is_file($target)) {
            throw new StorageError("Aucune chaîne sauvegardée à {$target}");
        }
        $raw = file_get_contents($target);
        if ($raw === false) {
            throw new StorageError("Fichier de chaîne illisible : {$target}");
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data['chain'])) {
            throw new StorageError('Fichier de chaîne corrompu (JSON invalide)');
        }
        try {
            $blockchain = Blockchain::fromArray($data);
        } catch (\Throwable $e) {
            throw new StorageError('Données de chaîne invalides : ' . $e->getMessage());
        }
        $errors = $blockchain->validateChain();
        if ($errors !== []) {
            throw new StorageError('Chaîne rechargée invalide : ' . implode('; ', $errors));
        }
        return $blockchain;
    }

    public static function exists(?string $path = null): bool
    {
        return is_file(self::path($path));
    }
}

/** Erreur de lecture/écriture de la persistance. */
final class StorageError extends \RuntimeException
{
}

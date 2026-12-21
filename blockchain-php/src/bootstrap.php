<?php

declare(strict_types=1);

/**
 * bootstrap.php — autoloader minimaliste (PSR-4 maison, zéro dépendance).
 *
 * Espace de noms racine : Cryptohub\ → src/
 */

spl_autoload_register(static function (string $class): void {
    $prefix = 'Cryptohub\\';
    if (str_starts_with($class, $prefix)) {
        $relative = substr($class, strlen($prefix));
        $file = __DIR__ . '/' . str_replace('\\', '/', $relative) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});

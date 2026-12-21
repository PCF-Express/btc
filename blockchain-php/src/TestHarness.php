<?php

declare(strict_types=1);

namespace Cryptohub;

/**
 * TestHarness — harnais de test pour l'API REST.
 *
 * `public/index.php` lit `php://input` (non ré-ouvrable en CLI) et se termine
 * par `exit`, donc impossible à exécuter dans le processus de test. Ce harnais
 * lance donc le SERVEUR INTÉGRÉ de PHP dans un sous-processus sur un port
 * local libre, puis effectue de VRAIES requêtes HTTP vers 127.0.0.1 via le
 * wrapper de flux http://. C'est le test le plus fidèle : le même binaire,
 * le même routeur, le même cycle requête/réponse qu'en production.
 *
 * Usage typique (voir tests/run_tests.php) :
 *     TestHarness::reset($dataFile);          // env + suppression du JSON
 *     $res = TestHarness::run('POST', '/mine', ['miner_address' => $addr]);
 *     // $res = ['status' => 200, 'data' => [...]]
 *     TestHarness::shutdown();                // à la fin des tests
 */
final class TestHarness
{
    /** @var resource|null Handle proc_open du serveur intégré */
    private static $proc = null;

    private static int $port = 0;

    private static string $dataFile = '';

    // --------------------------------------------------------------------
    // API publique
    // --------------------------------------------------------------------

    /**
     * (Ré)initialise l'état : fixe BLOCKCHAIN_DATA_FILE pour le sous-processus
     * et supprime tout fichier de données existant. Peut être rappelé entre
     * les sections de test pour repartir d'une chaîne vierge.
     */
    public static function reset(string $dataFile): void
    {
        self::shutdown();
        if (is_file($dataFile)) {
            @unlink($dataFile);
        }
        self::$dataFile = $dataFile;
    }

    /**
     * Exécute une requête HTTP contre le serveur intégré.
     *
     * @return array{status: int, data: array} Statut HTTP + corps JSON décodé
     */
    public static function run(string $method, string $uri, ?array $body = null): array
    {
        self::ensureServer();

        $url = 'http://127.0.0.1:' . self::$port . $uri;
        $options = [
            'http' => [
                'method' => $method,
                'ignore_errors' => true,     // ne pas jeter sur 4xx/5xx
                'timeout' => 30,
                'header' => "Content-Type: application/json\r\nAccept: application/json\r\n",
            ],
        ];
        if ($body !== null) {
            $options['http']['content'] = json_encode($body, JSON_UNESCAPED_SLASHES);
        }
        $context = stream_context_create($options);

        $raw = false;
        $attempt = 0;
        while ($raw === false && $attempt < 5) {
            $raw = @file_get_contents($url, false, $context);
            if ($raw === false) {
                // Le serveur peut ne pas être prêt : courte attente, retry.
                usleep(200_000);
                ++$attempt;
            }
        }
        if ($raw === false) {
            throw new \RuntimeException("Requête impossible vers {$url}");
        }

        $status = 0;
        foreach ($http_response_header ?? [] as $header) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $header, $m)) {
                $status = (int) $m[1];
            }
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            throw new \RuntimeException("Réponse non-JSON du serveur : {$raw}");
        }
        return ['status' => $status, 'data' => $data];
    }

    /** Arrête le serveur de test s'il tourne. */
    public static function shutdown(): void
    {
        if (self::$proc !== null) {
            @proc_terminate(self::$proc);
            @proc_close(self::$proc);
            self::$proc = null;
            self::$port = 0;
        }
    }

    // --------------------------------------------------------------------
    // Gestion du sous-processus
    // --------------------------------------------------------------------

    private static function ensureServer(): void
    {
        if (self::$proc !== null) {
            return;
        }
        if (self::$dataFile === '') {
            throw new \LogicException('Appelez TestHarness::reset($dataFile) avant run().');
        }

        $publicDir = dirname(__DIR__) . '/public';
        if (!is_file($publicDir . '/index.php')) {
            throw new \RuntimeException('public/index.php introuvable');
        }

        self::$port = self::freePort();

        // Environnement hérité + variable de données (Storage lit cet ENV).
        $env = getenv();
        $env['BLOCKCHAIN_DATA_FILE'] = self::$dataFile;

        $cmd = [\PHP_BINARY];
        // Hériter la configuration du processus de test (extensions GMP/sodium…).
        $ini = \php_ini_loaded_file();
        if ($ini !== false && $ini !== '') {
            $cmd[] = '-c';
            $cmd[] = $ini;
        }
        $cmd[] = '-S';
        $cmd[] = '127.0.0.1:' . self::$port;
        $cmd[] = '-t';
        $cmd[] = $publicDir;

        self::$proc = proc_open($cmd, [
            0 => ['file', '/dev/null', 'r'],
            1 => ['file', '/dev/null', 'w'],
            2 => ['file', '/dev/null', 'w'],
        ], $pipes, null, $env);

        if (!is_resource(self::$proc)) {
            throw new \RuntimeException('Impossible de démarrer le serveur intégré de test');
        }

        // Attente active du démarrage (socket_refused → retry dans run()).
        usleep(300_000);
    }

    private static function freePort(): int
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            throw new \RuntimeException("Aucun port libre : {$errstr}");
        }
        $name = stream_socket_get_name($sock, false);
        preg_match('/:(\d+)$/', (string) $name, $m);
        fclose($sock);
        return (int) ($m[1] ?? 0);
    }
}

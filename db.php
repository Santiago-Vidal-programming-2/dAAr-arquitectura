<?php
/**
 * Conexión a la base de datos. Siempre usa PDO con parámetros preparados
 * (nunca se concatenan valores directamente en SQL) para evitar inyección SQL.
 */

function estudio_config() {
    static $config = null;
    if ($config === null) {
        $path = __DIR__ . '/config.php';
        if (!file_exists($path)) {
            http_response_code(500);
            echo json_encode(['error' => 'Falta api/config.php. Copia config.example.php, rellénalo y renómbralo a config.php.']);
            exit;
        }
        $config = require $path;
    }
    return $config;
}

function get_pdo() {
    static $pdo = null;
    if ($pdo !== null) return $pdo;

    $config = estudio_config();
    $dsn = "mysql:host={$config['db_host']};dbname={$config['db_name']};charset=utf8mb4";
    try {
        $pdo = new PDO($dsn, $config['db_user'], $config['db_pass'], [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false, // usa prepared statements reales del driver
        ]);
        return $pdo;
    } catch (PDOException $e) {
        http_response_code(500);
        // No exponemos el mensaje real de PDO (podría filtrar detalles de la BD).
        echo json_encode(['error' => 'No se pudo conectar a la base de datos.']);
        exit;
    }
}

/** Convierte 0/1/NULL de MySQL a booleano real de JSON. */
function b($v) { return (bool)$v; }

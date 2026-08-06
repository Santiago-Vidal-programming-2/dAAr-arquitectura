<?php
require_once __DIR__ . '/db.php';

/**
 * Solo deja llamar a esta API desde el dominio exacto de la app (evita que
 * cualquier otra web pueda leer o escribir tus datos desde el navegador de un usuario).
 */
function apply_cors() {
    $config = estudio_config();
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';

    if (hash_equals($config['allowed_origin'], $origin)) {
        header("Access-Control-Allow-Origin: $origin");
        header('Vary: Origin');
    }
    header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type');
    header('Content-Type: application/json; charset=utf-8');

    // El navegador manda esta petición "de sondeo" antes de la real; contestamos vacío.
    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
}

/** Lee y decodifica el cuerpo JSON de la petición (POST/PUT). */
function read_json_body() {
    $raw = file_get_contents('php://input');
    $data = json_decode($raw, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        http_response_code(400);
        echo json_encode(['error' => 'JSON inválido en el cuerpo de la petición.']);
        exit;
    }
    return $data ?? [];
}

function send_json($payload, $statusCode = 200) {
    http_response_code($statusCode);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

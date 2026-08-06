<?php
/**
 * user_prefs.php — Preferencias de interfaz por usuario, que se recuerdan entre
 * sesiones (aunque el usuario cierre sesión o entre desde otro dispositivo).
 *
 *   GET                      -> { ok, prefs: {...} }   (las del usuario con sesión)
 *   POST { prefs: {...} }    -> guarda (reemplaza) las preferencias del usuario
 *   POST { patch: {...} }    -> fusiona esas claves con las ya guardadas
 *
 * Guarda un JSON libre por nombre de usuario en la tabla `user_prefs`. El
 * contenido lo decide el frontend (ocultar avisos, solo en curso, carpetas
 * abiertas, fases colapsadas, etc.).
 */

require_once __DIR__ . '/auth.php';
apply_cors();
auth_session_start();

$me = require_login();
$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);
$user = $me['username'];

function read_prefs(PDO $pdo, string $user): array {
    $stmt = $pdo->prepare('SELECT prefs FROM user_prefs WHERE username = ?');
    $stmt->execute([$user]);
    $raw = $stmt->fetchColumn();
    if ($raw === false || $raw === null || $raw === '') return [];
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function write_prefs(PDO $pdo, string $user, array $prefs): void {
    // Límite defensivo de tamaño (64 KB) para no acumular basura sin control.
    $json = json_encode($prefs, JSON_UNESCAPED_UNICODE);
    if (strlen($json) > 65536) {
        send_json(['error' => 'Las preferencias ocupan demasiado.'], 413);
    }
    $stmt = $pdo->prepare(
        'INSERT INTO user_prefs (username, prefs) VALUES (?, ?)
         ON DUPLICATE KEY UPDATE prefs = VALUES(prefs)'
    );
    $stmt->execute([$user, $json]);
}

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    send_json(['ok' => true, 'prefs' => (object) read_prefs($pdo, $user)]);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $body = read_json_body();
    if (array_key_exists('prefs', $body) && is_array($body['prefs'])) {
        write_prefs($pdo, $user, $body['prefs']);
        send_json(['ok' => true]);
    }
    if (array_key_exists('patch', $body) && is_array($body['patch'])) {
        $current = read_prefs($pdo, $user);
        // Fusión superficial: cada clave de nivel superior se reemplaza por la nueva.
        foreach ($body['patch'] as $k => $v) $current[$k] = $v;
        write_prefs($pdo, $user, $current);
        send_json(['ok' => true, 'prefs' => (object) $current]);
    }
    send_json(['error' => 'Falta "prefs" o "patch".'], 400);
}

send_json(['error' => 'Método no permitido.'], 405);

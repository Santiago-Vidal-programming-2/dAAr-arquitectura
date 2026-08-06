<?php
/**
 * password_reset.php — Página del enlace de restablecimiento.
 *
 * GET  ?token=...   -> muestra un formulario mínimo (HTML propio, independiente
 *                      de la app React) para escribir la nueva contraseña.
 * POST token+pw+pw2 -> valida el token y la política, actualiza el hash y marca
 *                      el token como usado.
 *
 * Sirve HTML (no JSON) porque se abre desde el enlace de un correo.
 */

require_once __DIR__ . '/auth.php';   // trae db.php, política y helpers
// No aplicamos cors.php JSON aquí: esto es una página HTML servida al navegador.

$pdo = get_pdo();

function page(string $inner, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: text/html; charset=UTF-8');
    echo '<!doctype html><html lang="es"><head><meta charset="UTF-8">'
       . '<meta name="viewport" content="width=device-width,initial-scale=1">'
       . '<title>Restablecer contraseña · Estudio dAAr</title><style>'
       . 'body{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#F4F6F7;margin:0;'
       . 'display:flex;min-height:100vh;align-items:center;justify-content:center}'
       . '.card{background:#fff;border:1px solid #E3E7E9;border-radius:14px;padding:28px;max-width:380px;width:100%;'
       . 'box-shadow:0 20px 60px rgba(0,0,0,.08)}h1{font-size:18px;margin:0 0 6px}p{font-size:13px;color:#5B6670}'
       . 'label{display:block;font-size:12px;margin:14px 0 4px;color:#374049}'
       . 'input{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid #CBD2D6;border-radius:8px;font-size:14px}'
       . 'button{margin-top:18px;width:100%;padding:10px;border:0;border-radius:8px;background:#1E2A30;color:#fff;'
       . 'font-size:14px;cursor:pointer}.err{background:#FDECEA;color:#B3261E;padding:8px 10px;border-radius:8px;'
       . 'font-size:12px;margin-top:10px}.ok{background:#E7F4EC;color:#1B7A43;padding:10px;border-radius:8px;font-size:13px}'
       . '</style></head><body><div class="card">' . $inner . '</div></body></html>';
    exit;
}

/** Busca un token de restablecimiento válido (sin usar y sin caducar). */
function find_reset_token(PDO $pdo, string $token) {
    if ($token === '') return null;
    $st = $pdo->prepare("SELECT * FROM auth_tokens WHERE purpose='password_reset' AND token=? AND used=0 LIMIT 1");
    $st->execute([$token]);
    $tok = $st->fetch();
    if (!$tok || strtotime($tok['expires']) < time()) return null;
    return $tok;
}

$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    $token = (string)($_GET['token'] ?? '');
    if (!find_reset_token($pdo, $token)) {
        page('<h1>Enlace no válido</h1><p>Este enlace ha caducado o ya se ha usado. '
           . 'Solicita uno nuevo desde la app.</p>', 400);
    }
    page(
        '<h1>Nueva contraseña</h1>'
      . '<p>' . h(password_policy_message()) . '</p>'
      . '<form method="post">'
      . '<input type="hidden" name="token" value="' . h($token) . '">'
      . '<label>Nueva contraseña</label><input type="password" name="pw" autocomplete="new-password" required>'
      . '<label>Repite la contraseña</label><input type="password" name="pw2" autocomplete="new-password" required>'
      . '<button type="submit">Guardar contraseña</button>'
      . '</form>'
    );
}

if ($method === 'POST') {
    $token = (string)($_POST['token'] ?? '');
    $pw    = (string)($_POST['pw'] ?? '');
    $pw2   = (string)($_POST['pw2'] ?? '');

    $tok = find_reset_token($pdo, $token);
    if (!$tok) {
        page('<h1>Enlace no válido</h1><p>Este enlace ha caducado o ya se ha usado.</p>', 400);
    }
    $back = '<form method="post"><input type="hidden" name="token" value="' . h($token) . '">'
          . '<label>Nueva contraseña</label><input type="password" name="pw" required>'
          . '<label>Repite la contraseña</label><input type="password" name="pw2" required>'
          . '<button type="submit">Guardar contraseña</button></form>';
    if ($pw !== $pw2) {
        page('<h1>Nueva contraseña</h1><div class="err">Las contraseñas no coinciden.</div>' . $back, 400);
    }
    if (!password_policy_ok($pw)) {
        page('<h1>Nueva contraseña</h1><div class="err">' . h(password_policy_message()) . '</div>' . $back, 400);
    }

    $hash = password_hash($pw, PASSWORD_DEFAULT);
    $subject = $tok['subject'];

    $pdo->beginTransaction();
    try {
        // Para los triggers: este cambio lo hace la propia persona vía enlace.
        set_db_app_user($pdo, $subject);
        if ($subject === 'Glob_admin') {
            $pdo->prepare('UPDATE app_admin SET password_hash=? WHERE id=1')->execute([$hash]);
        } else {
            // subject = "user" del empleado
            $pdo->prepare('UPDATE employees SET password_hash=? WHERE `user`=?')->execute([$hash, $subject]);
        }
        $pdo->prepare('UPDATE auth_tokens SET used=1 WHERE id=?')->execute([$tok['id']]);
        // Invalida cualquier otro token de reset pendiente de esta persona.
        $pdo->prepare("UPDATE auth_tokens SET used=1 WHERE purpose='password_reset' AND subject=? AND used=0")
            ->execute([$subject]);
        $pdo->commit();
    } catch (Exception $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        page('<h1>Error</h1><p>No se pudo guardar la contraseña. Inténtalo de nuevo.</p>', 500);
    }

    page('<h1>Contraseña actualizada</h1><div class="ok">Ya puedes cerrar esta página e iniciar '
       . 'sesión en la app con tu nueva contraseña.</div>');
}

page('<h1>Método no permitido</h1>', 405);

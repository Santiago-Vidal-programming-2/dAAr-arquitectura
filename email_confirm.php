<?php
/**
 * email_confirm.php — Botón "Confirmación de correo de autenticación".
 *
 * El correo que se envía al fijar/cambiar el correo 2FA del administrador global
 * incluye un botón que apunta aquí (GET ?token=...). Al pulsarlo, el correo
 * pendiente (app_admin.pending_email) pasa a ser el correo 2FA activo.
 *
 * Sirve HTML porque se abre desde el enlace de un correo.
 */

require_once __DIR__ . '/auth.php';
$pdo = get_pdo();

function cpage(string $inner, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: text/html; charset=UTF-8');
    echo '<!doctype html><html lang="es"><head><meta charset="UTF-8">'
       . '<meta name="viewport" content="width=device-width,initial-scale=1">'
       . '<title>Confirmar correo · Estudio dAAr</title><style>'
       . 'body{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#F4F6F7;margin:0;display:flex;'
       . 'min-height:100vh;align-items:center;justify-content:center}.card{background:#fff;border:1px solid #E3E7E9;'
       . 'border-radius:14px;padding:28px;max-width:400px;width:100%;box-shadow:0 20px 60px rgba(0,0,0,.08)}'
       . 'h1{font-size:18px;margin:0 0 8px}p{font-size:13px;color:#5B6670}'
       . '.ok{background:#E7F4EC;color:#1B7A43;padding:10px;border-radius:8px;font-size:13px}'
       . '.err{background:#FDECEA;color:#B3261E;padding:10px;border-radius:8px;font-size:13px}'
       . '</style></head><body><div class="card">' . $inner . '</div></body></html>';
    exit;
}

$token = (string)($_GET['token'] ?? '');
$admin = $pdo->query('SELECT * FROM app_admin WHERE id=1')->fetch();

if (!$admin || $token === '' || empty($admin['email_token'])
    || !hash_equals((string)$admin['email_token'], $token)
    || $admin['email_token_expires'] === null
    || strtotime($admin['email_token_expires']) < time()
    || empty($admin['pending_email'])) {
    cpage('<h1>Enlace no válido</h1><div class="err">Este enlace de confirmación ha caducado o ya '
        . 'se ha usado. Vuelve a establecer el correo desde la app.</div>', 400);
}

// Confirmar: el correo pendiente pasa a ser el correo 2FA activo.
set_db_app_user($pdo, 'Glob_admin');
$pdo->prepare(
    'UPDATE app_admin
        SET twofa_email = pending_email,
            pending_email = NULL,
            email_token = NULL,
            email_token_expires = NULL
      WHERE id = 1'
)->execute();

cpage('<h1>Correo confirmado</h1><div class="ok">El correo <b>' . h($admin['pending_email'])
    . '</b> queda establecido como correo de doble factor de autenticación. '
    . 'A partir de ahora recibirás en él los códigos de acceso.</div>');

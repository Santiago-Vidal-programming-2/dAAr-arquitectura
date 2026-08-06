<?php
/**
 * password_forgot.php — Solicitud de restablecimiento de contraseña.
 *
 * Recibe { username }. Si existe:
 *   - Empleado: se envía el enlace a employees.mail
 *   - Glob_admin: se envía al correo 2FA confirmado (app_admin.twofa_email)
 * Se crea un token de un solo uso y se envía un ENLACE (no la contraseña).
 *
 * Respuesta SIEMPRE genérica ("si la cuenta existe, se ha enviado…") para no
 * revelar qué usuarios/correos existen.
 */

require_once __DIR__ . '/auth.php';
apply_cors();
auth_session_start();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    send_json(['error' => 'Método no permitido.'], 405);
}

const RESET_TTL_MIN = 30;

$pdo  = get_pdo();
$body = read_json_body();
$username = trim((string)($body['username'] ?? ''));

$generic = ['ok' => true, 'message' => 'Si la cuenta existe, te hemos enviado un enlace para restablecer la contraseña.'];
if ($username === '') send_json($generic);

$config = estudio_config();
$base   = rtrim($config['allowed_origin'], '/');

$targetEmail = null;
$subject     = null;

if ($username === 'Glob_admin') {
    $admin = $pdo->query('SELECT twofa_email FROM app_admin WHERE id=1')->fetch();
    if ($admin && !empty($admin['twofa_email'])) {
        $targetEmail = $admin['twofa_email'];
        $subject     = 'Glob_admin';
    }
} else {
    $st = $pdo->prepare('SELECT name, mail FROM employees WHERE `user` = ?');
    $st->execute([$username]);
    $emp = $st->fetch();
    if ($emp && !empty($emp['mail'])) {
        $targetEmail = $emp['mail'];
        $subject     = $username; // el "user" del empleado
    }
}

if ($targetEmail) {
    $token = make_token();
    $pdo->prepare(
        "INSERT INTO auth_tokens (purpose, subject, token, expires)
         VALUES ('password_reset', ?, ?, ?)"
    )->execute([$subject, $token, date('Y-m-d H:i:s', time() + RESET_TTL_MIN * 60)]);

    $link = $base . '/api/password_reset.php?token=' . urlencode($token);
    $html = '<p>Has solicitado restablecer tu contraseña en Estudio dAAr.</p>'
          . '<p><a href="' . h($link) . '" style="display:inline-block;padding:10px 16px;'
          . 'background:#1E2A30;color:#fff;text-decoration:none;border-radius:8px">Restablecer contraseña</a></p>'
          . '<p>O copia este enlace: <br>' . h($link) . '</p>'
          . '<p>El enlace caduca en ' . RESET_TTL_MIN . ' minutos. Si no has sido tú, ignora este correo.</p>';
    send_mail($targetEmail, 'Restablecer contraseña · Estudio dAAr', $html);
}

send_json($generic);

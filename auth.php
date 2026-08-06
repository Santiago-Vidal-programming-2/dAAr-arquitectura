<?php
/**
 * auth.php — Capa de autenticación y utilidades de seguridad.
 *
 * Incluye cors.php (que a su vez incluye db.php), arranca la sesión con cookie
 * segura y ofrece helpers para: saber quién ha iniciado sesión, exigir un rol,
 * fijar el usuario de aplicación para los triggers de auditoría, validar la
 * política de contraseñas, registrar eventos de seguridad y enviar correos.
 *
 * Rol del usuario en sesión:
 *   'superadmin' -> administrador global (Glob_admin)
 *   'admin'      -> empleado con is_admin = 1
 *   'employee'   -> empleado normal
 */

require_once __DIR__ . '/cors.php';   // -> db.php, read_json_body(), send_json()

// Corte de sesión por inactividad (servidor): además del control en el navegador,
// el servidor invalida la sesión si pasan más de estos minutos sin actividad.
const SESSION_IDLE_MIN = 30;

/** Arranca la sesión con parámetros de cookie endurecidos. Idempotente. */
function auth_session_start(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;

    // (v16) El recolector de sesiones de PHP no debe caducar la sesión ANTES que nuestro
    // corte por inactividad: muchos hostings compartidos traen session.gc_maxlifetime = 1440 s
    // (24 minutos), menos que los 30 min de SESSION_IDLE_MIN, así que la sesión podía "morir"
    // en el servidor mientras el usuario seguía trabajando y el guardado fallaba con 401.
    // Se fija con 10 minutos de margen sobre nuestro propio corte.
    @ini_set('session.gc_maxlifetime', (string)((SESSION_IDLE_MIN + 10) * 60));

    // Detecta HTTPS (en cPanel detrás de proxy puede venir en X-Forwarded-Proto).
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $https,   // la cookie solo viaja por HTTPS
        'httponly' => true,     // no accesible desde JavaScript
        'samesite' => 'Lax',
    ]);
    session_name('ESTUDIO_SID');
    session_start();

    // Corte por inactividad: si la última actividad es demasiado antigua, se
    // destruye la sesión (obliga a volver a iniciar sesión).
    if (isset($_SESSION['auth'])) {
        $last = $_SESSION['auth']['last'] ?? ($_SESSION['auth']['ts'] ?? time());
        if (time() - (int)$last > SESSION_IDLE_MIN * 60) {
            $_SESSION = [];
            session_destroy();
            return;
        }
        $_SESSION['auth']['last'] = time();   // renueva la marca de actividad
    }
}

/** Devuelve ['username'=>..,'role'=>..] si hay sesión, o null. */
function current_user(): ?array {
    return $_SESSION['auth'] ?? null;
}

/** Guarda la identidad en sesión (regenera el id para evitar fijación de sesión). */
function auth_establish(string $username, string $role): array {
    session_regenerate_id(true);
    $_SESSION['auth'] = ['username' => $username, 'role' => $role, 'ts' => time(), 'last' => time()];
    return $_SESSION['auth'];
}

/** Cierra la sesión por completo. */
function auth_destroy(): void {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'] ?? '', $p['secure'], $p['httponly']);
    }
    session_destroy();
}

/** 401 si no hay sesión. Devuelve el usuario en sesión. */
function require_login(): array {
    $u = current_user();
    if (!$u) send_json(['error' => 'No autenticado.'], 401);
    return $u;
}

/** 403 si no es admin ni superadmin. */
function require_admin(): array {
    $u = require_login();
    if (!in_array($u['role'], ['admin', 'superadmin'], true)) {
        send_json(['error' => 'No autorizado.'], 403);
    }
    return $u;
}

/** 403 si no es el administrador global. */
function require_super(): array {
    $u = require_login();
    if ($u['role'] !== 'superadmin') send_json(['error' => 'No autorizado.'], 403);
    return $u;
}

/**
 * Fija @app_user en ESTA conexión para que los triggers de auditoría registren
 * quién hace cada cambio. Llamar en cada endpoint tras identificar al usuario.
 */
function set_db_app_user(PDO $pdo, string $username): void {
    // El nombre viene de nuestra sesión; aun así lo escapamos con quote().
    $pdo->exec('SET @app_user = ' . $pdo->quote($username));
}

/**
 * Valida la política de contraseñas: mínimo 12 caracteres, con al menos una
 * minúscula, una mayúscula, un número y un carácter especial.
 * Devuelve true/false.
 */
function password_policy_ok(string $pw): bool {
    if (strlen($pw) < 12) return false;
    if (!preg_match('/[a-z]/', $pw)) return false;
    if (!preg_match('/[A-Z]/', $pw)) return false;
    if (!preg_match('/[0-9]/', $pw)) return false;
    if (!preg_match('/[^A-Za-z0-9]/', $pw)) return false;
    return true;
}

/** Mensaje legible de la política (para mostrar en la app). */
function password_policy_message(): string {
    return 'La contraseña debe tener al menos 12 caracteres e incluir una '
         . 'minúscula, una mayúscula, un número y un carácter especial.';
}

/**
 * ¿La nueva contraseña coincide con la actual (la "anterior")? Si el hash actual
 * está vacío (no había contraseña), nunca es reutilización.
 */
function password_is_reused(string $newPw, ?string $currentHash): bool {
    if (empty($currentHash)) return false;
    return password_verify($newPw, $currentHash);
}

/* ---------------- Seguridad: IP, navegador y registro de eventos ---------------- */

/** IP del cliente (respeta cabeceras de proxy de cPanel de forma prudente). */
function client_ip(): string {
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) {
            $ip = trim(explode(',', $_SERVER[$k])[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
        }
    }
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

/** Navegador del cliente, recortado. */
function client_ua(): string {
    return substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
}

/**
 * Registra un evento de seguridad (intento fallido, bloqueo…). Nunca lanza:
 * si la tabla aún no existe, simplemente no registra.
 */
function log_security_event(PDO $pdo, string $type, ?string $username = null, ?string $detail = null): void {
    try {
        $pdo->prepare(
            'INSERT INTO security_events (event_type, username, ip, user_agent, detail, created_at)
             VALUES (?,?,?,?,?,NOW())'
        )->execute([$type, $username, client_ip(), client_ua(), $detail]);
    } catch (Exception $e) { /* no bloquear el login por un fallo de auditoría */ }
}

/**
 * Envío de correo. De momento usa la función mail() nativa de PHP (según lo
 * acordado); cuando configures SMTP, sustituye el cuerpo de esta función por
 * PHPMailer u otra librería SMTP sin tocar el resto del código.
 *
 * Devuelve true/false. Nunca revela al usuario si el envío falló, para no dar
 * pistas sobre qué correos existen.
 */
function send_mail(string $to, string $subject, string $htmlBody): bool {
    $config = estudio_config();
    $from = $config['mail_from'] ?? 'no-reply@arquitecturadaar.com';
    $fromName = $config['mail_from_name'] ?? 'Estudio dAAr';

    // Cabeceras. Se codifica el asunto para acentos y se evita inyección.
    $subject = str_replace(["\r", "\n"], '', $subject);
    $headers = [];
    $headers[] = 'MIME-Version: 1.0';
    $headers[] = 'Content-Type: text/html; charset=UTF-8';
    $headers[] = 'From: ' . $fromName . ' <' . $from . '>';
    $headers[] = 'Reply-To: ' . $from;

    return @mail(
        $to,
        '=?UTF-8?B?' . base64_encode($subject) . '?=',
        $htmlBody,
        implode("\r\n", $headers)
    );
}

/** Genera un token largo y aleatorio (para enlaces de restablecimiento/confirmación). */
function make_token(): string {
    return bin2hex(random_bytes(24)); // 48 caracteres hex
}

/** Genera el código 2FA de SEIS DÍGITOS (000000–999999). */
function make_2fa_code(): string {
    return str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

/** Escapa texto para incrustarlo con seguridad en el HTML de un correo/página. */
function h(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

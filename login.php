<?php
/**
 * login.php — Inicio de sesión.
 *
 * Flujos:
 *  A) Empleado: { username, password } -> comprueba employees.user/password_hash.
 *     No lleva 2FA. Rol resultante: 'admin' si is_admin, si no 'employee'.
 *     (Los colaboradores externos no tienen usuario/contraseña: no pueden entrar.)
 *
 *  B) Administrador global "Glob_admin": SOLO contraseña.
 *     ** 2FA DESACTIVADO (v15) ** — el administrador global entra sin ningún código por correo,
 *     para poder gestionar usuarios y contraseñas sin depender del correo en ningún momento.
 *     El código del doble factor se conserva comentado más abajo, listo para reactivarlo.
 *
 * Control antifuerza-bruta (tabla login_attempts):
 *   - 5 fallos            -> bloqueo de 15 minutos.
 *   - 10 fallos seguidos  -> bloqueo "duro" de 24 horas y corte de conexión.
 *   Cada fallo/bloqueo queda registrado en security_events (para los resúmenes).
 */

require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/security_report.php';   // maybe_send_fraud_report()
apply_cors();
auth_session_start();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    send_json(['error' => 'Método no permitido.'], 405);
}

const MAX_FAILS      = 5;
const LOCK_MIN       = 15;   // minutos de bloqueo blando
const HARD_FAILS     = 10;   // a partir de aquí, bloqueo duro
const HARD_LOCK_HOURS = 24;  // duración del bloqueo duro
const CODE_TTL_MIN   = 10;   // validez del código 2FA (sin uso mientras el 2FA esté desactivado)
const CODE_MAX_TRIES = 5;    // intentos permitidos del código 2FA (ídem)

$pdo  = get_pdo();
$body = read_json_body();
$username = trim((string)($body['username'] ?? ''));
$password = (string)($body['password'] ?? '');
$code     = isset($body['code']) ? trim((string)$body['code']) : null;

if ($username === '' || $password === '') {
    send_json(['error' => 'Escribe tu usuario y tu contraseña.'], 400);
}

/* ---------- Throttle: ¿está bloqueado este usuario? ---------- */
function throttle_check(PDO $pdo, string $username): void {
    $st = $pdo->prepare('SELECT fails, lock_until, hard_until FROM login_attempts WHERE username = ?');
    $st->execute([$username]);
    $row = $st->fetch();
    if (!$row) return;
    // Bloqueo duro tiene prioridad.
    if (!empty($row['hard_until']) && strtotime($row['hard_until']) > time()) {
        $hrs = max(1, (int)ceil((strtotime($row['hard_until']) - time()) / 3600));
        send_json(['error' => "Acceso bloqueado por seguridad tras demasiados intentos. Inténtalo de nuevo en unas $hrs hora(s), o contacta con el administrador."], 429);
    }
    if (!empty($row['lock_until']) && strtotime($row['lock_until']) > time()) {
        $mins = max(1, (int)ceil((strtotime($row['lock_until']) - time()) / 60));
        send_json(['error' => "Demasiados intentos. Vuelve a intentarlo en $mins minuto(s)."], 429);
    }
}
function throttle_fail(PDO $pdo, string $username, string $type = 'login_fail'): void {
    $st = $pdo->prepare('SELECT fails, total_fails FROM login_attempts WHERE username = ?');
    $st->execute([$username]);
    $cur = $st->fetch();
    $fails = (int)(($cur['fails'] ?? 0)) + 1;
    $total = (int)(($cur['total_fails'] ?? 0)) + 1;

    $lock = $fails >= MAX_FAILS ? date('Y-m-d H:i:s', time() + LOCK_MIN * 60) : null;
    $hard = $fails >= HARD_FAILS ? date('Y-m-d H:i:s', time() + HARD_LOCK_HOURS * 3600) : null;

    $pdo->prepare(
        'INSERT INTO login_attempts (username, fails, lock_until, hard_until, total_fails) VALUES (?,?,?,?,?)
         ON DUPLICATE KEY UPDATE fails = VALUES(fails), lock_until = VALUES(lock_until),
                                 hard_until = COALESCE(VALUES(hard_until), hard_until), total_fails = VALUES(total_fails)'
    )->execute([$username, $fails, $lock, $hard, $total]);

    log_security_event($pdo, $type, $username, "fails=$fails");
    if ($hard) log_security_event($pdo, 'hard_blocked', $username, "24h");
    elseif ($lock) log_security_event($pdo, 'locked', $username, LOCK_MIN . "min");
}
function throttle_reset(PDO $pdo, string $username): void {
    $pdo->prepare('DELETE FROM login_attempts WHERE username = ?')->execute([$username]);
}

throttle_check($pdo, $username);

/* =========================================================================
 *  B) ADMINISTRADOR GLOBAL
 * ========================================================================= */
if ($username === 'Glob_admin') {
    $admin = $pdo->query('SELECT * FROM app_admin WHERE id = 1')->fetch();
    if (!$admin || !$admin['password_hash']) {
        send_json(['error' => 'El administrador global no está configurado todavía.'], 403);
    }

    /* ==========================================================================
     *  === 2FA DESACTIVADO (v15) · PASO 2: VALIDAR EL CÓDIGO RECIBIDO ===
     *  Para volver a exigir el doble factor al administrador global: descomenta
     *  este bloque Y el de "PASO 1" del final, y borra el bloque
     *  "ACCESO SOLO CON CONTRASEÑA". Nada más: la base de datos (auth_tokens,
     *  app_admin.twofa_email) y el frontend siguen preparados para este flujo.
     * ==========================================================================
    // --- Paso 2: viene un código -> validar 2FA ---
    if ($code !== null && $code !== '') {
        $pending = $_SESSION['pending_2fa'] ?? 0;
        if (!$pending || (time() - (int)$pending) > CODE_TTL_MIN * 60) {
            unset($_SESSION['pending_2fa']);
            send_json(['error' => 'Tu sesión de acceso ha caducado. Vuelve a iniciar sesión.'], 401);
        }
        $st = $pdo->prepare(
            "SELECT * FROM auth_tokens
             WHERE purpose='twofa' AND subject='Glob_admin' AND used=0
             ORDER BY id DESC LIMIT 1"
        );
        $st->execute();
        $tok = $st->fetch();

        if (!$tok || strtotime($tok['expires']) < time()) {
            send_json(['error' => 'El código ha caducado. Vuelve a iniciar sesión.'], 401);
        }
        if ((int)$tok['attempts'] >= CODE_MAX_TRIES) {
            $pdo->prepare('UPDATE auth_tokens SET used=1 WHERE id=?')->execute([$tok['id']]);
            send_json(['error' => 'Demasiados intentos con el código. Vuelve a iniciar sesión.'], 429);
        }
        if (!hash_equals((string)$tok['code'], $code)) {
            $pdo->prepare('UPDATE auth_tokens SET attempts = attempts + 1 WHERE id=?')->execute([$tok['id']]);
            throttle_fail($pdo, $username, 'twofa_fail');
            send_json(['error' => 'Código incorrecto.'], 401);
        }

        $pdo->prepare('UPDATE auth_tokens SET used=1 WHERE id=?')->execute([$tok['id']]);
        unset($_SESSION['pending_2fa']);
        throttle_reset($pdo, $username);
        $me = auth_establish('Glob_admin', 'superadmin');
        set_db_app_user($pdo, 'Glob_admin');
        maybe_send_fraud_report($pdo);   // resumen oportunista
        send_json(['ok' => true, 'user' => $me]);
    }
     * ========================================================================== */

    // --- Verificar contraseña ---
    if (!password_verify($password, $admin['password_hash'])) {
        throttle_fail($pdo, $username);
        send_json(['error' => 'Usuario o contraseña incorrectos.'], 401);
    }

    /* ==========================================================================
     *  === ACCESO SOLO CON CONTRASEÑA (v15) ===
     *  Sustituye al "PASO 1" del 2FA: en cuanto la contraseña es correcta, se abre
     *  la sesión, sin enviar ni pedir ningún código por correo.
     *  Al reactivar el doble factor, BORRA estas cinco líneas.
     * ========================================================================== */
    throttle_reset($pdo, $username);
    $me = auth_establish('Glob_admin', 'superadmin');
    set_db_app_user($pdo, 'Glob_admin');
    maybe_send_fraud_report($pdo);   // resumen antifraude oportunista
    send_json(['ok' => true, 'user' => $me]);

    /* ==========================================================================
     *  === 2FA DESACTIVADO (v15) · PASO 1: ENVIAR EL CÓDIGO POR CORREO ===
     *  Descomenta esto (junto con el "PASO 2" de arriba) para volver a exigir el
     *  código de 6 dígitos al administrador global.
     * ==========================================================================
    if (empty($admin['twofa_email'])) {
        throttle_reset($pdo, $username);
        $me = auth_establish('Glob_admin', 'superadmin');
        set_db_app_user($pdo, 'Glob_admin');
        maybe_send_fraud_report($pdo);
        send_json(['ok' => true, 'user' => $me, 'twofa_setup_needed' => true]);
    }

    $_SESSION['pending_2fa'] = time();
    $code = make_2fa_code();
    $pdo->prepare(
        "INSERT INTO auth_tokens (purpose, subject, code, expires)
         VALUES ('twofa','Glob_admin',?,?)"
    )->execute([$code, date('Y-m-d H:i:s', time() + CODE_TTL_MIN * 60)]);

    $html = '<p>Tu código de verificación para entrar como administrador global es:</p>'
          . '<p style="font-size:28px;font-weight:bold;letter-spacing:6px">' . h($code) . '</p>'
          . '<p>Caduca en ' . CODE_TTL_MIN . ' minutos. Si no has sido tú, ignora este correo '
          . 'y cambia la contraseña del administrador global.</p>';
    send_mail($admin['twofa_email'], 'Código de acceso · Estudio dAAr', $html);

    send_json(['step' => 'need_2fa', 'message' => 'Te hemos enviado un código a tu correo de doble factor.']);
     * ========================================================================== */
}

/* =========================================================================
 *  A) EMPLEADO
 * ========================================================================= */
$st = $pdo->prepare('SELECT name, `user`, password_hash, is_admin, is_external FROM employees WHERE `user` = ?');
$st->execute([$username]);
$emp = $st->fetch();

// Un colaborador externo no tiene acceso aunque exista con ese nombre.
if (!$emp || !empty($emp['is_external']) || !$emp['password_hash'] || !password_verify($password, $emp['password_hash'])) {
    throttle_fail($pdo, $username);
    send_json(['error' => 'Usuario o contraseña incorrectos.'], 401);
}

throttle_reset($pdo, $username);
$role = ((int)$emp['is_admin'] === 1) ? 'admin' : 'employee';
$me = auth_establish($emp['name'], $role);
$_SESSION['auth']['user'] = $emp['user'];
set_db_app_user($pdo, $emp['name']);
if ($role === 'admin') maybe_send_fraud_report($pdo);   // resumen oportunista al entrar un admin
send_json(['ok' => true, 'user' => $me]);

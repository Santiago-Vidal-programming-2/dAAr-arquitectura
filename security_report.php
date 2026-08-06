<?php
/**
 * security_report.php — Resúmenes antifraude para el administrador global.
 *
 * Reúne los eventos de seguridad (intentos fallidos, bloqueos…) y, según la
 * frecuencia configurada en Glob_admin, envía un correo resumen al correo del
 * administrador global. También puede avisar si la actividad fraudulenta ha
 * subido de golpe ("spike").
 *
 * Formas de dispararlo:
 *   1) Por cron (recomendado): visita
 *        https://TU-DOMINIO/api/security_report.php?token=EL_TOKEN
 *      una vez al día. El token está en app_admin.fraud_report_token (lo puedes
 *      ver en la pestaña Glob_admin). Solo envía si "toca" según la frecuencia.
 *   2) De forma oportunista: login.php llama a maybe_send_fraud_report() cuando
 *      un administrador inicia sesión, así funciona aunque no tengas cron.
 *
 * Este fichero define funciones reutilizables y, si se accede por URL, actúa
 * como el endpoint del cron.
 */

require_once __DIR__ . '/auth.php';

/** Días de intervalo para cada frecuencia. 0 = nunca. */
function fraud_frequency_days(string $freq): int {
    switch ($freq) {
        case 'daily':     return 1;
        case 'weekly':    return 7;
        case 'monthly':   return 30;
        case 'quarterly': return 90;
        case 'biannual':  return 182;
        case 'yearly':    return 365;
        default:          return 0;   // 'never' u otro
    }
}

/** Cuenta eventos de seguridad entre dos momentos (o desde $sinceSql hasta ahora). */
function fraud_count_between(PDO $pdo, string $fromSql, ?string $toSql = null): int {
    if ($toSql === null) {
        $st = $pdo->prepare('SELECT COUNT(*) FROM security_events WHERE created_at >= ?');
        $st->execute([$fromSql]);
    } else {
        $st = $pdo->prepare('SELECT COUNT(*) FROM security_events WHERE created_at >= ? AND created_at < ?');
        $st->execute([$fromSql, $toSql]);
    }
    return (int)$st->fetchColumn();
}

/** Construye el HTML del resumen desde una fecha de inicio. */
function fraud_report_html(PDO $pdo, string $sinceSql): string {
    $total = fraud_count_between($pdo, $sinceSql);

    $byType = $pdo->prepare('SELECT event_type, COUNT(*) c FROM security_events WHERE created_at >= ? GROUP BY event_type ORDER BY c DESC');
    $byType->execute([$sinceSql]);
    $typesRows = $byType->fetchAll();

    $byUser = $pdo->prepare('SELECT username, COUNT(*) c FROM security_events WHERE created_at >= ? AND username IS NOT NULL GROUP BY username ORDER BY c DESC LIMIT 8');
    $byUser->execute([$sinceSql]);
    $userRows = $byUser->fetchAll();

    $byIp = $pdo->prepare('SELECT ip, COUNT(*) c FROM security_events WHERE created_at >= ? GROUP BY ip ORDER BY c DESC LIMIT 8');
    $byIp->execute([$sinceSql]);
    $ipRows = $byIp->fetchAll();

    $distinctIps = $pdo->prepare('SELECT COUNT(DISTINCT ip) FROM security_events WHERE created_at >= ?');
    $distinctIps->execute([$sinceSql]);
    $nIps = (int)$distinctIps->fetchColumn();

    $rowsHtml = function ($rows, $k, $labelK) {
        if (!$rows) return '<li>—</li>';
        $out = '';
        foreach ($rows as $r) $out .= '<li>' . h((string)($r[$labelK] ?? '—')) . ' — <b>' . (int)$r[$k] . '</b></li>';
        return $out;
    };

    $html  = '<h2 style="font-family:sans-serif">Resumen de seguridad · Estudio dAAr</h2>';
    $html .= '<p>Actividad de acceso sospechosa desde <b>' . h($sinceSql) . '</b>.</p>';
    $html .= '<p style="font-size:22px"><b>' . $total . '</b> intentos fallidos / bloqueos · desde <b>' . $nIps . '</b> IP(s) distintas.</p>';
    $html .= '<h3 style="font-family:sans-serif">Por tipo</h3><ul>' . $rowsHtml($typesRows, 'c', 'event_type') . '</ul>';
    $html .= '<h3 style="font-family:sans-serif">Usuarios más atacados</h3><ul>' . $rowsHtml($userRows, 'c', 'username') . '</ul>';
    $html .= '<h3 style="font-family:sans-serif">IPs más activas</h3><ul>' . $rowsHtml($ipRows, 'c', 'ip') . '</ul>';
    $html .= '<p style="color:#6B7680;font-size:12px">Este resumen se envía automáticamente según la frecuencia que has elegido en la pestaña Glob_admin.</p>';
    return $html;
}

/**
 * Envía el resumen periódico si "toca" según la frecuencia. Devuelve true si envió.
 * $force = true lo envía aunque no toque (por ejemplo, desde el cron manual).
 */
function send_fraud_report_if_due(PDO $pdo, bool $force = false): bool {
    $admin = $pdo->query('SELECT twofa_email, fraud_report_frequency, fraud_report_last_sent FROM app_admin WHERE id=1')->fetch();
    if (!$admin) return false;
    $to = $admin['twofa_email'] ?? '';
    if (!$to) return false;   // sin correo confirmado no hay a quién enviar

    $freq = $admin['fraud_report_frequency'] ?? 'weekly';
    $days = fraud_frequency_days($freq);
    if ($days <= 0 && !$force) return false;   // 'never'

    $last = $admin['fraud_report_last_sent'];
    $due = $force || $last === null || (strtotime($last) <= time() - $days * 86400);
    if (!$due) return false;

    $sinceSql = $last ?: date('Y-m-d H:i:s', time() - max(1, $days) * 86400);

    // Solo enviar si ha habido algo que contar (evita correos vacíos), salvo force.
    if (!$force && fraud_count_between($pdo, $sinceSql) === 0) {
        // Aun así avanzamos la marca para no acumular, pero sin enviar correo vacío.
        $pdo->prepare('UPDATE app_admin SET fraud_report_last_sent = NOW() WHERE id=1')->execute();
        return false;
    }

    $html = fraud_report_html($pdo, $sinceSql);
    send_mail($to, 'Resumen de seguridad · Estudio dAAr', $html);
    $pdo->prepare('UPDATE app_admin SET fraud_report_last_sent = NOW() WHERE id=1')->execute();
    return true;
}

/**
 * Detección de subida ("spike"): compara los últimos 3 días con los 3 previos.
 * Si se dispara y el aviso está activado, envía un correo de alerta como máximo
 * una vez al día (se marca con un evento 'spike_alert').
 */
function fraud_spike_check(PDO $pdo): bool {
    $admin = $pdo->query('SELECT twofa_email, fraud_alert_on_spike FROM app_admin WHERE id=1')->fetch();
    if (!$admin || empty($admin['fraud_alert_on_spike']) || empty($admin['twofa_email'])) return false;

    $now = time();
    $recent = fraud_count_between($pdo, date('Y-m-d H:i:s', $now - 3 * 86400));
    $prev   = fraud_count_between($pdo, date('Y-m-d H:i:s', $now - 6 * 86400), date('Y-m-d H:i:s', $now - 3 * 86400));

    // Umbral: al menos 10 recientes y más del doble que el periodo anterior.
    if ($recent < 10 || $recent < $prev * 2) return false;

    // ¿Ya avisamos en las últimas 24h?
    $already = $pdo->prepare("SELECT COUNT(*) FROM security_events WHERE event_type='spike_alert' AND created_at >= ?");
    $already->execute([date('Y-m-d H:i:s', $now - 86400)]);
    if ((int)$already->fetchColumn() > 0) return false;

    $html = '<h2 style="font-family:sans-serif">⚠ Aviso: aumento de actividad sospechosa</h2>'
          . '<p>En los últimos 3 días se han registrado <b>' . $recent . '</b> intentos fallidos/bloqueos, '
          . 'frente a <b>' . $prev . '</b> en los 3 días anteriores.</p>'
          . '<p>Revisa la actividad reciente. Este aviso se manda como mucho una vez al día.</p>';
    send_mail($admin['twofa_email'], '⚠ Aumento de actividad sospechosa · Estudio dAAr', $html);
    log_security_event($pdo, 'spike_alert', null, "recent=$recent prev=$prev");
    return true;
}

/** Punto único que llama login.php al entrar un administrador (sin cron). */
function maybe_send_fraud_report(PDO $pdo): void {
    try {
        fraud_spike_check($pdo);
        send_fraud_report_if_due($pdo, false);
    } catch (Exception $e) { /* nunca romper el login por el informe */ }
}

/* ------------------------------------------------------------------ *
 *  Modo endpoint (cron): /api/security_report.php?token=EL_TOKEN
 * ------------------------------------------------------------------ */
if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === realpath(__FILE__)) {
    apply_cors();
    $pdo = get_pdo();
    $token = $_GET['token'] ?? ($_POST['token'] ?? '');
    $real = $pdo->query('SELECT fraud_report_token FROM app_admin WHERE id=1')->fetchColumn();
    if (!$real || !is_string($token) || !hash_equals((string)$real, (string)$token)) {
        send_json(['error' => 'Token no válido.'], 403);
    }
    $spike = fraud_spike_check($pdo);
    $sent  = send_fraud_report_if_due($pdo, isset($_GET['force']));
    send_json(['ok' => true, 'reportSent' => $sent, 'spikeAlert' => $spike]);
}

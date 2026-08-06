<?php
/**
 * glob_admin.php — Acciones de la pestaña "Glob_admin". La mayoría de acciones
 * son solo del administrador global (superadmin); la excepción es
 * 'get_change_log' (historial de modificaciones), que también puede usar un
 * administrador normal al que el administrador global le haya dado acceso
 * (Equipos → Modificar usuario → "Puede ver el historial de modificaciones"),
 * en cuyo caso lo ve dentro de su propia pestaña de Informes.
 *
 * Acciones (POST { action, ... }):
 *   'get'             -> { twofa_email, pending_email, has_password }
 *   'set_email'       -> { email }  : guarda el correo como PENDIENTE y envía un
 *                                     correo de confirmación con un botón. El correo
 *                                     no queda activo hasta pulsar ese botón
 *                                     (email_confirm.php). Se repite en cada cambio.
 *   'set_password'    -> { current, new, new2 } : cambia la contraseña del admin
 *                                     global (exige la actual + política + repetir).
 *   'get_appearance'  -> { colorTheme, urgencyDays } : lee el tema de colores y los
 *                                     umbrales de urgencia (proyecto/fase/tarea) guardados
 *                                     en app_settings. Cualquier valor no definido cae en
 *                                     los valores por defecto de fábrica.
 *   'set_appearance'  -> { colorTheme, urgencyDays } : guarda el tema de colores (JSON con
 *                                     las SEIS claves gray/started/review/done/urgent/overdue,
 *                                     que son los colores gris/azul turquesa/amarillo/azul oscuro/
 *                                     naranja/rojo) y los umbrales de urgencia en días. Un umbral
 *                                     puede ir como null, lo que significa "sin umbral": ese
 *                                     proyecto/fase/tarea nunca se pondrá naranja ni rojo por
 *                                     cercanía de la fecha de entrega.
 *   'get_change_log'  -> { page, perPage, q, date } : historial de modificaciones paginado,
 *                                     con buscador por palabras (q, sobre mensaje/actor/proyecto)
 *                                     y filtro por fecha exacta (date, "YYYY-MM-DD").
 */

require_once __DIR__ . '/auth.php';
apply_cors();
auth_session_start();

$body = read_json_body();
$action = $body['action'] ?? null;

// 'get_change_log' la puede pedir cualquier administrador (se comprueba el permiso concreto más
// abajo, tras tener $pdo); el resto de acciones siguen reservadas al administrador global.
if ($action === 'get_change_log') {
    $me = require_admin();
} else {
    $me = require_super();
}
$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);

if ($action === 'get_change_log' && ($me['role'] ?? '') !== 'superadmin') {
    $stmt = $pdo->prepare('SELECT can_view_change_log FROM employees WHERE name = ?');
    $stmt->execute([$me['username']]);
    if (!$stmt->fetchColumn()) {
        send_json(['error' => 'No tienes acceso al historial de modificaciones.'], 403);
    }
}

const EMAIL_CONFIRM_TTL_MIN = 60;

// Claves de color aceptadas en colorTheme. Cualquier otra clave se ignora (defensa en profundidad).
// Deben coincidir EXACTAMENTE con las claves que envía el frontend (THEME_COLOR_FIELDS /
// applyColorTheme en App.jsx): los SEIS colores configurables de la app.
//   gray    = gris          (sin iniciar / dormido / en estudio)
//   started = azul turquesa (en marcha)
//   review  = amarillo      (tarea en revisión)
//   done    = azul oscuro   (completada / terminado)
//   urgent  = naranja       (se acerca la entrega)
//   overdue = rojo          (fuera de plazo)
const APPEARANCE_COLOR_KEYS = ['gray', 'started', 'review', 'done', 'urgent', 'overdue'];

function sanitize_hex_color($v) {
    $v = trim((string)$v);
    return preg_match('/^#[0-9A-Fa-f]{6}$/', $v) ? $v : null;
}

// Normaliza un umbral de urgencia: null/""/no numérico -> null ("sin umbral"); si no, entero >= 0.
function sanitize_urgency_days($v) {
    if ($v === null || $v === '' || $v === false) return null;
    if (!is_numeric($v)) return null;
    $n = (int)$v;
    return $n >= 0 ? $n : null;
}

try {
    switch ($action) {

        case 'get': {
            $a = $pdo->query('SELECT twofa_email, pending_email, password_hash, phone, fraud_report_frequency, fraud_alert_on_spike, fraud_report_token FROM app_admin WHERE id=1')->fetch();
            $config = estudio_config();
            $base = rtrim($config['allowed_origin'] ?? '', '/');
            send_json([
                'ok'            => true,
                'twofa_email'   => $a['twofa_email'] ?? null,
                'pending_email' => $a['pending_email'] ?? null,
                'has_password'  => !empty($a['password_hash']),
                'phone'         => $a['phone'] ?? '',
                'fraudFrequency' => $a['fraud_report_frequency'] ?? 'weekly',
                'fraudSpikeAlert' => !empty($a['fraud_alert_on_spike']),
                // URL para el cron (opcional): visitarla a diario dispara el resumen si toca.
                'cronUrl'       => ($base && !empty($a['fraud_report_token'])) ? ($base . '/api/security_report.php?token=' . $a['fraud_report_token']) : null,
            ]);
        }

        // Teléfono del administrador + ajustes de los resúmenes antifraude.
        case 'set_security': {
            $allowedFreq = ['daily', 'weekly', 'monthly', 'quarterly', 'biannual', 'yearly', 'never'];
            $freq = in_array($body['fraudFrequency'] ?? '', $allowedFreq, true) ? $body['fraudFrequency'] : 'weekly';
            $spike = !empty($body['fraudSpikeAlert']) ? 1 : 0;
            $phone = trim((string)($body['phone'] ?? ''));
            $pdo->prepare('UPDATE app_admin SET phone = ?, fraud_report_frequency = ?, fraud_alert_on_spike = ? WHERE id = 1')
                ->execute([$phone ?: null, $freq, $spike]);
            send_json(['ok' => true, 'message' => 'Ajustes de seguridad guardados.']);
        }

        case 'set_email': {
            $email = trim((string)($body['email'] ?? ''));
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                send_json(['error' => 'Escribe un correo electrónico válido.'], 400);
            }
            $token = make_token();
            $pdo->prepare(
                'UPDATE app_admin
                    SET pending_email = ?, email_token = ?, email_token_expires = ?
                  WHERE id = 1'
            )->execute([$email, $token, date('Y-m-d H:i:s', time() + EMAIL_CONFIRM_TTL_MIN * 60)]);

            $config = estudio_config();
            $base = rtrim($config['allowed_origin'], '/');
            $link = $base . '/api/email_confirm.php?token=' . urlencode($token);
            $html = '<p>Se ha solicitado usar este correo como <b>correo de doble factor de '
                  . 'autenticación</b> del administrador global de Estudio dAAr.</p>'
                  . '<p>Pulsa el botón para confirmarlo:</p>'
                  . '<p><a href="' . h($link) . '" style="display:inline-block;padding:10px 16px;'
                  . 'background:#1E2A30;color:#fff;text-decoration:none;border-radius:8px">'
                  . 'Confirmación de correo de autenticación</a></p>'
                  . '<p>O copia este enlace:<br>' . h($link) . '</p>'
                  . '<p>Caduca en ' . EMAIL_CONFIRM_TTL_MIN . ' minutos. Si no has sido tú, ignora este correo.</p>';
            $sent = send_mail($email, 'Confirma tu correo de doble factor · Estudio dAAr', $html);

            send_json([
                'ok' => true,
                'message' => 'Hemos enviado un correo de confirmación a ' . $email
                           . '. El correo no quedará activo hasta que pulses el botón de confirmación.',
                'sent' => $sent,
            ]);
        }

        case 'set_password': {
            $current = (string)($body['current'] ?? '');
            $new     = (string)($body['new'] ?? '');
            $new2    = (string)($body['new2'] ?? '');

            $a = $pdo->query('SELECT password_hash FROM app_admin WHERE id=1')->fetch();
            if (empty($a['password_hash']) || !password_verify($current, $a['password_hash'])) {
                send_json(['error' => 'La contraseña actual no es correcta.'], 403);
            }
            if ($new !== $new2) {
                send_json(['error' => 'La nueva contraseña y su repetición no coinciden.'], 400);
            }
            if (!password_policy_ok($new)) {
                send_json(['error' => password_policy_message()], 400);
            }
            if (password_is_reused($new, $a['password_hash'])) {
                send_json(['error' => 'La nueva contraseña no puede ser igual que la anterior.'], 400);
            }
            $pdo->prepare('UPDATE app_admin SET password_hash=? WHERE id=1')
                ->execute([password_hash($new, PASSWORD_DEFAULT)]);
            send_json(['ok' => true, 'message' => 'Contraseña del administrador global actualizada.']);
        }

        case 'get_appearance': {
            $s = $pdo->query(
                'SELECT color_theme, urgency_days_project, urgency_days_phase, urgency_days_task FROM app_settings WHERE id=1'
            )->fetch();
            $theme = $s && $s['color_theme'] ? (json_decode($s['color_theme'], true) ?: []) : [];
            send_json([
                'ok' => true,
                'colorTheme' => $theme,
                'urgencyDays' => [
                    'project' => $s && $s['urgency_days_project'] !== null ? (int)$s['urgency_days_project'] : null,
                    'phase'   => $s && $s['urgency_days_phase'] !== null ? (int)$s['urgency_days_phase'] : null,
                    'task'    => $s && $s['urgency_days_task'] !== null ? (int)$s['urgency_days_task'] : null,
                ],
            ]);
        }

        case 'set_appearance': {
            $incoming = $body['colorTheme'] ?? [];
            $theme = [];
            if (is_array($incoming)) {
                foreach (APPEARANCE_COLOR_KEYS as $key) {
                    if (!array_key_exists($key, $incoming)) continue;
                    // Un valor vacío/null borra la personalización y vuelve al color de fábrica.
                    if ($incoming[$key] === null || $incoming[$key] === '') continue;
                    $hex = sanitize_hex_color($incoming[$key]);
                    if ($hex === null) {
                        send_json(['error' => "El color \"$key\" debe ser un código hexadecimal, por ejemplo #B3261E."], 400);
                    }
                    $theme[$key] = $hex;
                }
            }

            $urgency = $body['urgencyDays'] ?? [];
            $days = [
                'project' => sanitize_urgency_days($urgency['project'] ?? null),
                'phase'   => sanitize_urgency_days($urgency['phase'] ?? null),
                'task'    => sanitize_urgency_days($urgency['task'] ?? null),
            ];

            $pdo->prepare(
                'UPDATE app_settings
                    SET color_theme = ?, urgency_days_project = ?, urgency_days_phase = ?, urgency_days_task = ?
                  WHERE id = 1'
            )->execute([
                json_encode($theme, JSON_UNESCAPED_UNICODE),
                $days['project'], $days['phase'], $days['task'],
            ]);

            send_json(['ok' => true, 'colorTheme' => $theme, 'urgencyDays' => $days]);
        }

        // Historial de modificaciones (v6; buscador y filtro por fecha desde v12): lista paginada
        // + recuentos. 'q' busca por palabras en el mensaje/actor/proyecto; 'date' filtra por la
        // fecha exacta (YYYY-MM-DD) en que ocurrió el cambio.
        case 'get_change_log': {
            $page = max(1, (int)($body['page'] ?? 1));
            $perPage = (int)($body['perPage'] ?? 25);
            if ($perPage < 5) $perPage = 5;
            if ($perPage > 100) $perPage = 100;
            $offset = ($page - 1) * $perPage;
            $q = trim((string)($body['q'] ?? ''));
            $dateFilter = trim((string)($body['date'] ?? ''));

            try {
                $where = [];
                $params = [];
                if ($q !== '') {
                    $where[] = '(message LIKE ? OR actor LIKE ? OR project_name LIKE ?)';
                    $like = '%' . $q . '%';
                    array_push($params, $like, $like, $like);
                }
                if ($dateFilter !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFilter)) {
                    $where[] = 'DATE(created_at) = ?';
                    $params[] = $dateFilter;
                }
                $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

                $countStmt = $pdo->prepare("SELECT COUNT(*) FROM change_events $whereSql");
                $countStmt->execute($params);
                $total = (int)$countStmt->fetchColumn();

                $stmt = $pdo->prepare("SELECT id, created_at, actor, project_name, event_type, scope, message FROM change_events $whereSql ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?");
                $i = 1;
                foreach ($params as $p) { $stmt->bindValue($i++, $p); }
                $stmt->bindValue($i++, $perPage, PDO::PARAM_INT);
                $stmt->bindValue($i++, $offset, PDO::PARAM_INT);
                $stmt->execute();
                $rows = $stmt->fetchAll();

                // Los recuentos/agregados son siempre sobre el total (no sobre lo filtrado): dan
                // una foto general, y la búsqueda/filtro de fecha solo acota la lista de abajo.
                $totalDateChanges = (int)$pdo->query("SELECT COUNT(*) FROM change_events WHERE event_type='date_change'")->fetchColumn();
                $phaseDateChanges = (int)$pdo->query("SELECT COUNT(*) FROM change_events WHERE event_type='date_change' AND scope='phase'")->fetchColumn();
                $byActor = $pdo->query('SELECT actor, COUNT(*) AS n FROM change_events GROUP BY actor ORDER BY n DESC')->fetchAll();

                send_json([
                    'ok'    => true,
                    'items' => array_map(function ($r) {
                        return [
                            'id'          => (int)$r['id'],
                            'createdAt'   => $r['created_at'],
                            'actor'       => $r['actor'] ?: 'desconocido',
                            'projectName' => $r['project_name'],
                            'eventType'   => $r['event_type'],
                            'scope'       => $r['scope'],
                            'message'     => $r['message'],
                        ];
                    }, $rows),
                    'total'   => $total,
                    'page'    => $page,
                    'perPage' => $perPage,
                    'aggregates' => [
                        'totalDateChanges' => $totalDateChanges,
                        'phaseDateChanges' => $phaseDateChanges,
                        'byActor' => array_map(function ($r) { return ['actor' => $r['actor'] ?: 'desconocido', 'count' => (int)$r['n']]; }, $byActor),
                    ],
                ]);
            } catch (Exception $e) {
                // La tabla aún no existe (migración v6 sin ejecutar): respondemos vacío con aviso.
                send_json([
                    'ok' => true, 'items' => [], 'total' => 0, 'page' => 1, 'perPage' => $perPage,
                    'aggregates' => ['totalDateChanges' => 0, 'phaseDateChanges' => 0, 'byActor' => []],
                    'needsMigration' => true,
                ]);
            }
        }

        default:
            send_json(['error' => 'Acción no reconocida.'], 400);
    }
} catch (Exception $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    send_json(['error' => 'No se pudo completar la operación.'], 500);
}

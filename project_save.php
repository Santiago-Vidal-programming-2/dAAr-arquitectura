<?php
require_once __DIR__ . '/auth.php';   // <-- antes era cors.php
apply_cors();
auth_session_start();
$me = require_login();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    send_json(['error' => 'Método no permitido.'], 405);
}

// Debe coincidir exactamente con UNASSIGNED_TEAM_ID del frontend: es un id "falso"
// que representa el equipo virtual "Sin asignación" y nunca debe guardarse como
// si fuera un equipo real.
const UNASSIGNED_TEAM_ID = '__unassigned_team__';

// (v18) Instantáneas de historial que se conservan POR PROYECTO. En cada guardado se inserta
// una nueva y se borran las más antiguas que sobren. El "quién cambió qué" detallado no se ve
// afectado: vive en change_events, que no se poda.
const HISTORY_KEEP = 30;

/** Reconstruye el estado actual (antes de sobrescribir) de un proyecto, para el historial. */
function build_project_snapshot(PDO $pdo, array $row): array {
    $id = $row['id'];

    $stmt = $pdo->prepare('SELECT team_id FROM project_teams WHERE project_id = ?');
    $stmt->execute([$id]);
    $teams = $stmt->fetchAll(PDO::FETCH_COLUMN);

    $stmt = $pdo->prepare('SELECT subcategory_id FROM project_subcategories WHERE project_id = ?');
    $stmt->execute([$id]);
    $subcats = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));

    $stmt = $pdo->prepare('SELECT employee_name FROM project_submanagers WHERE project_id = ?');
    $stmt->execute([$id]);
    $submanagers = $stmt->fetchAll(PDO::FETCH_COLUMN);

    $stmt = $pdo->prepare('SELECT * FROM phases WHERE project_id = ? ORDER BY sort_order');
    $stmt->execute([$id]);
    $phasesRows = $stmt->fetchAll();

    $phases = [];
    foreach ($phasesRows as $ph) {
        $mstmt = $pdo->prepare('SELECT employee_name FROM phase_managers WHERE phase_id = ?');
        $mstmt->execute([$ph['id']]);
        $managers = $mstmt->fetchAll(PDO::FETCH_COLUMN);

        $tstmt = $pdo->prepare('SELECT * FROM tasks WHERE phase_id = ? ORDER BY sort_order');
        $tstmt->execute([$ph['id']]);
        $tasksRows = $tstmt->fetchAll();
        $tasks = [];
        foreach ($tasksRows as $t) {
            $astmt = $pdo->prepare('SELECT employee_name FROM task_assignees WHERE task_id = ?');
            $astmt->execute([$t['id']]);
            $tasks[] = [
                'id' => $t['id'], 'name' => $t['name'],
                'assignees' => $astmt->fetchAll(PDO::FETCH_COLUMN),
                'startDate' => $t['start_date'] ?? '', 'deadline' => $t['deadline'] ?? '',
                'durationDays' => $t['duration_days'] !== null ? (int)$t['duration_days'] : null,
                'deliveredAt' => $t['delivered_at'] ?? '', 'comment' => $t['comment'] ?? '',
                'status' => ['finished' => b($t['finished']), 'reviewed' => b($t['reviewed']), 'delivered' => b($t['delivered'])],
                // Auditoría de los tres ticks (v11): se conserva también en el historial de versiones.
                'tickAudit' => [
                    'finishedBy' => $t['finished_by'] ?? null, 'finishedAt' => $t['finished_marked_at'] ?? null,
                    'reviewedBy' => $t['reviewed_by'] ?? null, 'reviewedAt' => $t['reviewed_marked_at'] ?? null,
                    'deliveredBy' => $t['delivered_by'] ?? null, 'deliveredAt' => $t['delivered_marked_at'] ?? null,
                ],
            ];
        }
        $phases[] = [
            'id' => $ph['id'], 'name' => $ph['name'],
            'startDate' => $ph['start_date'] ?? '', 'deadline' => $ph['deadline'] ?? '',
            'durationDays' => $ph['duration_days'] !== null ? (int)$ph['duration_days'] : null,
            'managers' => $managers, 'tasks' => $tasks,
        ];
    }

    // (v20) ENTREGABLES: ahora también forman parte de la instantánea, para que el visor de
    // historial pueda mostrarlos. Pesan muy poco (nombre, fechas y tres ticks por entregable),
    // así que no afectan a lo conseguido en la v18 (instantáneas ligeras, sin foto).
    $dstmt = $pdo->prepare('SELECT * FROM deliverables WHERE project_id = ? ORDER BY id');
    $dstmt->execute([$id]);
    $deliverables = [];
    foreach ($dstmt->fetchAll() as $d) {
        $deliverables[] = [
            'id' => $d['id'], 'name' => $d['name'],
            'startDate' => $d['start_date'] ?? '', 'deadline' => $d['deadline'] ?? '',
            'status' => ['finished' => b($d['finished']), 'reviewed' => b($d['reviewed']), 'delivered' => b($d['delivered'])],
        ];
    }

    return [
        // (v18) La FOTO se excluye a propósito de las instantáneas: era el ~90 % del peso de cada
        // una (copia completa en base64 por guardado) y el visor de historial no la muestra. La
        // foto vigente del proyecto sigue guardándose en projects.photo con normalidad.
        'id' => $id, 'name' => $row['name'], 'photo' => '',
        'category' => $row['category_id'] !== null ? (int)$row['category_id'] : null,
        'categoryTouched' => b($row['category_touched']),
        'subcategories' => $subcats,
        'promoter' => $row['promoter'] ?? '',
        'folder' => $row['folder_id'], 'currentPhase' => $row['current_phase'] ?? '',
        'manager' => $row['manager_name'] ?? '', 'subManagers' => $submanagers, 'teams' => $teams,
        'critical' => b($row['critical']), 'comment' => $row['comment'] ?? '', 'dormant' => b($row['dormant']),
        'startDate' => $row['start_date'] ?? '', 'endDate' => $row['end_date'] ?? '',
        'phases' => $phases, 'deliverables' => $deliverables, 'createdAt' => $row['created_at'] ?? '',
        'savedAt' => date('Y-m-d'),
    ];
}

/* ============================================================
   HISTORIAL DE MODIFICACIONES (v6)
   ============================================================
   Compara el estado anterior ($prev = snapshot) con el nuevo ($next = body) y
   registra en 'change_events' los cambios de FECHAS (proyecto/fase/tarea) y las
   ALTAS/BAJAS de fases y tareas, con un mensaje legible ya montado. */

function ce_fmt_date($v): string {
    $v = trim((string)($v ?? ''));
    if ($v === '') return 'sin fecha';
    $ts = strtotime($v);
    return $ts ? date('d/m/Y', $ts) : $v;
}

function ce_insert(PDO $pdo, $actor, $projectId, $projectName, $type, $scope, $field, $old, $new, $itemName, $message): void {
    $pdo->prepare(
        'INSERT INTO change_events (created_at, actor, project_id, project_name, event_type, scope, field, old_value, new_value, item_name, message)
         VALUES (NOW(), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    )->execute([$actor, $projectId, $projectName, $type, $scope, $field, $old, $new, $itemName, $message]);
}

function record_change_events(PDO $pdo, $actor, array $prev, array $next): void {
    $actor = trim((string)$actor) !== '' ? $actor : 'desconocido';
    $projectId = $prev['id'] ?? ($next['id'] ?? null);
    $pname = trim((string)($next['name'] ?? ($prev['name'] ?? ''))) ?: 'sin nombre';

    // --- Proyecto: fechas ---
    $projDates = [['start', 'startDate', 'fecha de inicio'], ['end', 'endDate', 'fecha de finalización prevista']];
    foreach ($projDates as $d) {
        $o = (string)($prev[$d[1]] ?? '');
        $n = (string)($next[$d[1]] ?? '');
        if ($o !== $n) {
            $msg = sprintf('%s ha modificado la %s del proyecto "%s" de "%s" a "%s".', $actor, $d[2], $pname, ce_fmt_date($o), ce_fmt_date($n));
            ce_insert($pdo, $actor, $projectId, $pname, 'date_change', 'project', $d[0], $o ?: null, $n ?: null, null, $msg);
        }
    }

    // Índices por id
    $prevPhases = [];
    foreach (($prev['phases'] ?? []) as $ph) { if (isset($ph['id'])) $prevPhases[$ph['id']] = $ph; }
    $nextPhases = [];
    foreach (($next['phases'] ?? []) as $ph) { if (isset($ph['id'])) $nextPhases[$ph['id']] = $ph; }

    $prevTasks = [];
    foreach (($prev['phases'] ?? []) as $ph) foreach (($ph['tasks'] ?? []) as $t) { if (isset($t['id'])) $prevTasks[$t['id']] = ['task' => $t, 'phase' => $ph]; }
    $nextTasks = [];
    foreach (($next['phases'] ?? []) as $ph) foreach (($ph['tasks'] ?? []) as $t) { if (isset($t['id'])) $nextTasks[$t['id']] = ['task' => $t, 'phase' => $ph]; }

    // Fases añadidas / eliminadas
    foreach ($nextPhases as $id => $ph) {
        if (!isset($prevPhases[$id])) {
            $name = trim((string)($ph['name'] ?? '')) ?: 'sin nombre';
            $msg = sprintf('%s ha añadido la fase "%s" al proyecto "%s".', $actor, $name, $pname);
            ce_insert($pdo, $actor, $projectId, $pname, 'added', 'phase', null, null, null, $name, $msg);
        }
    }
    foreach ($prevPhases as $id => $ph) {
        if (!isset($nextPhases[$id])) {
            $name = trim((string)($ph['name'] ?? '')) ?: 'sin nombre';
            $msg = sprintf('%s ha eliminado la fase "%s" del proyecto "%s".', $actor, $name, $pname);
            ce_insert($pdo, $actor, $projectId, $pname, 'removed', 'phase', null, null, null, $name, $msg);
        }
    }
    // Fases presentes en ambos: cambios de fecha
    foreach ($nextPhases as $id => $ph) {
        if (!isset($prevPhases[$id])) continue;
        $before = $prevPhases[$id];
        $name = trim((string)($ph['name'] ?? ($before['name'] ?? ''))) ?: 'sin nombre';
        foreach ([['start', 'startDate', 'fecha de inicio'], ['end', 'deadline', 'fecha de finalización']] as $d) {
            $o = (string)($before[$d[1]] ?? '');
            $n = (string)($ph[$d[1]] ?? '');
            if ($o !== $n) {
                $msg = sprintf('%s ha modificado la %s de la fase "%s" del proyecto "%s" de "%s" a "%s".', $actor, $d[2], $name, $pname, ce_fmt_date($o), ce_fmt_date($n));
                ce_insert($pdo, $actor, $projectId, $pname, 'date_change', 'phase', $d[0], $o ?: null, $n ?: null, $name, $msg);
            }
        }
    }

    // Tareas añadidas / eliminadas
    foreach ($nextTasks as $id => $info) {
        if (!isset($prevTasks[$id])) {
            $name = trim((string)($info['task']['name'] ?? '')) ?: 'sin nombre';
            $phName = trim((string)($info['phase']['name'] ?? '')) ?: 'sin nombre';
            $msg = sprintf('%s ha añadido la tarea "%s" (fase "%s") al proyecto "%s".', $actor, $name, $phName, $pname);
            ce_insert($pdo, $actor, $projectId, $pname, 'added', 'task', null, null, null, $name, $msg);
        }
    }
    foreach ($prevTasks as $id => $info) {
        if (!isset($nextTasks[$id])) {
            $name = trim((string)($info['task']['name'] ?? '')) ?: 'sin nombre';
            $phName = trim((string)($info['phase']['name'] ?? '')) ?: 'sin nombre';
            $msg = sprintf('%s ha eliminado la tarea "%s" (fase "%s") del proyecto "%s".', $actor, $name, $phName, $pname);
            ce_insert($pdo, $actor, $projectId, $pname, 'removed', 'task', null, null, null, $name, $msg);
        }
    }
    // Tareas presentes en ambos: cambios de fecha
    foreach ($nextTasks as $id => $info) {
        if (!isset($prevTasks[$id])) continue;
        $before = $prevTasks[$id]['task'];
        $t = $info['task'];
        $name = trim((string)($t['name'] ?? ($before['name'] ?? ''))) ?: 'sin nombre';
        foreach ([['start', 'startDate', 'fecha de inicio'], ['end', 'deadline', 'fecha de entrega']] as $d) {
            $o = (string)($before[$d[1]] ?? '');
            $n = (string)($t[$d[1]] ?? '');
            if ($o !== $n) {
                $msg = sprintf('%s ha modificado la %s de la tarea "%s" del proyecto "%s" de "%s" a "%s".', $actor, $d[2], $name, $pname, ce_fmt_date($o), ce_fmt_date($n));
                ce_insert($pdo, $actor, $projectId, $pname, 'date_change', 'task', $d[0], $o ?: null, $n ?: null, $name, $msg);
            }
        }
    }
}

$body = read_json_body();
$id = $body['id'] ?? null;
if (!$id) send_json(['error' => 'Falta el id del proyecto.'], 400);

$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);   // identidad para los triggers de auditoría

/* ============================================================
   (v17) NORMALIZACIÓN DE REFERENCIAS OBSOLETAS
   ============================================================
   El navegador puede llevar horas abierto y mandar nombres/ids que ya no existen:
   un empleado renombrado o borrado por otro administrador, un equipo/uso/subuso
   eliminado, una carpeta borrada… Antes, esas referencias rompían el guardado
   ENTERO con un error de clave foránea (500 genérico) que se repetía en cada
   reintento hasta recargar la página. Ahora se normalizan aquí, con el mismo
   criterio que ya aplica el propio servidor cuando el borrado ocurre al revés
   (ON DELETE SET NULL / mover a 'active'):
     - responsable principal inexistente        -> NULL (sin responsable)
     - subresponsable / asignado inexistente    -> se descarta esa persona
     - equipo inexistente                       -> se descarta ese equipo
     - uso (categoría) o subuso inexistente     -> NULL / se descarta
     - carpeta inexistente                      -> 'active' ("En estudio")
   El resto del proyecto se guarda con normalidad. */
$validEmployees  = array_flip($pdo->query('SELECT name FROM employees')->fetchAll(PDO::FETCH_COLUMN));
$validTeams      = array_flip($pdo->query('SELECT id FROM teams')->fetchAll(PDO::FETCH_COLUMN));
$validFolders    = array_flip($pdo->query('SELECT id FROM library_folders')->fetchAll(PDO::FETCH_COLUMN));
$validCategories = array_flip(array_map('intval', $pdo->query('SELECT id FROM categories')->fetchAll(PDO::FETCH_COLUMN)));
$validSubcats    = array_flip(array_map('intval', $pdo->query('SELECT id FROM subcategories')->fetchAll(PDO::FETCH_COLUMN)));

$emp_ok = function ($n) use ($validEmployees) {
    return is_string($n) && $n !== '' && isset($validEmployees[$n]);
};

// Responsable principal
if (!empty($body['manager']) && !$emp_ok($body['manager'])) $body['manager'] = null;

// Subresponsables
if (!empty($body['subManagers']) && is_array($body['subManagers'])) {
    $body['subManagers'] = array_values(array_filter($body['subManagers'], $emp_ok));
}

// Equipos ('__unassigned_team__' es virtual y se filtra más abajo como siempre)
if (!empty($body['teams']) && is_array($body['teams'])) {
    $body['teams'] = array_values(array_filter($body['teams'], function ($t) use ($validTeams) {
        return $t === UNASSIGNED_TEAM_ID || (is_string($t) && isset($validTeams[$t]));
    }));
}

// Carpeta ('deleted' es el valor especial de la papelera y se respeta tal cual)
$bodyFolder = $body['folder'] ?? null;
if ($bodyFolder !== null && $bodyFolder !== '' && $bodyFolder !== 'deleted' && !isset($validFolders[$bodyFolder])) {
    $body['folder'] = isset($validFolders['active']) ? 'active' : null;
}

// Uso (categoría)
if (isset($body['category']) && $body['category'] !== null && !isset($validCategories[(int)$body['category']])) {
    $body['category'] = null;
}

// Subusos seleccionados (varios). Mantenemos también subcategory_id = el primero,
// por compatibilidad con la columna de la v2. (v17: filtrados contra los existentes.)
$subIds = array_values(array_unique(array_map('intval', $body['subcategories'] ?? [])));
$subIds = array_values(array_filter($subIds, function ($sid) use ($validSubcats) { return isset($validSubcats[$sid]); }));
$firstSub = $subIds[0] ?? null;

$pdo->beginTransaction();

try {
    $stmt = $pdo->prepare('SELECT * FROM projects WHERE id = ? FOR UPDATE');
    $stmt->execute([$id]);
    $existing = $stmt->fetch();

    $expectedVersion = array_key_exists('_version', $body) ? (int)$body['_version'] : null;

    if ($existing) {
        if ($expectedVersion !== null && $expectedVersion !== (int)$existing['version']) {
            $pdo->rollBack();
            // (v20) El mensaje refleja el comportamiento nuevo del frontend: ya no se pisa el
            // proyecto entero, sino que se COMBINAN los cambios (lo del otro usuario se conserva
            // en todo lo que tú no hayas tocado).
            send_json([
                'error' => 'conflict',
                'message' => 'Este proyecto se ha modificado mientras lo editabas. Puedes combinar y guardar tus cambios (se conserva lo del otro usuario en todo lo que tú no hayas tocado) o recargar para ver los últimos cambios.',
                'serverVersion' => (int)$existing['version'],
            ], 409);
        }

        $snapshot = build_project_snapshot($pdo, $existing);
        // (v17) El historial de instantáneas nunca debe impedir guardar el proyecto: si esta
        // inserción (o la poda) fallara, el guardado sigue.
        try {
            $pdo->prepare('INSERT INTO project_history (project_id, saved_at, snapshot_json) VALUES (?, CURDATE(), ?)')
                ->execute([$id, json_encode($snapshot, JSON_UNESCAPED_UNICODE)]);
            // (v18) Poda: se conservan solo las últimas HISTORY_KEEP instantáneas del proyecto.
            // Los proyectos con historial antiguo acumulado se van podando solos: en su siguiente
            // guardado quedan en HISTORY_KEEP como los demás.
            $pdo->prepare(
                'DELETE FROM project_history
                  WHERE project_id = ?
                    AND id NOT IN (
                        SELECT id FROM (
                            SELECT id FROM project_history WHERE project_id = ? ORDER BY id DESC LIMIT ' . HISTORY_KEEP . '
                        ) keep_ids
                    )'
            )->execute([$id, $id]);
        } catch (Exception $histErr) { /* no bloquear el guardado por el historial */ }

        // Historial de modificaciones (v6): registra cambios de fechas y altas/bajas.
        try {
            record_change_events($pdo, $me['username'] ?? '', $snapshot, $body);
        } catch (Exception $ceErr) {
            // El registro del historial nunca debe impedir guardar el proyecto.
        }

        $newVersion = (int)$existing['version'] + 1;
        $pdo->prepare('UPDATE projects SET name=?, promoter=?, photo=?, category_id=?, category_touched=?, subcategory_id=?, folder_id=?, current_phase=?, manager_name=?, critical=?, comment=?, dormant=?, start_date=?, end_date=?, version=? WHERE id=?')
            ->execute([
                $body['name'] ?? '', $body['promoter'] ?: null, $body['photo'] ?? null,
                $body['category'] ?? null, !empty($body['categoryTouched']) ? 1 : 0,
                $firstSub,
                $body['folder'] ?? null, $body['currentPhase'] ?? '',
                $body['manager'] ?: null, !empty($body['critical']) ? 1 : 0,
                $body['comment'] ?? '', !empty($body['dormant']) ? 1 : 0,
                $body['startDate'] ?: null, $body['endDate'] ?: null,
                $newVersion, $id,
            ]);
    } else {
        $newVersion = 1;
        $pdo->prepare('INSERT INTO projects (id, name, promoter, photo, category_id, category_touched, subcategory_id, folder_id, current_phase, manager_name, critical, comment, dormant, start_date, end_date, created_at, version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([
                $id, $body['name'] ?? '', $body['promoter'] ?: null, $body['photo'] ?? null,
                $body['category'] ?? null, !empty($body['categoryTouched']) ? 1 : 0,
                $firstSub,
                $body['folder'] ?? null, $body['currentPhase'] ?? '',
                $body['manager'] ?: null, !empty($body['critical']) ? 1 : 0,
                $body['comment'] ?? '', !empty($body['dormant']) ? 1 : 0,
                $body['startDate'] ?: null, $body['endDate'] ?: null,
                $body['createdAt'] ?: date('Y-m-d'), $newVersion,
            ]);
    }

    // ---- Subusos (varios) ----
    $pdo->prepare('DELETE FROM project_subcategories WHERE project_id = ?')->execute([$id]);
    if (!empty($subIds)) {
        $stmt = $pdo->prepare('INSERT IGNORE INTO project_subcategories (project_id, subcategory_id) VALUES (?, ?)');
        foreach ($subIds as $sid) $stmt->execute([$id, $sid]);
    }

    // ---- Subresponsables (además del responsable principal) ----
    $pdo->prepare('DELETE FROM project_submanagers WHERE project_id = ?')->execute([$id]);
    if (!empty($body['subManagers'])) {
        $stmt = $pdo->prepare('INSERT IGNORE INTO project_submanagers (project_id, employee_name) VALUES (?, ?)');
        foreach (array_unique($body['subManagers']) as $sm) {
            if ($sm !== '' && $sm !== ($body['manager'] ?? null)) $stmt->execute([$id, $sm]);
        }
    }

    // ---- Equipos asignados ----
    $pdo->prepare('DELETE FROM project_teams WHERE project_id = ?')->execute([$id]);
    if (!empty($body['teams'])) {
        $stmt = $pdo->prepare('INSERT INTO project_teams (project_id, team_id) VALUES (?, ?)');
        foreach ($body['teams'] as $teamId) {
            if ($teamId === UNASSIGNED_TEAM_ID) continue;
            $stmt->execute([$id, $teamId]);
        }
    }

    // ---- Fases y tareas ----
    $pdo->prepare('DELETE FROM phases WHERE project_id = ?')->execute([$id]);

    $phaseOrder = 0;
    foreach (($body['phases'] ?? []) as $phase) {
        $phaseOrder++;
        $pdo->prepare('INSERT INTO phases (id, project_id, name, start_date, deadline, duration_days, sort_order) VALUES (?,?,?,?,?,?,?)')
            ->execute([
                $phase['id'], $id, $phase['name'] ?? '',
                $phase['startDate'] ?: null, $phase['deadline'] ?: null,
                $phase['durationDays'] ?? null, $phaseOrder,
            ]);

        if (!empty($phase['managers'])) {
            $mstmt = $pdo->prepare('INSERT IGNORE INTO phase_managers (phase_id, employee_name) VALUES (?, ?)');
            // (v17) Se filtran los nombres que ya no existen (renombrados/borrados).
            foreach (array_unique(array_filter($phase['managers'], $emp_ok)) as $mgr) $mstmt->execute([$phase['id'], $mgr]);
        }

        $taskOrder = 0;
        foreach (($phase['tasks'] ?? []) as $task) {
            $taskOrder++;
            $status = $task['status'] ?? [];
            // Auditoría de los tres ticks (v11): se conserva tal cual llega del cliente, que a su vez
            // la recibió de state.php/task_status.php y no la edita — así sobrevive a que el usuario
            // guarde el proyecto entero (esta tabla se borra y reinserta en cada guardado).
            $ta = $task['tickAudit'] ?? [];
            $pdo->prepare(
                'INSERT INTO tasks (
                    id, phase_id, name, start_date, deadline, duration_days, delivered_at, comment,
                    finished, reviewed, delivered,
                    finished_by, finished_marked_at, reviewed_by, reviewed_marked_at, delivered_by, delivered_marked_at,
                    sort_order
                 ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
            )->execute([
                $task['id'], $phase['id'], $task['name'] ?? '',
                $task['startDate'] ?: null, $task['deadline'] ?: null,
                $task['durationDays'] ?? null, $task['deliveredAt'] ?: null,
                $task['comment'] ?? '', !empty($status['finished']) ? 1 : 0,
                !empty($status['reviewed']) ? 1 : 0, !empty($status['delivered']) ? 1 : 0,
                $ta['finishedBy'] ?? null, $ta['finishedAt'] ?? null,
                $ta['reviewedBy'] ?? null, $ta['reviewedAt'] ?? null,
                $ta['deliveredBy'] ?? null, $ta['deliveredAt'] ?? null,
                $taskOrder,
            ]);
            if (!empty($task['assignees'])) {
                $astmt = $pdo->prepare('INSERT IGNORE INTO task_assignees (task_id, employee_name) VALUES (?, ?)');
                // (v17) Ídem: se descartan los asignados que ya no existen.
                foreach (array_unique(array_filter($task['assignees'], $emp_ok)) as $person) $astmt->execute([$task['id'], $person]);
            }
        }
    }

    // ---- Entregables ----
    $pdo->prepare('DELETE FROM deliverables WHERE project_id = ?')->execute([$id]);
    foreach (($body['deliverables'] ?? []) as $del) {
        $status = $del['status'] ?? [];
        $pdo->prepare('INSERT INTO deliverables (id, project_id, name, start_date, deadline, finished, reviewed, delivered) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([
                $del['id'], $id, $del['name'] ?? '',
                $del['startDate'] ?: null, $del['deadline'] ?: null,
                !empty($status['finished']) ? 1 : 0, !empty($status['reviewed']) ? 1 : 0, !empty($status['delivered']) ? 1 : 0,
            ]);
    }

    $pdo->commit();
    send_json(['ok' => true, 'id' => $id, 'version' => $newVersion]);
} catch (Exception $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    send_json(['error' => 'No se pudo guardar el proyecto.'], 500);
}

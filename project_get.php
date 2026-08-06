<?php
/**
 * project_get.php (v20) — Devuelve UN proyecto tal y como está AHORA en el servidor.
 *
 * Lo usa el frontend al resolver un conflicto de guardado (409): descarga el estado
 * fresco del proyecto para poder COMBINAR los cambios del editor con los del otro
 * usuario, en vez de pisar el proyecto entero. Es deliberadamente ligero: un solo
 * proyecto, SIN el historial de instantáneas (que es lo pesado).
 *
 * GET ?id=<projectId>  ->  { ok: true, project: {...misma forma que en state.php, sin history...} }
 */
require_once __DIR__ . '/auth.php';
apply_cors();
auth_session_start();

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    send_json(['error' => 'Método no permitido.'], 405);
}

$me = require_login();
$id = isset($_GET['id']) ? trim((string)$_GET['id']) : '';
if ($id === '') send_json(['error' => 'Falta el id del proyecto.'], 400);

$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);

$stmt = $pdo->prepare('SELECT * FROM projects WHERE id = ?');
$stmt->execute([$id]);
$p = $stmt->fetch();
if (!$p) send_json(['error' => 'Proyecto no encontrado.'], 404);

// Equipos, subusos y subresponsables del proyecto
$stmt = $pdo->prepare('SELECT team_id FROM project_teams WHERE project_id = ?');
$stmt->execute([$id]);
$teams = $stmt->fetchAll(PDO::FETCH_COLUMN);

$stmt = $pdo->prepare('SELECT subcategory_id FROM project_subcategories WHERE project_id = ?');
$stmt->execute([$id]);
$subcats = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));

$stmt = $pdo->prepare('SELECT employee_name FROM project_submanagers WHERE project_id = ?');
$stmt->execute([$id]);
$submanagers = $stmt->fetchAll(PDO::FETCH_COLUMN);

// Fases -> responsables y tareas -> asignados
$stmt = $pdo->prepare('SELECT * FROM phases WHERE project_id = ? ORDER BY sort_order');
$stmt->execute([$id]);
$phasesRows = $stmt->fetchAll();
$phaseIds = array_column($phasesRows, 'id');

$phaseManagersMap = [];
$tasksMap = [];
if ($phaseIds) {
    $ph = implode(',', array_fill(0, count($phaseIds), '?'));

    $stmt = $pdo->prepare("SELECT phase_id, employee_name FROM phase_managers WHERE phase_id IN ($ph)");
    $stmt->execute($phaseIds);
    foreach ($stmt->fetchAll() as $row) $phaseManagersMap[$row['phase_id']][] = $row['employee_name'];

    $stmt = $pdo->prepare("SELECT * FROM tasks WHERE phase_id IN ($ph) ORDER BY phase_id, sort_order");
    $stmt->execute($phaseIds);
    $tasksRows = $stmt->fetchAll();
    $taskIds = array_column($tasksRows, 'id');

    $taskAssigneesMap = [];
    if ($taskIds) {
        $th = implode(',', array_fill(0, count($taskIds), '?'));
        $stmt = $pdo->prepare("SELECT task_id, employee_name FROM task_assignees WHERE task_id IN ($th)");
        $stmt->execute($taskIds);
        foreach ($stmt->fetchAll() as $row) $taskAssigneesMap[$row['task_id']][] = $row['employee_name'];
    }

    foreach ($tasksRows as $t) {
        $tasksMap[$t['phase_id']][] = [
            'id' => $t['id'], 'name' => $t['name'],
            'assignees' => $taskAssigneesMap[$t['id']] ?? [],
            'startDate' => $t['start_date'] ?? '', 'deadline' => $t['deadline'] ?? '',
            'durationDays' => $t['duration_days'] !== null ? (int)$t['duration_days'] : null,
            'deliveredAt' => $t['delivered_at'] ?? '', 'comment' => $t['comment'] ?? '',
            'status' => ['finished' => b($t['finished']), 'reviewed' => b($t['reviewed']), 'delivered' => b($t['delivered'])],
            'tickAudit' => [
                'finishedBy' => $t['finished_by'] ?? null, 'finishedAt' => $t['finished_marked_at'] ?? null,
                'reviewedBy' => $t['reviewed_by'] ?? null, 'reviewedAt' => $t['reviewed_marked_at'] ?? null,
                'deliveredBy' => $t['delivered_by'] ?? null, 'deliveredAt' => $t['delivered_marked_at'] ?? null,
            ],
            '_version' => (int)$t['version'],
        ];
    }
}

$phases = [];
foreach ($phasesRows as $phRow) {
    $phases[] = [
        'id' => $phRow['id'], 'name' => $phRow['name'],
        'startDate' => $phRow['start_date'] ?? '', 'deadline' => $phRow['deadline'] ?? '',
        'durationDays' => $phRow['duration_days'] !== null ? (int)$phRow['duration_days'] : null,
        'managers' => $phaseManagersMap[$phRow['id']] ?? [],
        'tasks' => $tasksMap[$phRow['id']] ?? [],
    ];
}

// Entregables
$stmt = $pdo->prepare('SELECT * FROM deliverables WHERE project_id = ? ORDER BY id');
$stmt->execute([$id]);
$deliverables = [];
foreach ($stmt->fetchAll() as $d) {
    $deliverables[] = [
        'id' => $d['id'], 'name' => $d['name'],
        'startDate' => $d['start_date'] ?? '', 'deadline' => $d['deadline'] ?? '',
        'status' => ['finished' => b($d['finished']), 'reviewed' => b($d['reviewed']), 'delivered' => b($d['delivered'])],
    ];
}

send_json([
    'ok' => true,
    'project' => [
        'id' => $p['id'], 'name' => $p['name'], 'photo' => $p['photo'] ?? '',
        'category' => $p['category_id'] !== null ? (int)$p['category_id'] : null,
        'categoryTouched' => b($p['category_touched']),
        'subcategories' => $subcats,
        'promoter' => $p['promoter'] ?? '',
        'folder' => $p['folder_id'], 'currentPhase' => $p['current_phase'] ?? '',
        'manager' => $p['manager_name'] ?? '', 'subManagers' => $submanagers,
        'teams' => $teams,
        'critical' => b($p['critical']), 'comment' => $p['comment'] ?? '', 'dormant' => b($p['dormant']),
        'startDate' => $p['start_date'] ?? '', 'endDate' => $p['end_date'] ?? '',
        'phases' => $phases, 'deliverables' => $deliverables,
        'createdAt' => $p['created_at'] ?? '',
        '_version' => (int)$p['version'],
    ],
]);

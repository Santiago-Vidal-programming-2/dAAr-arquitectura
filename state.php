<?php
require_once __DIR__ . '/auth.php';   // <-- antes era cors.php; auth.php ya lo incluye
apply_cors();
auth_session_start();

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    send_json(['error' => 'Método no permitido.'], 405);
}

// Toda lectura del estado requiere sesión iniciada.
$me = require_login();
$isAdminViewer = in_array($me['role'], ['admin', 'superadmin'], true);

$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);

// ---- ajustes generales ----
$settings = $pdo->query('SELECT * FROM app_settings WHERE id = 1')->fetch();
if (!$settings) $settings = [];

// ---- catálogos sencillos ----
$roles = $pdo->query('SELECT id, name, is_manager_role FROM roles ORDER BY sort_order, name')->fetchAll();
$roles = array_map(fn($r) => ['id' => $r['id'], 'name' => $r['name'], 'isManagerRole' => b($r['is_manager_role'])], $roles);

$categories = $pdo->query('SELECT id, name, color, letter_code FROM categories ORDER BY sort_order, id')->fetchAll();
$categories = array_map(fn($c) => ['id' => (int)$c['id'], 'name' => $c['name'], 'color' => $c['color'], 'letterCode' => $c['letter_code'] ?? ''], $categories);

$subcategories = $pdo->query('SELECT id, category_id, name, letter_code, sort_order FROM subcategories ORDER BY category_id, sort_order, name')->fetchAll();
$subcategories = array_map(fn($s) => ['id' => (int)$s['id'], 'categoryId' => (int)$s['category_id'], 'name' => $s['name'], 'letterCode' => $s['letter_code'] ?? ''], $subcategories);

$teams = $pdo->query('SELECT id, name FROM teams ORDER BY sort_order, name')->fetchAll();
$teamsOut = array_map(fn($t) => ['id' => $t['id'], 'name' => $t['name']], $teams);

$folders = $pdo->query('SELECT id, name, is_permanent FROM library_folders ORDER BY sort_order')->fetchAll();
$foldersOut = array_map(fn($f) => ['id' => $f['id'], 'name' => $f['name'], 'permanent' => b($f['is_permanent'])], $folders);

// ---- empleados + sus equipos ----
// user, mail, teléfono y correo alternativo solo se envían a administradores; el
// hash de contraseña NUNCA se envía. El flag "externo" sí es visible para todos.
// is_active distingue a los empleados dados de baja (is_active = 0): se conservan
// sus datos pero no aparecen en la lista activa (employees); van en employeesInactive.
// can_view_change_log llega con la migración v12; si aún no se ha ejecutado, se repite la consulta
// sin esa columna para que la app siga funcionando (el permiso simplemente no existirá todavía).
$empColsBase = $isAdminViewer ? 'name, `user`, mail, phone, alt_mail, role_id, is_admin, is_external, is_active'
                              : 'name, role_id, is_admin, is_external, is_active';
try {
    $employeesRows = $pdo->query("SELECT $empColsBase, can_view_change_log FROM employees ORDER BY name")->fetchAll();
} catch (Exception $e) {
    $employeesRows = $pdo->query("SELECT $empColsBase FROM employees ORDER BY name")->fetchAll();
}
$employeeTeamsRows = $pdo->query('SELECT employee_name, team_id FROM employee_teams')->fetchAll();
$employeeTeamsMap = [];
foreach ($employeeTeamsRows as $row) {
    $employeeTeamsMap[$row['employee_name']][] = $row['team_id'];
}

$employees = [];
$employeesInactive = [];
$employeeRoles = new stdClass();
$employeeAdmins = new stdClass();
$employeeExternal = new stdClass();
$employeeTeamsOut = new stdClass();
$employeeUsers = new stdClass();   // solo se rellena para admins
$employeeMails = new stdClass();   // solo se rellena para admins
$employeePhones = new stdClass();  // solo se rellena para admins
$employeeAltMails = new stdClass();// solo se rellena para admins
$employeeChangeLogAccess = new stdClass();  // quién puede ver el historial de modificaciones (v12)
foreach ($employeesRows as $e) {
    // Empleado dado de baja: se guarda aparte, con sus datos, para la carpeta colapsable.
    if (array_key_exists('is_active', $e) && !$e['is_active']) {
        $obj = [
            'name' => $e['name'],
            'role' => $e['role_id'] ?: null,
            'isAdmin' => !empty($e['is_admin']),
            'isExternal' => !empty($e['is_external']),
            'teams' => $employeeTeamsMap[$e['name']] ?? [],
        ];
        if ($isAdminViewer) {
            $obj['user'] = $e['user'] ?? '';
            $obj['mail'] = $e['mail'] ?? '';
            $obj['phone'] = $e['phone'] ?? '';
            $obj['altMail'] = $e['alt_mail'] ?? '';
        }
        $employeesInactive[] = $obj;
        continue;
    }

    $employees[] = $e['name'];
    if ($e['role_id']) $employeeRoles->{$e['name']} = $e['role_id'];
    if ($e['is_admin']) $employeeAdmins->{$e['name']} = true;
    if (!empty($e['is_external'])) $employeeExternal->{$e['name']} = true;
    if (!empty($e['can_view_change_log'])) $employeeChangeLogAccess->{$e['name']} = true;
    if (!empty($employeeTeamsMap[$e['name']])) $employeeTeamsOut->{$e['name']} = $employeeTeamsMap[$e['name']];
    if ($isAdminViewer) {
        if (!empty($e['user'])) $employeeUsers->{$e['name']} = $e['user'];
        if (!empty($e['mail'])) $employeeMails->{$e['name']} = $e['mail'];
        if (!empty($e['phone'])) $employeePhones->{$e['name']} = $e['phone'];
        if (!empty($e['alt_mail'])) $employeeAltMails->{$e['name']} = $e['alt_mail'];
    }
}

// ---- proyectos y todo lo que cuelga de ellos ----
$projectsRows = $pdo->query('SELECT * FROM projects ORDER BY folder_id, sort_order, created_at')->fetchAll();
$projectIds = array_column($projectsRows, 'id');

$projectTeamsMap = [];
$projectSubcatsMap = [];
$projectSubmanagersMap = [];
$phasesMap = [];
$deliverablesMap = [];
$historyMap = [];
$phaseManagersMap = [];
$tasksMap = [];
$taskAssigneesMap = [];
$libraryOrder = [];

if ($projectIds) {
    $placeholders = implode(',', array_fill(0, count($projectIds), '?'));

    $stmt = $pdo->prepare("SELECT project_id, team_id FROM project_teams WHERE project_id IN ($placeholders)");
    $stmt->execute($projectIds);
    foreach ($stmt->fetchAll() as $row) $projectTeamsMap[$row['project_id']][] = $row['team_id'];

    $stmt = $pdo->prepare("SELECT project_id, subcategory_id FROM project_subcategories WHERE project_id IN ($placeholders)");
    $stmt->execute($projectIds);
    foreach ($stmt->fetchAll() as $row) $projectSubcatsMap[$row['project_id']][] = (int)$row['subcategory_id'];

    $stmt = $pdo->prepare("SELECT project_id, employee_name FROM project_submanagers WHERE project_id IN ($placeholders)");
    $stmt->execute($projectIds);
    foreach ($stmt->fetchAll() as $row) $projectSubmanagersMap[$row['project_id']][] = $row['employee_name'];

    $stmt = $pdo->prepare("SELECT * FROM phases WHERE project_id IN ($placeholders) ORDER BY project_id, sort_order");
    $stmt->execute($projectIds);
    $phasesRows = $stmt->fetchAll();
    $phaseIds = array_column($phasesRows, 'id');

    $stmt = $pdo->prepare("SELECT * FROM deliverables WHERE project_id IN ($placeholders) ORDER BY project_id");
    $stmt->execute($projectIds);
    foreach ($stmt->fetchAll() as $d) {
        $deliverablesMap[$d['project_id']][] = [
            'id' => $d['id'], 'name' => $d['name'],
            'startDate' => $d['start_date'] ?? '', 'deadline' => $d['deadline'] ?? '',
            'status' => ['finished' => b($d['finished']), 'reviewed' => b($d['reviewed']), 'delivered' => b($d['delivered'])],
        ];
    }

    $stmt = $pdo->prepare("SELECT * FROM project_history WHERE project_id IN ($placeholders) ORDER BY project_id, id");
    $stmt->execute($projectIds);
    foreach ($stmt->fetchAll() as $h) {
        $snap = json_decode($h['snapshot_json'], true);
        if ($snap !== null) $historyMap[$h['project_id']][] = $snap;
    }

    if ($phaseIds) {
        $ph = implode(',', array_fill(0, count($phaseIds), '?'));

        $stmt = $pdo->prepare("SELECT phase_id, employee_name FROM phase_managers WHERE phase_id IN ($ph)");
        $stmt->execute($phaseIds);
        foreach ($stmt->fetchAll() as $row) $phaseManagersMap[$row['phase_id']][] = $row['employee_name'];

        $stmt = $pdo->prepare("SELECT * FROM tasks WHERE phase_id IN ($ph) ORDER BY phase_id, sort_order");
        $stmt->execute($phaseIds);
        $tasksRows = $stmt->fetchAll();
        $taskIds = array_column($tasksRows, 'id');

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
                // Auditoría de los tres ticks (v11): quién y cuándo (fecha+hora) marcó cada uno.
                'tickAudit' => [
                    'finishedBy' => $t['finished_by'] ?? null, 'finishedAt' => $t['finished_marked_at'] ?? null,
                    'reviewedBy' => $t['reviewed_by'] ?? null, 'reviewedAt' => $t['reviewed_marked_at'] ?? null,
                    'deliveredBy' => $t['delivered_by'] ?? null, 'deliveredAt' => $t['delivered_marked_at'] ?? null,
                ],
                '_version' => (int)$t['version'],
            ];
        }
    }

    foreach ($phasesRows as $p) {
        $phasesMap[$p['project_id']][] = [
            'id' => $p['id'], 'name' => $p['name'],
            'startDate' => $p['start_date'] ?? '', 'deadline' => $p['deadline'] ?? '',
            'durationDays' => $p['duration_days'] !== null ? (int)$p['duration_days'] : null,
            'managers' => $phaseManagersMap[$p['id']] ?? [],
            'tasks' => $tasksMap[$p['id']] ?? [],
        ];
    }
}

$projects = [];
foreach ($projectsRows as $p) {
    if ($p['folder_id']) $libraryOrder[$p['folder_id']][] = $p['id'];
    $projects[] = [
        'id' => $p['id'], 'name' => $p['name'], 'photo' => $p['photo'] ?? '',
        'category' => $p['category_id'] !== null ? (int)$p['category_id'] : null,
        'categoryTouched' => b($p['category_touched']),
        'subcategories' => $projectSubcatsMap[$p['id']] ?? [],
        'promoter' => $p['promoter'] ?? '',
        'folder' => $p['folder_id'], 'currentPhase' => $p['current_phase'] ?? '',
        'manager' => $p['manager_name'] ?? '', 'subManagers' => $projectSubmanagersMap[$p['id']] ?? [],
        'teams' => $projectTeamsMap[$p['id']] ?? [],
        'critical' => b($p['critical']), 'comment' => $p['comment'] ?? '', 'dormant' => b($p['dormant']),
        'startDate' => $p['start_date'] ?? '', 'endDate' => $p['end_date'] ?? '',
        'phases' => $phasesMap[$p['id']] ?? [], 'deliverables' => $deliverablesMap[$p['id']] ?? [],
        'createdAt' => $p['created_at'] ?? '', 'history' => $historyMap[$p['id']] ?? [],
        '_version' => (int)$p['version'],
    ];
}

// ---- plantillas por categoría ----
$templatesRows = $pdo->query('SELECT category_id, phases_json FROM category_templates')->fetchAll();
$templateHistoryRows = $pdo->query('SELECT category_id, phases_json, saved_at FROM category_template_history ORDER BY category_id, id')->fetchAll();
$templateHistoryMap = [];
foreach ($templateHistoryRows as $h) {
    $templateHistoryMap[$h['category_id']][] = ['phases' => json_decode($h['phases_json'], true) ?? [], 'savedAt' => $h['saved_at']];
}
$categoryTemplates = new stdClass();
foreach ($templatesRows as $t) {
    $categoryTemplates->{$t['category_id']} = [
        'phases' => json_decode($t['phases_json'], true) ?? [],
        'history' => $templateHistoryMap[$t['category_id']] ?? [],
    ];
}

// ---- apariencia: tema de colores y umbrales de urgencia ----
$colorTheme = $settings['color_theme'] ?? null;

// ---- preferencias de interfaz del usuario con sesión (se recuerdan entre sesiones) ----
$userPrefs = new stdClass();
try {
    $stmt = $pdo->prepare('SELECT prefs FROM user_prefs WHERE username = ?');
    $stmt->execute([$me['username']]);
    $rawPrefs = $stmt->fetchColumn();
    if ($rawPrefs) {
        $decodedPrefs = json_decode($rawPrefs, true);
        if (is_array($decodedPrefs)) $userPrefs = (object) $decodedPrefs;
    }
} catch (Exception $e) { /* si la tabla aún no existe, se devuelven prefs vacías */ }

// ---- tablón de notas del Panel de control (v11): solo para administradores ----
$boardNotes = [];
if ($isAdminViewer) {
    try {
        $stmt = $pdo->query('SELECT id, author, content, created_at FROM board_notes ORDER BY created_at ASC, id ASC');
        foreach ($stmt->fetchAll() as $n) {
            $boardNotes[] = [
                'id' => (int)$n['id'], 'author' => $n['author'], 'content' => $n['content'],
                'createdAt' => $n['created_at'],
            ];
        }
    } catch (Exception $e) { /* tabla aún no migrada (v11 pendiente): se devuelve vacío */ }
}

send_json([
    'appName' => $settings['app_name'] ?? 'Estudio · Panel de proyectos',
    'currentUser' => $me,                     // quién ha iniciado sesión y su rol
    'employees' => $employees,
    'employeesInactive' => $employeesInactive, // dados de baja (con datos), para la carpeta colapsable
    'employeeRoles' => $employeeRoles,
    'employeeAdmins' => $employeeAdmins,
    'employeeTeams' => $employeeTeamsOut,
    'employeeUsers' => $employeeUsers,         // solo con datos para admins
    'employeeMails' => $employeeMails,         // solo con datos para admins
    'employeePhones' => $employeePhones,       // solo con datos para admins
    'employeeAltMails' => $employeeAltMails,   // solo con datos para admins
    'employeeExternal' => $employeeExternal,
    'employeeChangeLogAccess' => $employeeChangeLogAccess,  // acceso al historial de modificaciones (v12)
    'roles' => $roles,
    'categories' => $categories,
    'subcategories' => $subcategories,
    'teams' => $teamsOut,
    'libraryFolders' => $foldersOut,
    'libraryOrder' => (object)$libraryOrder,
    'categoryTemplates' => $categoryTemplates,
    'projects' => $projects,
    'tabOrder' => json_decode($settings['tab_order'] ?? 'null') ?? [],
    'tabLabels' => json_decode($settings['tab_labels'] ?? 'null') ?? new stdClass(),
    'matrixModeLabels' => json_decode($settings['matrix_mode_labels'] ?? 'null') ?? new stdClass(),
    'matrixEmployeeOrder' => json_decode($settings['matrix_employee_order'] ?? 'null') ?? [],
    'migrationId' => $settings['migration_id'] ?? null,
    'colorTheme' => $colorTheme ? (json_decode($colorTheme, true) ?? new stdClass()) : new stdClass(),
    'urgencyDays' => [
        'project' => (($settings['urgency_days_project'] ?? null) !== null && ($settings['urgency_days_project'] ?? '') !== '') ? (int)$settings['urgency_days_project'] : null,
        'phase'   => (($settings['urgency_days_phase'] ?? null) !== null && ($settings['urgency_days_phase'] ?? '') !== '') ? (int)$settings['urgency_days_phase'] : null,
        'task'    => (($settings['urgency_days_task'] ?? null) !== null && ($settings['urgency_days_task'] ?? '') !== '') ? (int)$settings['urgency_days_task'] : null,
    ],
    'userPrefs' => $userPrefs,
    'boardNotes' => $boardNotes,
]);

<?php
require_once __DIR__ . '/auth.php';   // <-- antes era cors.php
apply_cors();
auth_session_start();
$me = require_login();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    send_json(['error' => 'Método no permitido.'], 405);
}

$body = read_json_body();
$projectId = $body['projectId'] ?? null;
$taskId = $body['taskId'] ?? null;
$employeeName = isset($body['employeeName']) ? trim((string)$body['employeeName']) : '';

if (!$projectId || !$taskId) {
    send_json(['error' => 'Faltan datos.'], 400);
}

$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);   // identidad para los triggers de auditoría
$pdo->beginTransaction();

try {
    $stmt = $pdo->prepare('SELECT t.id FROM tasks t JOIN phases ph ON ph.id = t.phase_id WHERE t.id = ? AND ph.project_id = ? FOR UPDATE');
    $stmt->execute([$taskId, $projectId]);
    if (!$stmt->fetch()) {
        $pdo->rollBack();
        send_json(['error' => 'Tarea no encontrada en ese proyecto.'], 404);
    }

    $pdo->prepare('DELETE FROM task_assignees WHERE task_id = ?')->execute([$taskId]);
    if ($employeeName !== '') {
        $pdo->prepare('INSERT INTO task_assignees (task_id, employee_name) VALUES (?, ?)')->execute([$taskId, $employeeName]);
    }
    $pdo->prepare('UPDATE tasks SET version = version + 1 WHERE id = ?')->execute([$taskId]);
    $pdo->prepare('UPDATE projects SET version = version + 1 WHERE id = ?')->execute([$projectId]);

    // (v16) Devolvemos la versión que ha quedado en el proyecto, para que el navegador
    // actualice su _version local y el siguiente guardado completo no choque con un 409 falso.
    $vstmt = $pdo->prepare('SELECT version FROM projects WHERE id = ?');
    $vstmt->execute([$projectId]);
    $projectVersion = (int)$vstmt->fetchColumn();

    $pdo->commit();
    send_json([
        'ok' => true,
        'assignees' => $employeeName !== '' ? [$employeeName] : [],
        'projectVersion' => $projectVersion,   // (v16) para sincronizar el _version local
    ]);
} catch (Exception $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    send_json(['error' => 'No se pudo reasignar la tarea.'], 500);
}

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
$stage = $body['stage'] ?? null;

if (!$projectId || !$taskId || !in_array($stage, ['finished', 'reviewed', 'delivered'], true)) {
    send_json(['error' => 'Faltan datos, o "stage" debe ser finished/reviewed/delivered.'], 400);
}

$pdo = get_pdo();
set_db_app_user($pdo, $me['username']);   // identidad para los triggers de auditoría
$pdo->beginTransaction();

try {
    $stmt = $pdo->prepare('SELECT t.* FROM tasks t JOIN phases ph ON ph.id = t.phase_id WHERE t.id = ? AND ph.project_id = ? FOR UPDATE');
    $stmt->execute([$taskId, $projectId]);
    $task = $stmt->fetch();
    if (!$task) {
        $pdo->rollBack();
        send_json(['error' => 'Tarea no encontrada en ese proyecto.'], 404);
    }

    $finished = (bool)$task['finished'];
    $reviewed = (bool)$task['reviewed'];
    $delivered = (bool)$task['delivered'];

    // Auditoría de los TRES ticks: QUIÉN tocó por última vez cada tick y CUÁNDO (fecha+hora).
    // Se guarda en columnas propias de 'tasks' (finished_by/finished_marked_at, etc.), distintas de
    // delivered_at (que es la fecha de entrega editable a mano, un dato de negocio, no de auditoría).
    //
    // IMPORTANTE (v13): se registra CUALQUIER modificación del tick, tanto marcarlo como
    // DESMARCARLO — antes, al desmarcar se ponía a NULL y se perdía el rastro de quién lo había
    // hecho. Si el tick queda marcado, la anotación se lee como "Marcada por X"; si queda
    // desmarcado pero tiene registro, como "Desmarcada por X". Los ticks que se apagan en cascada
    // (al desmarcar uno anterior) también se anotan a nombre de quien provocó la cascada.
    $actor = $me['username'] ?? 'desconocido';
    $now = date('Y-m-d H:i:s');
    $finishedBy = $task['finished_by'];   $finishedAt = $task['finished_marked_at'];
    $reviewedBy = $task['reviewed_by'];   $reviewedAt = $task['reviewed_marked_at'];
    $deliveredBy = $task['delivered_by']; $deliveredMarkedAt = $task['delivered_marked_at'];

    if ($stage === 'finished') {
        $finished = !$finished;
        $finishedBy = $actor; $finishedAt = $now;
        if (!$finished) {
            // Arrastra los dos siguientes: también quedan modificados por esta misma persona.
            if ($reviewed)  { $reviewedBy = $actor;  $reviewedAt = $now; }
            if ($delivered) { $deliveredBy = $actor; $deliveredMarkedAt = $now; }
            $reviewed = false; $delivered = false;
        }
    } elseif ($stage === 'reviewed' && $finished) {
        $reviewed = !$reviewed;
        $reviewedBy = $actor; $reviewedAt = $now;
        if (!$reviewed) {
            if ($delivered) { $deliveredBy = $actor; $deliveredMarkedAt = $now; }
            $delivered = false;
        }
    } elseif ($stage === 'delivered' && $reviewed) {
        $delivered = !$delivered;
        $deliveredBy = $actor; $deliveredMarkedAt = $now;
    }

    $deliveredAt = $delivered ? ($task['delivered_at'] ?: date('Y-m-d')) : null;

    $pdo->prepare(
        'UPDATE tasks
            SET finished=?, reviewed=?, delivered=?, delivered_at=?,
                finished_by=?, finished_marked_at=?,
                reviewed_by=?, reviewed_marked_at=?,
                delivered_by=?, delivered_marked_at=?,
                version = version + 1
          WHERE id = ?'
    )->execute([
        $finished ? 1 : 0, $reviewed ? 1 : 0, $delivered ? 1 : 0, $deliveredAt,
        $finishedBy, $finishedAt, $reviewedBy, $reviewedAt, $deliveredBy, $deliveredMarkedAt,
        $taskId,
    ]);

    $pdo->prepare('UPDATE projects SET version = version + 1 WHERE id = ?')->execute([$projectId]);

    // (v16) Leemos la versión que ha quedado en el proyecto para devolvérsela al navegador.
    // Sin esto, el _version local del frontend se quedaba atrasado tras cada tick y el siguiente
    // guardado completo del proyecto chocaba con un 409 "falso" hasta recargar la página.
    $vstmt = $pdo->prepare('SELECT version FROM projects WHERE id = ?');
    $vstmt->execute([$projectId]);
    $projectVersion = (int)$vstmt->fetchColumn();

    $pdo->commit();
    send_json([
        'ok' => true,
        'status' => ['finished' => $finished, 'reviewed' => $reviewed, 'delivered' => $delivered],
        'deliveredAt' => $deliveredAt ?? '',
        'tickAudit' => [
            'finishedBy' => $finishedBy, 'finishedAt' => $finishedAt,
            'reviewedBy' => $reviewedBy, 'reviewedAt' => $reviewedAt,
            'deliveredBy' => $deliveredBy, 'deliveredAt' => $deliveredMarkedAt,
        ],
        'projectVersion' => $projectVersion,   // (v16) para sincronizar el _version local
    ]);
} catch (Exception $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    send_json(['error' => 'No se pudo actualizar el estado de la tarea.'], 500);
}

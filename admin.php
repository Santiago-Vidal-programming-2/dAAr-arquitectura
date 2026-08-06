<?php
require_once __DIR__ . '/auth.php';   // <-- antes era cors.php; auth.php ya lo incluye
apply_cors();
auth_session_start();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    send_json(['error' => 'Método no permitido.'], 405);
}

const NEW_CATEGORY_COLOR_PALETTE = ['#4C8577', '#B0587D', '#5B7FA6', '#A6785B', '#7A6FB0', '#5B9E8F', '#B0925B'];

$body = read_json_body();
$action = $body['action'] ?? null;
if (!$action) send_json(['error' => 'Falta "action".'], 400);

// -------- Control de acceso --------
// Todas las acciones requieren sesión. Las que tocan estructura de la
// organización (empleados, roles, equipos, categorías, carpetas) quedan
// reservadas a administradores y al administrador global.
$me = require_login();

$ADMIN_ONLY = [
    'employee_add', 'employee_remove', 'employee_rename', 'employee_set_role',
    'employee_set_admin', 'employee_team_assign', 'employee_set_credentials',
    'employee_deactivate', 'employee_reactivate',
    'role_add', 'role_rename', 'role_delete',
    'team_add', 'team_remove',
    'category_add', 'category_remove', 'category_template_save', 'category_set_color',
    'category_set_letter',
    'subcategory_add', 'subcategory_rename', 'subcategory_set_letter', 'subcategory_delete',
    'library_folder_add', 'library_folder_rename', 'library_folder_remove',
    'board_note_add', 'board_note_remove',
];
if (in_array($action, $ADMIN_ONLY, true)) {
    require_admin();
}

// (v20) Renombrar carpetas de la Librería queda reservado al ADMINISTRADOR GLOBAL:
// los administradores normales dejan de poder hacerlo (el frontend también les
// oculta el doble clic, pero la autorización real es esta).
if ($action === 'library_folder_rename') {
    require_super();
}

$pdo = get_pdo();
// Identidad para los triggers de auditoría (columna "user" de la tabla logs).
set_db_app_user($pdo, $me['username']);

function next_sort_order(PDO $pdo, string $table): int {
    $n = $pdo->query("SELECT COALESCE(MAX(sort_order), -1) + 1 FROM $table")->fetchColumn();
    return (int)$n;
}

/** Correo al que enviar el 2FA del administrador que está actuando. */
function acting_admin_2fa_email(PDO $pdo, array $me): ?string {
    if (($me['role'] ?? '') === 'superadmin') {
        $e = $pdo->query('SELECT twofa_email FROM app_admin WHERE id=1')->fetchColumn();
        return $e ?: null;
    }
    $st = $pdo->prepare('SELECT mail FROM employees WHERE name = ?');
    $st->execute([$me['username']]);
    $m = $st->fetchColumn();
    return $m ?: null;
}

try {
    switch ($action) {

        // ---------------- Empleados ----------------
        case 'employee_add': {
            $name = trim($body['name'] ?? '');
            if ($name === '') send_json(['error' => 'Falta el nombre.'], 400);

            $isExternal = !empty($body['isExternal']) ? 1 : 0;
            $user     = trim((string)($body['user'] ?? ''));
            $mail     = trim((string)($body['mail'] ?? ''));
            $phone    = trim((string)($body['phone'] ?? ''));
            $altMail  = trim((string)($body['altMail'] ?? ''));
            $password = (string)($body['password'] ?? '');
            $isAdmin  = (!$isExternal && !empty($body['isAdmin'])) ? 1 : 0;

            if ($altMail !== '' && !filter_var($altMail, FILTER_VALIDATE_EMAIL)) {
                send_json(['error' => 'El correo alternativo no es válido.'], 400);
            }

            $hash = null;
            if ($isExternal) {
                // Colaborador externo: SIN usuario/contraseña ni correo de empresa (no accede a la app).
                $user = ''; $password = ''; $mail = '';
            } elseif ($user !== '' || $password !== '') {
                if ($user === '' || $password === '') {
                    send_json(['error' => 'Para dar de alta credenciales hacen falta usuario y contraseña.'], 400);
                }
                if ($mail !== '' && !filter_var($mail, FILTER_VALIDATE_EMAIL)) {
                    send_json(['error' => 'El correo del empleado no es válido.'], 400);
                }
                if (!password_policy_ok($password)) {
                    send_json(['error' => password_policy_message()], 400);
                }
                $ex = $pdo->prepare('SELECT 1 FROM employees WHERE `user` = ?');
                $ex->execute([$user]);
                if ($ex->fetch()) send_json(['error' => 'Ya existe un empleado con ese usuario.'], 409);
                $hash = password_hash($password, PASSWORD_DEFAULT);
            }

            $pdo->prepare('INSERT INTO employees (name, `user`, mail, phone, alt_mail, password_hash, role_id, is_admin, is_external) VALUES (?,?,?,?,?,?,?,?,?)')
                ->execute([$name, $user ?: null, $mail ?: null, $phone ?: null, $altMail ?: null, $hash, $body['roleId'] ?? null, $isAdmin, $isExternal]);
            send_json(['ok' => true]);
        }

        // Cambia usuario / correo / teléfono / externo / contraseña de un empleado (solo admins).
        // La CONTRASEÑA exige un código 2FA que llega al correo del administrador que hace el cambio,
        // y no puede coincidir con la contraseña anterior. EXCEPCIÓN (v11): el administrador GLOBAL
        // (superadmin) se salta el 2FA al cambiar la contraseña de un empleado; se aplica al momento.
        case 'employee_set_credentials': {
            $name = trim((string)($body['name'] ?? ''));
            if ($name === '') send_json(['error' => 'Falta el empleado.'], 400);

            // --- Campos NO sensibles (se aplican directamente) ---
            $fields = []; $vals = [];
            if (array_key_exists('user', $body)) {
                $user = trim((string)$body['user']);
                if ($user !== '') {
                    $ex = $pdo->prepare('SELECT 1 FROM employees WHERE `user` = ? AND name <> ?');
                    $ex->execute([$user, $name]);
                    if ($ex->fetch()) send_json(['error' => 'Ese usuario ya está en uso.'], 409);
                }
                $fields[] = '`user` = ?'; $vals[] = $user ?: null;
            }
            if (array_key_exists('mail', $body)) {
                $mail = trim((string)$body['mail']);
                if ($mail !== '' && !filter_var($mail, FILTER_VALIDATE_EMAIL)) send_json(['error' => 'El correo no es válido.'], 400);
                $fields[] = 'mail = ?'; $vals[] = $mail ?: null;
            }
            if (array_key_exists('phone', $body)) {
                $fields[] = 'phone = ?'; $vals[] = trim((string)$body['phone']) ?: null;
            }
            if (array_key_exists('altMail', $body)) {
                $altMail = trim((string)$body['altMail']);
                if ($altMail !== '' && !filter_var($altMail, FILTER_VALIDATE_EMAIL)) send_json(['error' => 'El correo alternativo no es válido.'], 400);
                $fields[] = 'alt_mail = ?'; $vals[] = $altMail ?: null;
            }
            if (array_key_exists('isExternal', $body)) {
                $fields[] = 'is_external = ?'; $vals[] = !empty($body['isExternal']) ? 1 : 0;
            }
            // Acceso al historial de modificaciones (v12): SOLO lo concede o lo retira el
            // administrador global. Si lo pide un administrador normal, se ignora sin más (no es
            // un error: el resto de campos del mismo guardado sí se aplican).
            if (array_key_exists('canViewChangeLog', $body) && ($me['role'] ?? '') === 'superadmin') {
                $fields[] = 'can_view_change_log = ?'; $vals[] = !empty($body['canViewChangeLog']) ? 1 : 0;
            }
            if ($fields) {
                $vals2 = $vals; $vals2[] = $name;
                $pdo->prepare('UPDATE employees SET ' . implode(', ', $fields) . ' WHERE name = ?')->execute($vals2);
            }

            // --- Contraseña: política + no reutilización + 2FA al administrador (salvo el global) ---
            if (!empty($body['password'])) {
                $pw = (string)$body['password'];
                if (!password_policy_ok($pw)) send_json(['error' => password_policy_message()], 400);

                $curHash = $pdo->prepare('SELECT password_hash FROM employees WHERE name = ?');
                $curHash->execute([$name]);
                $currentHash = $curHash->fetchColumn() ?: null;
                if (password_is_reused($pw, $currentHash)) {
                    send_json(['error' => 'La nueva contraseña no puede ser igual que la anterior.'], 400);
                }

                // El administrador GLOBAL (superadmin) se salta el 2FA: aplica el cambio al momento.
                if (($me['role'] ?? '') === 'superadmin') {
                    $pdo->prepare('UPDATE employees SET password_hash = ? WHERE name = ?')
                        ->execute([password_hash($pw, PASSWORD_DEFAULT), $name]);
                    send_json(['ok' => true, 'message' => 'Contraseña actualizada.']);
                }

                $adminEmail = acting_admin_2fa_email($pdo, $me);

                // Paso 2: viene el código -> validar y aplicar.
                if (!empty($body['code'])) {
                    $pending = $_SESSION['pending_pwchange'] ?? null;
                    if (!$pending || $pending['name'] !== $name || (time() - (int)$pending['ts']) > 10 * 60) {
                        send_json(['error' => 'La solicitud de cambio ha caducado. Vuelve a intentarlo.'], 401);
                    }
                    $subj = 'pwchange:' . $me['username'];
                    $st = $pdo->prepare("SELECT * FROM auth_tokens WHERE purpose='twofa' AND subject=? AND used=0 ORDER BY id DESC LIMIT 1");
                    $st->execute([$subj]);
                    $tok = $st->fetch();
                    if (!$tok || strtotime($tok['expires']) < time()) send_json(['error' => 'El código ha caducado. Vuelve a intentarlo.'], 401);
                    if ((int)$tok['attempts'] >= 5) { $pdo->prepare('UPDATE auth_tokens SET used=1 WHERE id=?')->execute([$tok['id']]); send_json(['error' => 'Demasiados intentos con el código.'], 429); }
                    if (!hash_equals((string)$tok['code'], trim((string)$body['code']))) {
                        $pdo->prepare('UPDATE auth_tokens SET attempts = attempts + 1 WHERE id=?')->execute([$tok['id']]);
                        send_json(['error' => 'Código incorrecto.'], 401);
                    }
                    $pdo->prepare('UPDATE auth_tokens SET used=1 WHERE id=?')->execute([$tok['id']]);
                    unset($_SESSION['pending_pwchange']);
                    $pdo->prepare('UPDATE employees SET password_hash = ? WHERE name = ?')
                        ->execute([password_hash($pw, PASSWORD_DEFAULT), $name]);
                    send_json(['ok' => true, 'message' => 'Contraseña actualizada.']);
                }

                // Paso 1: enviar el código al correo del administrador.
                if (!$adminEmail) {
                    send_json(['error' => 'No tienes un correo configurado para recibir el código de verificación. Configúralo antes de cambiar contraseñas.'], 400);
                }
                $code = make_2fa_code();
                $pdo->prepare("INSERT INTO auth_tokens (purpose, subject, code, expires) VALUES ('twofa',?,?,?)")
                    ->execute(['pwchange:' . $me['username'], $code, date('Y-m-d H:i:s', time() + 10 * 60)]);
                $_SESSION['pending_pwchange'] = ['name' => $name, 'ts' => time()];
                $html = '<p>Has solicitado cambiar la contraseña del empleado <b>' . h($name) . '</b>.</p>'
                      . '<p>Tu código de verificación es:</p>'
                      . '<p style="font-size:28px;font-weight:bold;letter-spacing:6px">' . h($code) . '</p>'
                      . '<p>Caduca en 10 minutos. Si no has sido tú, ignóralo.</p>';
                send_mail($adminEmail, 'Código para cambiar una contraseña · Estudio dAAr', $html);
                send_json(['step' => 'need_2fa', 'message' => 'Te hemos enviado un código a tu correo (' . $adminEmail . '). Introdúcelo para confirmar el cambio de contraseña.']);
            }

            if (!$fields) send_json(['error' => 'No hay nada que actualizar.'], 400);
            send_json(['ok' => true]);
        }

        // Dar de baja: el empleado deja de estar activo pero se conservan sus datos.
        case 'employee_deactivate': {
            $name = trim((string)($body['name'] ?? ''));
            if ($name === '') send_json(['error' => 'Falta el empleado.'], 400);
            $pdo->prepare('UPDATE employees SET is_active = 0 WHERE name = ?')->execute([$name]);
            send_json(['ok' => true]);
        }

        // Volver a dar de alta un empleado dado de baja.
        case 'employee_reactivate': {
            $name = trim((string)($body['name'] ?? ''));
            if ($name === '') send_json(['error' => 'Falta el empleado.'], 400);
            $pdo->prepare('UPDATE employees SET is_active = 1 WHERE name = ?')->execute([$name]);
            send_json(['ok' => true]);
        }

        case 'employee_remove': {
            $pdo->prepare('DELETE FROM employees WHERE name = ?')->execute([$body['name'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'employee_rename': {
            $old = $body['oldName'] ?? ''; $new = trim($body['newName'] ?? '');
            if ($new === '' || $old === $new) send_json(['error' => 'Nombre no válido.'], 400);
            $exists = $pdo->prepare('SELECT 1 FROM employees WHERE name = ?');
            $exists->execute([$new]);
            if ($exists->fetch()) send_json(['error' => 'Ya existe un empleado con ese nombre.'], 409);

            $pdo->beginTransaction();
            $pdo->prepare('UPDATE phase_managers SET employee_name = ? WHERE employee_name = ?')->execute([$new, $old]);
            $pdo->prepare('UPDATE task_assignees SET employee_name = ? WHERE employee_name = ?')->execute([$new, $old]);
            $pdo->prepare('UPDATE employee_teams SET employee_name = ? WHERE employee_name = ?')->execute([$new, $old]);
            $pdo->prepare('UPDATE projects SET manager_name = ? WHERE manager_name = ?')->execute([$new, $old]);
            $pdo->prepare('UPDATE employees SET name = ? WHERE name = ?')->execute([$new, $old]);
            $pdo->commit();
            send_json(['ok' => true]);
        }

        case 'employee_set_role': {
            $pdo->prepare('UPDATE employees SET role_id = ? WHERE name = ?')
                ->execute([$body['roleId'] ?? null, $body['name'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'employee_set_admin': {
            $isAdmin = !empty($body['isAdmin']) ? 1 : 0;
            // Si deja de ser administrador, pierde también el acceso al historial de
            // modificaciones (v12): ese permiso solo tiene sentido sobre un administrador.
            if ($isAdmin) {
                $pdo->prepare('UPDATE employees SET is_admin = 1 WHERE name = ?')->execute([$body['name'] ?? '']);
            } else {
                $pdo->prepare('UPDATE employees SET is_admin = 0, can_view_change_log = 0 WHERE name = ?')->execute([$body['name'] ?? '']);
            }
            send_json(['ok' => true]);
        }

        case 'employee_team_assign': {
            $employee = $body['employee'] ?? '';
            $teamId = $body['teamId'] ?? null;
            $add = !empty($body['add']);
            if ($employee === '') send_json(['error' => 'Falta el empleado.'], 400);

            if ($teamId === null) {
                $pdo->prepare('DELETE FROM employee_teams WHERE employee_name = ?')->execute([$employee]);
            } elseif ($add) {
                $pdo->prepare('INSERT IGNORE INTO employee_teams (employee_name, team_id) VALUES (?, ?)')->execute([$employee, $teamId]);
            } else {
                $pdo->prepare('DELETE FROM employee_teams WHERE employee_name = ? AND team_id = ?')->execute([$employee, $teamId]);
            }
            send_json(['ok' => true]);
        }

        // ---------------- Roles ----------------
        case 'role_add': {
            $id = 'role_' . bin2hex(random_bytes(6));
            $pdo->prepare('INSERT INTO roles (id, name, is_manager_role, sort_order) VALUES (?,?,?,?)')
                ->execute([$id, $body['name'] ?? '', !empty($body['isManagerRole']) ? 1 : 0, next_sort_order($pdo, 'roles')]);
            send_json(['ok' => true, 'id' => $id]);
        }

        case 'role_rename': {
            $pdo->prepare('UPDATE roles SET name = ?, is_manager_role = ? WHERE id = ?')
                ->execute([$body['name'] ?? '', !empty($body['isManagerRole']) ? 1 : 0, $body['id'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'role_delete': {
            $roleId = $body['id'] ?? '';
            $pdo->beginTransaction();
            $fallback = $pdo->prepare('SELECT id FROM roles WHERE id != ? ORDER BY sort_order LIMIT 1');
            $fallback->execute([$roleId]);
            $fallbackId = $fallback->fetchColumn() ?: null;
            $pdo->prepare('UPDATE employees SET role_id = ? WHERE role_id = ?')->execute([$fallbackId, $roleId]);
            $pdo->prepare('DELETE FROM roles WHERE id = ?')->execute([$roleId]);
            $pdo->commit();
            send_json(['ok' => true]);
        }

        // ---------------- Equipos ----------------
        case 'team_add': {
            $id = 'team_' . bin2hex(random_bytes(6));
            $pdo->prepare('INSERT INTO teams (id, name, sort_order) VALUES (?,?,?)')
                ->execute([$id, $body['name'] ?? '', next_sort_order($pdo, 'teams')]);
            send_json(['ok' => true, 'id' => $id]);
        }

        case 'team_remove': {
            $pdo->prepare('DELETE FROM teams WHERE id = ?')->execute([$body['id'] ?? '']);
            send_json(['ok' => true]);
        }

        // ---------------- Categorías ----------------
        case 'category_add': {
            $pdo->beginTransaction();
            $maxId = (int)$pdo->query('SELECT COALESCE(MAX(id), 0) FROM categories')->fetchColumn();
            $newId = $maxId + 1;
            $color = NEW_CATEGORY_COLOR_PALETTE[($newId - 6) % count(NEW_CATEGORY_COLOR_PALETTE)] ?? '#4C8577';
            $pdo->prepare('INSERT INTO categories (id, name, color, sort_order) VALUES (?,?,?,?)')
                ->execute([$newId, $body['name'] ?? '', $color, next_sort_order($pdo, 'categories')]);
            $pdo->prepare('INSERT INTO category_templates (category_id, phases_json) VALUES (?, ?)')
                ->execute([$newId, '[]']);
            $pdo->commit();
            send_json(['ok' => true, 'id' => $newId, 'color' => $color]);
        }

        case 'category_remove': {
            $categoryId = (int)($body['id'] ?? 0);
            $count = (int)$pdo->query('SELECT COUNT(*) FROM categories')->fetchColumn();
            if ($count <= 1) send_json(['error' => 'Debe quedar al menos una categoría.'], 400);
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE projects SET category_id = NULL, category_touched = 0 WHERE category_id = ?')->execute([$categoryId]);
            $pdo->prepare('DELETE FROM categories WHERE id = ?')->execute([$categoryId]);
            $pdo->commit();
            send_json(['ok' => true]);
        }

        // Cambia el color asociado a una categoría (uso) existente.
        case 'category_set_color': {
            $categoryId = (int)($body['id'] ?? 0);
            $color = trim((string)($body['color'] ?? ''));
            if (!preg_match('/^#[0-9A-Fa-f]{6}$/', $color)) {
                send_json(['error' => 'El color debe ser un código hexadecimal, por ejemplo #4C8577.'], 400);
            }
            $pdo->prepare('UPDATE categories SET color = ? WHERE id = ?')->execute([$color, $categoryId]);
            send_json(['ok' => true]);
        }

        // Letra característica del uso (categoría). Ej.: "Hotelero" -> "H".
        case 'category_set_letter': {
            $categoryId = (int)($body['id'] ?? 0);
            $letter = strtoupper(trim((string)($body['letter'] ?? '')));
            if (mb_strlen($letter) > 4) send_json(['error' => 'La letra del uso es demasiado larga (máximo 4 caracteres).'], 400);
            $pdo->prepare('UPDATE categories SET letter_code = ? WHERE id = ?')->execute([$letter !== '' ? $letter : null, $categoryId]);
            send_json(['ok' => true]);
        }

        // ---------------- Subusos (subcategories) ----------------
        case 'subcategory_add': {
            $categoryId = (int)($body['categoryId'] ?? 0);
            $name = trim((string)($body['name'] ?? ''));
            $letter = strtoupper(trim((string)($body['letter'] ?? '')));
            if ($categoryId <= 0 || $name === '') send_json(['error' => 'Falta el uso o el nombre del subuso.'], 400);
            if (mb_strlen($letter) > 4) send_json(['error' => 'La letra del subuso es demasiado larga (máximo 4 caracteres).'], 400);
            $ord = (int)$pdo->query('SELECT COALESCE(MAX(sort_order), -1) + 1 FROM subcategories')->fetchColumn();
            $pdo->prepare('INSERT INTO subcategories (category_id, name, letter_code, sort_order) VALUES (?,?,?,?)')
                ->execute([$categoryId, $name, $letter !== '' ? $letter : null, $ord]);
            send_json(['ok' => true, 'id' => (int)$pdo->lastInsertId()]);
        }

        case 'subcategory_rename': {
            $id = (int)($body['id'] ?? 0);
            $name = trim((string)($body['name'] ?? ''));
            if ($id <= 0 || $name === '') send_json(['error' => 'Datos del subuso incompletos.'], 400);
            $pdo->prepare('UPDATE subcategories SET name = ? WHERE id = ?')->execute([$name, $id]);
            send_json(['ok' => true]);
        }

        case 'subcategory_set_letter': {
            $id = (int)($body['id'] ?? 0);
            $letter = strtoupper(trim((string)($body['letter'] ?? '')));
            if (mb_strlen($letter) > 4) send_json(['error' => 'La letra del subuso es demasiado larga (máximo 4 caracteres).'], 400);
            $pdo->prepare('UPDATE subcategories SET letter_code = ? WHERE id = ?')->execute([$letter !== '' ? $letter : null, $id]);
            send_json(['ok' => true]);
        }

        case 'subcategory_delete': {
            $id = (int)($body['id'] ?? 0);
            $pdo->beginTransaction();
            $pdo->prepare('UPDATE projects SET subcategory_id = NULL WHERE subcategory_id = ?')->execute([$id]);
            $pdo->prepare('DELETE FROM subcategories WHERE id = ?')->execute([$id]);
            $pdo->commit();
            send_json(['ok' => true]);
        }

        case 'category_template_save': {
            $categoryId = (int)($body['categoryId'] ?? 0);
            $phases = $body['phases'] ?? [];
            $history = $body['history'] ?? [];
            $pdo->beginTransaction();
            $exists = $pdo->prepare('SELECT 1 FROM category_templates WHERE category_id = ?');
            $exists->execute([$categoryId]);
            if ($exists->fetch()) {
                $pdo->prepare('UPDATE category_templates SET phases_json = ? WHERE category_id = ?')
                    ->execute([json_encode($phases, JSON_UNESCAPED_UNICODE), $categoryId]);
            } else {
                $pdo->prepare('INSERT INTO category_templates (category_id, phases_json) VALUES (?, ?)')
                    ->execute([$categoryId, json_encode($phases, JSON_UNESCAPED_UNICODE)]);
            }
            $pdo->prepare('DELETE FROM category_template_history WHERE category_id = ?')->execute([$categoryId]);
            foreach ($history as $h) {
                $pdo->prepare('INSERT INTO category_template_history (category_id, saved_at, phases_json) VALUES (?,?,?)')
                    ->execute([$categoryId, $h['savedAt'] ?? null, json_encode($h['phases'] ?? [], JSON_UNESCAPED_UNICODE)]);
            }
            $pdo->commit();
            send_json(['ok' => true]);
        }

        // ---------------- Carpetas de la Librería ----------------
        case 'library_folder_add': {
            $id = 'folder_' . bin2hex(random_bytes(6));
            $pdo->prepare('INSERT INTO library_folders (id, name, is_permanent, sort_order) VALUES (?,?,0,?)')
                ->execute([$id, $body['name'] ?? '', next_sort_order($pdo, 'library_folders')]);
            send_json(['ok' => true, 'id' => $id]);
        }

        case 'library_folder_rename': {
            $pdo->prepare('UPDATE library_folders SET name = ? WHERE id = ?')
                ->execute([trim($body['name'] ?? ''), $body['id'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'library_folder_remove': {
            $folderId = $body['id'] ?? '';
            $stmt = $pdo->prepare('SELECT is_permanent FROM library_folders WHERE id = ?');
            $stmt->execute([$folderId]);
            $row = $stmt->fetch();
            if (!$row) send_json(['error' => 'Carpeta no encontrada.'], 404);
            if ($row['is_permanent']) send_json(['error' => 'Esta carpeta no se puede eliminar.'], 400);

            $pdo->beginTransaction();
            $pdo->prepare("UPDATE projects SET folder_id = 'active' WHERE folder_id = ?")->execute([$folderId]);
            $pdo->prepare('DELETE FROM library_folders WHERE id = ?')->execute([$folderId]);
            $pdo->commit();
            send_json(['ok' => true]);
        }

        case 'library_folder_reorder': {
            $folder = $body['folder'] ?? '';
            $ids = $body['ids'] ?? [];
            $pdo->beginTransaction();
            $stmt = $pdo->prepare('UPDATE projects SET sort_order = ? WHERE id = ? AND folder_id = ?');
            foreach ($ids as $i => $pid) $stmt->execute([$i, $pid, $folder]);
            $pdo->commit();
            send_json(['ok' => true]);
        }

        // ---------------- Proyectos ----------------
        case 'project_move_folder': {
            $pdo->prepare('UPDATE projects SET folder_id = ? WHERE id = ?')
                ->execute([$body['folder'] ?? null, $body['projectId'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'project_toggle_critical': {
            $pdo->prepare('UPDATE projects SET critical = NOT critical WHERE id = ?')->execute([$body['projectId'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'deliverable_status': {
            $projectId = $body['projectId'] ?? '';
            $deliverableId = $body['deliverableId'] ?? '';
            $stage = $body['stage'] ?? '';
            if (!$projectId || !$deliverableId || !in_array($stage, ['finished', 'reviewed', 'delivered'], true)) {
                send_json(['error' => 'Faltan datos, o "stage" no es válido.'], 400);
            }
            $pdo->beginTransaction();
            $stmt = $pdo->prepare('SELECT * FROM deliverables WHERE id = ? AND project_id = ? FOR UPDATE');
            $stmt->execute([$deliverableId, $projectId]);
            $del = $stmt->fetch();
            if (!$del) { $pdo->rollBack(); send_json(['error' => 'Entregable no encontrado en ese proyecto.'], 404); }

            $finished = (bool)$del['finished']; $reviewed = (bool)$del['reviewed']; $delivered = (bool)$del['delivered'];
            if ($stage === 'finished') { $finished = !$finished; if (!$finished) { $reviewed = false; $delivered = false; } }
            elseif ($stage === 'reviewed' && $finished) { $reviewed = !$reviewed; if (!$reviewed) $delivered = false; }
            elseif ($stage === 'delivered' && $reviewed) { $delivered = !$delivered; }

            $pdo->prepare('UPDATE deliverables SET finished=?, reviewed=?, delivered=? WHERE id=?')
                ->execute([$finished ? 1 : 0, $reviewed ? 1 : 0, $delivered ? 1 : 0, $deliverableId]);
            $pdo->prepare('UPDATE projects SET version = version + 1 WHERE id = ?')->execute([$projectId]);

            // (v16) Devolvemos la versión que ha quedado en el proyecto, para que el navegador
            // actualice su _version local y el siguiente guardado no choque con un 409 falso.
            $vstmt = $pdo->prepare('SELECT version FROM projects WHERE id = ?');
            $vstmt->execute([$projectId]);
            $projectVersion = (int)$vstmt->fetchColumn();

            $pdo->commit();
            send_json([
                'ok' => true,
                'status' => ['finished' => $finished, 'reviewed' => $reviewed, 'delivered' => $delivered],
                'projectVersion' => $projectVersion,   // (v16) para sincronizar el _version local
            ]);
        }

        case 'project_delete': {
            $pdo->prepare("UPDATE projects SET folder_id = 'deleted' WHERE id = ?")->execute([$body['projectId'] ?? '']);
            send_json(['ok' => true]);
        }

        case 'project_empty_deleted': {
            require_admin(); // el vaciado definitivo de la papelera lo reservamos a admins
            $pdo->prepare("DELETE FROM projects WHERE folder_id = 'deleted'")->execute();
            send_json(['ok' => true]);
        }

        // ---------------- Ajustes generales ----------------
        case 'matrix_mode_rename': {
            $stmt = $pdo->prepare('SELECT matrix_mode_labels FROM app_settings WHERE id = 1');
            $stmt->execute();
            $labels = json_decode($stmt->fetchColumn() ?: '{}', true) ?: [];
            $labels[$body['id'] ?? ''] = $body['label'] ?? '';
            $pdo->prepare('UPDATE app_settings SET matrix_mode_labels = ? WHERE id = 1')
                ->execute([json_encode($labels, JSON_UNESCAPED_UNICODE)]);
            send_json(['ok' => true]);
        }

        case 'matrix_employee_reorder': {
            $pdo->prepare('UPDATE app_settings SET matrix_employee_order = ? WHERE id = 1')
                ->execute([json_encode($body['order'] ?? [], JSON_UNESCAPED_UNICODE)]);
            send_json(['ok' => true]);
        }

        // ---------------- Tablón de notas (Panel de control) — v11 ----------------
        // Solo para administradores (y el administrador global). Cualquier admin ve todas las
        // notas; solo quien escribió una nota puede borrarla (ni siquiera otro administrador, ni
        // el administrador global, pueden borrar la nota de otro).
        case 'board_note_add': {
            $content = trim((string)($body['content'] ?? ''));
            if ($content === '') send_json(['error' => 'Escribe el contenido de la nota.'], 400);
            if (mb_strlen($content) > 4000) send_json(['error' => 'La nota es demasiado larga (máximo 4000 caracteres).'], 400);
            $pdo->prepare('INSERT INTO board_notes (author, content, created_at) VALUES (?,?,NOW())')
                ->execute([$me['username'], $content]);
            $id = (int)$pdo->lastInsertId();
            $rowStmt = $pdo->prepare('SELECT created_at FROM board_notes WHERE id = ?');
            $rowStmt->execute([$id]);
            $row = $rowStmt->fetch();
            send_json(['ok' => true, 'note' => ['id' => $id, 'author' => $me['username'], 'content' => $content, 'createdAt' => $row['created_at'] ?? null]]);
        }

        case 'board_note_remove': {
            $id = (int)($body['id'] ?? 0);
            if ($id <= 0) send_json(['error' => 'Falta la nota.'], 400);
            $stmt = $pdo->prepare('SELECT author FROM board_notes WHERE id = ?');
            $stmt->execute([$id]);
            $row = $stmt->fetch();
            if (!$row) send_json(['ok' => true]); // ya no existe: nada que hacer
            if ($row['author'] !== $me['username']) {
                send_json(['error' => 'Solo quien escribió una nota puede eliminarla.'], 403);
            }
            $pdo->prepare('DELETE FROM board_notes WHERE id = ?')->execute([$id]);
            send_json(['ok' => true]);
        }

        default:
            send_json(['error' => "Acción no reconocida: $action"], 400);
    }
} catch (Exception $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    send_json(['error' => 'No se pudo completar la operación.'], 500);
}

<?php
/**
 * me.php — Devuelve la sesión actual (o null). El frontend lo llama al arrancar
 * para saber si sigue autenticado y con qué rol, sin fiarse del estado local.
 */
require_once __DIR__ . '/auth.php';
apply_cors();
auth_session_start();
$u = current_user();
send_json(['user' => $u]);   // null si no hay sesión

<?php
/** logout.php — Cierra la sesión actual. */
require_once __DIR__ . '/auth.php';
apply_cors();
auth_session_start();
auth_destroy();
send_json(['ok' => true]);

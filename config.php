<?php
/**
 * CONFIGURACIÓN — rellena estos valores y renombra este archivo a "config.php".
 *
 * IMPORTANTE:
 *  - No subas nunca "config.php" (ya relleno) a ningún sitio público ni lo compartas.
 *  - Si tu FTP te permite navegar por encima de public_html, mueve este archivo
 *    (ya renombrado y relleno) a una carpeta FUERA de public_html, por ejemplo:
 *        /home/TUUSUARIO/estudio-secure/config.php
 *    y actualiza el require de db.php en consecuencia. Si no puedes salir de
 *    public_html con tu FTP, déjalo dentro de la carpeta api/ — el .htaccess
 *    que se incluye en esta misma carpeta ya bloquea el acceso directo por navegador.
 */
return [
    // Normalmente 'localhost' en hosting compartido de cPanel.
    'db_host' => 'localhost',

    // El nombre completo de tu base de datos, con el prefijo de tu cuenta.
    'db_name' => 'arquite_estudio',

    // El usuario de MySQL que creaste en el Wizard (con el prefijo de tu cuenta también).
    'db_user' => 'arquite_santiago',

    // La contraseña de ese usuario de MySQL.
    'db_pass' => 'MGht];BXtE-Z@ALc',

    // El dominio exacto desde el que se servirá la app (para restringir quién puede
    // llamar a esta API). Sin barra final.
    'allowed_origin' => 'https://appdegestion.arquitecturadaar.com',
];

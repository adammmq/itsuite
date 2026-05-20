<?php
/**
 * Autoloader
 * 
 * Automatically loads classes from the php/classes directory.
 */

// Load Composer autoloader (for PHPMailer and other packages)
if (file_exists(__DIR__ . '/../../vendor/autoload.php')) {
    require_once __DIR__ . '/../../vendor/autoload.php';
}

spl_autoload_register(function ($class) {
    $file = PHP_PATH . '/classes/' . str_replace('\\', '/', $class) . '.php';
    if (file_exists($file)) {
        require_once $file;
    }
});

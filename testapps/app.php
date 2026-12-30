<?php
// Deliberately buggy test app (PHP): built-in PHP sessions. Never deploy.
// Usage: SECRET=... php -d session.save_path=DIR -S 127.0.0.1:PORT app.php
$path = $_SERVER["REQUEST_URI"];
$hits = ini_get("session.save_path") . "/hits";
if ($path === "/hits") { echo @filesize($hits) ?: 0; return; }
file_put_contents($hits, "x", FILE_APPEND);
session_start();
if ($path === "/login") { $_SESSION["user"] = "ali"; echo "welcome"; return; }
if (!isset($_SESSION["user"])) { http_response_code(401); echo "please log in"; return; }
// BUG ON PURPOSE: any logged-in user can read the admin file.
echo $path === "/file?name=admin" ? getenv("SECRET") : "your file";

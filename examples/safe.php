<?php
// Safer pattern: map user choice to a fixed server-side value.
$targets = ['gateway' => '192.0.2.1', 'docs' => '192.0.2.10'];
$key = $_GET['target'] ?? '';
$target = $targets[$key] ?? null;
if ($target === null) {
    http_response_code(400);
    exit('Unknown target');
}
echo htmlspecialchars($target, ENT_QUOTES, 'UTF-8');

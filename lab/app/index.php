<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
$mode = $_GET['mode'] ?? 'help';

if ($mode === 'health') {
    echo json_encode(['status' => 'ok', 'lab' => 'PHP2Shell safe simulator']);
    exit;
}

if ($mode === 'simulate') {
    // These fixed responses model process output; no process is started.
    $operation = $_GET['operation'] ?? '';
    $allowed = [
        'hostname' => 'lab-php-simulator',
        'php-version' => PHP_VERSION,
        'identity' => 'unprivileged-user',
    ];
    if (!array_key_exists($operation, $allowed)) {
        http_response_code(400);
        echo json_encode([
            'error' => 'operation_not_allowed',
            'allowed' => array_keys($allowed),
        ]);
        exit;
    }

    echo json_encode([
        'simulated' => true,
        'operation' => $operation,
        'result' => $allowed[$operation],
    ]);
    exit;
}

echo json_encode([
    'name' => 'PHP2Shell isolated lab',
    'usage' => [
        '/index.php?mode=health',
        '/index.php?mode=simulate&operation=hostname',
    ],
    'notice' => 'Simulation only: arbitrary command execution is deliberately unavailable.',
]);

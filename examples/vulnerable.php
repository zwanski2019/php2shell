<?php
// Intentionally vulnerable training fixture. Never deploy.
$target = $_GET['target'] ?? '';
$result = shell_exec("ping -c 1 " . $target);
echo htmlspecialchars($result, ENT_QUOTES, 'UTF-8');

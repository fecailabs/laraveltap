<?php
$failures = 0;
foreach (glob(__DIR__ . "/*test.php") as $testFile) {
    $exit = 0;
    $output = [];
    exec(PHP_BINARY . " " . escapeshellarg($testFile), $output, $exit);
    echo implode("\n", $output) . "\n";
    if ($exit !== 0) {
        $failures++;
    }
}
exit($failures === 0 ? 0 : 1);

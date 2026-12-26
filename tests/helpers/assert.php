<?php
declare(strict_types=1);

$GLOBALS["ltap_asserts"] = 0;

function t_end(string $suite): void
{
    $n = $GLOBALS["ltap_asserts"];
    echo $suite . ": PASS (" . $n . " assertions)\n";
    exit(0);
}

function t_fail(string $label, string $detail = ""): void
{
    fwrite(STDERR, "FAIL: " . $label . ($detail !== "" ? " [" . $detail . "]" : "") . "\n");
    exit(1);
}

function t_ok(bool $cond, string $label): void
{
    $GLOBALS["ltap_asserts"]++;
    if (!$cond) {
        t_fail($label);
    }
}

function t_same($expected, $actual, string $label): void
{
    $GLOBALS["ltap_asserts"]++;
    if ($expected !== $actual) {
        t_fail($label, "expected " . var_export($expected, true) . " got " . var_export($actual, true));
    }
}

function t_contains(string $needle, string $haystack, string $label): void
{
    $GLOBALS["ltap_asserts"]++;
    if (strpos($haystack, $needle) === false) {
        t_fail($label, "missing " . substr($needle, 0, 80));
    }
}

function t_not_contains(string $needle, string $haystack, string $label): void
{
    $GLOBALS["ltap_asserts"]++;
    if (strpos($haystack, $needle) !== false) {
        t_fail($label, "unexpected " . substr($needle, 0, 80));
    }
}

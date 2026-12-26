<?php
declare(strict_types=1);

require __DIR__ . "/helpers/assert.php";
require __DIR__ . "/../lib/EnvFile.php";
require __DIR__ . "/../lib/Checks.php";
require __DIR__ . "/../lib/Report.php";

$hitResults = [
    ["id" => "env-exposure", "title" => ".env file exposure", "status" => "HIT", "severity" => "HIGH", "detail" => ["variants" => ["/.env"], "matched" => ["APP_KEY"], "keys" => ["APP_KEY", "DB_PASSWORD"], "note" => "key names only"]],
    ["id" => "appkey-leak", "title" => "APP_KEY format validation", "status" => "HIT", "severity" => "INFO", "detail" => ["code" => "KEYFORMAT-INFO", "format" => "base64", "length" => 51, "value" => "[redacted]"]],
    ["id" => "debug-mode", "title" => "Debug stack traces on 404", "status" => "MISS", "severity" => "MEDIUM", "detail" => []],
    ["id" => "telescope", "title" => "Laravel Telescope exposed", "status" => "ERR", "severity" => "HIGH", "detail" => []],
];

$report = Report::build("http://127.0.0.1:8000", $hitResults, "0.1.0", microtime(true) - 5);
t_same("FAIL", $report["verdict"], "high severity hits produce FAIL verdict");
t_same(1, $report["exit"], "high severity hits set exit 1");
t_same(2, $report["summary"]["hits"], "summary counts hits");
t_same(1, $report["summary"]["miss"], "summary counts misses");
t_same(1, $report["summary"]["err"], "summary counts errors");
t_same(1, $report["summary"]["high"], "summary counts high hits");
t_same(1, $report["summary"]["info"], "summary counts info hits");
t_same("http://127.0.0.1:8000", $report["target"], "report carries the target");

$json = Report::renderJson($report);
$decoded = json_decode($json, true);
t_ok(is_array($decoded), "json report decodes");
t_same("FAIL", $decoded["verdict"], "json report keeps verdict");
t_same(1, $decoded["summary"]["high"], "json report keeps summary");
t_same(4, count($decoded["checks"]), "json report keeps all check rows");
t_contains("KEYFORMAT-INFO", $json, "json report keeps evidence codes");
t_not_contains("correct-horse-battery", $json, "json report carries no secret values");

$text = Report::renderText($report, false, false);
t_contains("env-exposure", $text, "text report lists check ids");
t_contains("KEYFORMAT-INFO", $text, "text report shows keyformat code");
t_contains("keys: APP_KEY, DB_PASSWORD", $text, "text report shows parsed key names");
t_contains("verdict: FAIL", $text, "text report shows verdict");
t_contains("2 hit, 1 miss, 1 err", $text, "text report shows summary line");
t_not_contains("correct-horse-battery", $text, "text report carries no secret values");
t_contains("authorised testing only", $text, "text report carries authorisation note");

$quiet = Report::renderText($report, false, true);
t_contains("env-exposure", $quiet, "quiet text keeps hit rows");
t_contains("appkey-leak", $quiet, "quiet text keeps derived hit rows");
t_not_contains("debug-mode", $quiet, "quiet text drops miss rows");
t_contains("telescope", $quiet, "quiet text keeps err rows visible");
t_contains("verdict: FAIL", $quiet, "quiet text keeps verdict");

$clean = Report::build("http://127.0.0.1:8000", [
    ["id" => "env-exposure", "title" => "t", "status" => "MISS", "severity" => "HIGH", "detail" => []],
    ["id" => "debug-mode", "title" => "t", "status" => "MISS", "severity" => "MEDIUM", "detail" => []],
], "0.1.0", microtime(true));
t_same("PASS", $clean["verdict"], "no high hits produce PASS verdict");
t_same(0, $clean["exit"], "clean run exit code is 0");
$cleanText = Report::renderText($clean, false, false);
t_contains("verdict: PASS", $cleanText, "clean text shows PASS verdict");

$registryText = Report::renderRegistry(Checks::registry());
foreach (Checks::knownIds() as $id) {
    t_contains($id, $registryText, "registry text lists " . $id);
}
t_contains("detection only", $registryText, "registry text repeats ignition detection only statement");

$profiles = EnvFile::profiles(["APP_KEY" => "base64:QUFBQUFB", "DB_PASSWORD" => "correct-horse-battery"]);
$envText = Report::renderEnvParse($profiles, "fixture.env");
t_contains("APP_KEY", $envText, "envparse text lists key names");
t_contains("base64", $envText, "envparse text lists format flags");
t_contains("all values redacted", $envText, "envparse text states redaction");
t_not_contains("correct-horse-battery", $envText, "envparse text carries no values");
$envJson = Report::envParseJson("fixture.env", $profiles);
t_same(2, $envJson["count"], "envparse json counts keys");
t_ok(strlen($envJson["note"]) > 0, "envparse json note present");
t_not_contains("correct-horse-battery", (string) json_encode($envJson), "envparse json carries no values");

$colored = Report::renderText($report, true, false);
t_contains("\033[31m", $colored, "color mode wraps rows with ansi codes");
t_not_contains("\033[31m", Report::renderText($report, false, false), "plain mode has no ansi codes");

t_end("reporttest");

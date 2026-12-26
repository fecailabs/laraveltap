<?php
declare(strict_types=1);

require __DIR__ . "/helpers/assert.php";
require __DIR__ . "/helpers/fixtureserver.php";

const LTAP_BIN = __DIR__ . "/../bin/laraveltap";

function ltapRun(array $args): array
{
    $cmd = escapeshellarg(PHP_BINARY) . " " . escapeshellarg(LTAP_BIN);
    foreach ($args as $arg) {
        $cmd .= " " . escapeshellarg($arg);
    }
    $proc = proc_open($cmd, [0 => ["file", "/dev/null", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]], $pipes);
    if (!is_resource($proc)) {
        t_fail("cannot run laraveltap binary");
    }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    return ["out" => (string) $out, "err" => (string) $err, "code" => $code];
}

function ltapFindCheck(array $json, string $id): array
{
    foreach ($json["checks"] ?? [] as $check) {
        if (($check["id"] ?? null) === $id) {
            return $check;
        }
    }
    t_fail("json report is missing check " . $id);
    return [];
}

$srv = ltapStartServer(ltapVulnerableRoutes(), '<body>Whoops, looks like something went wrong. vendor/laravel/framework</body>', 404);
$clean = ltapStartServer(ltapCleanRoutes(), "Not Found", 404);
$fixtureEnv = sys_get_temp_dir() . "/ltap-cli-env-" . bin2hex(random_bytes(3)) . ".env";
file_put_contents($fixtureEnv, "# cli fixture\n"
    . "APP_NAME=\"Laraveltap Fixture\"\n"
    . "APP_KEY=" . "base64:" . base64_encode(str_repeat("A", 32)) . "\n"
    . "DB_HOST=127.0.0.1\n"
    . "DB_PASSWORD=correct-horse-battery\n"
    . "MAIL_MAILER=smtp\n"
    . "MAIL_PASSWORD='mail-pass-7788'\n"
    . "CACHE_DRIVER=file\n");

try {
    $r = ltapRun(["probe", $srv["base"], "--json"]);
    t_same(1, $r["code"], "probe exits 1 when a HIGH severity check hits");
    $json = json_decode($r["out"], true);
    t_ok(is_array($json), "probe json output decodes");
    t_same("FAIL", $json["verdict"], "json verdict is FAIL on vulnerable server");
    t_same(1, $json["exit"], "json report carries exit code 1");
    $envCheck = ltapFindCheck($json, "env-exposure");
    t_same("HIT", $envCheck["status"], "json env-exposure HIT");
    t_same("HIGH", $envCheck["severity"], "json env-exposure severity HIGH");
    t_same(["/.env"], $envCheck["detail"]["variants"], "json env-exposure exact variant path");
    t_ok(in_array("APP_KEY", $envCheck["detail"]["keys"], true), "json env-exposure lists APP_KEY");
    t_ok(in_array("DB_PASSWORD", $envCheck["detail"]["keys"], true), "json env-exposure lists DB_PASSWORD");
    t_same("HIT", ltapFindCheck($json, "debug-mode")["status"], "json debug-mode HIT");
    t_same("MEDIUM", ltapFindCheck($json, "debug-mode")["severity"], "json debug-mode severity MEDIUM");
    t_same("HIT", ltapFindCheck($json, "telescope")["status"], "json telescope HIT");
    t_same("HIGH", ltapFindCheck($json, "telescope")["severity"], "json telescope severity HIGH");
    t_not_contains("correct-horse-battery", $r["out"], "json output omits db password value");
    t_not_contains("mail-pass-7788", $r["out"], "json output omits mail password value");
    t_not_contains("LaraveltapFixture", $r["out"], "json output omits app name value");
    t_not_contains("base64:QUFBQUFB", $r["out"], "json output omits app key value");

    $r = ltapRun(["probe", $srv["base"]]);
    t_same(1, $r["code"], "text probe exits 1 on vulnerable server");
    t_contains("/.env", $r["out"], "text output shows variant path");
    t_contains("APP_KEY", $r["out"], "text output shows APP_KEY key name");
    t_contains("DB_PASSWORD", $r["out"], "text output shows DB_PASSWORD key name");
    t_contains("HIGH", $r["out"], "text output shows HIGH severity");
    t_contains("KEYFORMAT-INFO", $r["out"], "text output shows KEYFORMAT-INFO code");
    t_contains("format=base64", $r["out"], "text output shows base64 key format");
    t_contains("verdict: FAIL", $r["out"], "text output shows FAIL verdict");
    t_contains("detection only", $r["out"], "text output repeats ignition detection only note");
    t_not_contains("correct-horse-battery", $r["out"], "text output omits db password value");
    t_not_contains("base64:QUFBQUFB", $r["out"], "text output omits app key value");

    $r = ltapRun(["probe", $clean["base"], "--json"]);
    t_same(0, $r["code"], "probe exits 0 on clean server");
    $json = json_decode($r["out"], true);
    t_same("PASS", $json["verdict"], "json verdict is PASS on clean server");
    t_same(0, $json["summary"]["high"], "clean json has zero high hits");
    t_same("MISS", ltapFindCheck($json, "debug-mode")["status"], "clean 404 does not trigger debug-mode");
    t_same("MISS", ltapFindCheck($json, "env-exposure")["status"], "clean env-exposure misses");
    $r = ltapRun(["probe", $clean["base"]]);
    t_same(0, $r["code"], "text probe exits 0 on clean server");
    t_contains("verdict: PASS", $r["out"], "text output shows PASS verdict");

    $r = ltapRun(["probe", $srv["base"], "--checks", "env-exposure", "--json"]);
    t_same(1, $r["code"], "filtered probe still exits 1 on HIGH hit");
    $json = json_decode($r["out"], true);
    t_same(["env-exposure"], array_column($json["checks"], "id"), "check filter restricts registry run");
    $r = ltapRun(["probe", $srv["base"], "--checks", "debug-mode,storage-open", "--json"]);
    t_same(0, $r["code"], "probe exits 0 when only medium checks hit");
    $json = json_decode($r["out"], true);
    t_same(["debug-mode", "storage-open"], array_column($json["checks"], "id"), "csv filter preserves order");

    $r = ltapRun(["probe", $srv["base"], "--checks", "env-exposure,nope"]);
    t_same(2, $r["code"], "unknown check id exits 2");
    t_contains("unknown check id(s)", $r["err"], "unknown check id named on stderr");
    t_contains("nope", $r["err"], "offending id appears in stderr");

    $r = ltapRun(["probe", $srv["base"], "--json", "-q", "-o", "/tmp/ltap-cli-report.json"]);
    t_same(1, $r["code"], "quiet with output file still exits 1");
    t_same("", $r["out"], "quiet with output file suppresses stdout");
    t_ok(is_file("/tmp/ltap-cli-report.json"), "output file written");
    $saved = json_decode((string) file_get_contents("/tmp/ltap-cli-report.json"), true);
    t_ok(is_array($saved), "saved output file decodes as json");
    unlink("/tmp/ltap-cli-report.json");

    $r = ltapRun(["probe", $srv["base"], "--json"]);
    $baseline = $r["code"];
    $r = ltapRun(["probe", $srv["base"], "--json", "-c", "2", "-t", "5"]);
    t_same($baseline, $r["code"], "concurrency and timeout flags accepted");
    $r = ltapRun(["probe", $srv["base"], "--json", "--user-agent", "custom-agent/9", "-nc"]);
    t_same($baseline, $r["code"], "user agent and nc flags accepted");

    $r = ltapRun(["envparse", "-f", $fixtureEnv]);
    t_same(0, $r["code"], "envparse exits 0");
    t_contains("APP_KEY", $r["out"], "envparse lists APP_KEY key name");
    t_contains("DB_PASSWORD", $r["out"], "envparse lists DB_PASSWORD key name");
    t_contains("MAIL_PASSWORD", $r["out"], "envparse lists MAIL_PASSWORD key name");
    t_contains("base64", $r["out"], "envparse shows APP_KEY base64 format flag");
    t_not_contains("Laraveltap Fixture", $r["out"], "envparse omits quoted app name value");
    t_not_contains("correct-horse-battery", $r["out"], "envparse omits db password value");
    t_not_contains("mail-pass-7788", $r["out"], "envparse omits mail password value");
    t_not_contains("QUFBQUFB", $r["out"], "envparse omits app key value");
    t_contains("redacted", $r["out"], "envparse states values are redacted");

    $r = ltapRun(["envparse", "-f", $fixtureEnv, "--json"]);
    t_same(0, $r["code"], "envparse json exits 0");
    $json = json_decode($r["out"], true);
    t_ok(is_array($json), "envparse json decodes");
    t_same(7, $json["count"], "envparse json counts all keys");
    $keys = array_column($json["keys"], null, "key");
    t_same("base64", $keys["APP_KEY"]["format"], "envparse json APP_KEY format base64");
    t_same(strlen("base64:" . base64_encode(str_repeat("A", 32))), $keys["APP_KEY"]["length"], "envparse json APP_KEY length only");
    t_same(18, $keys["APP_NAME"]["length"], "envparse json unquotes double quoted value into length");
    t_same(14, $keys["MAIL_PASSWORD"]["length"], "envparse json unquotes single quoted value into length");
    t_same(true, $keys["DB_PASSWORD"]["sensitive"], "envparse json marks DB keys sensitive");
    t_same(true, $keys["MAIL_PASSWORD"]["sensitive"], "envparse json marks MAIL keys sensitive");
    t_same(false, $keys["CACHE_DRIVER"]["sensitive"], "envparse json leaves plain keys unsensitive");
    t_not_contains("correct-horse-battery", $r["out"], "envparse json omits values");

    $r = ltapRun(["envparse", "-f", sys_get_temp_dir() . "/ltap-missing-" . bin2hex(random_bytes(3)) . ".env"]);
    t_same(2, $r["code"], "envparse with missing file exits 2");
    t_contains("cannot read env file", $r["err"], "envparse missing file message on stderr");

    $r = ltapRun(["envparse"]);
    t_same(2, $r["code"], "envparse without -f exits 2");
    t_contains("requires -f FILE", $r["err"], "envparse usage error on stderr");

    $r = ltapRun(["list"]);
    t_same(0, $r["code"], "list exits 0");
    foreach (["env-exposure", "appkey-leak", "debug-mode", "telescope", "horizon", "storage-open", "ignition-health"] as $id) {
        t_contains($id, $r["out"], "list shows " . $id);
    }
    $r = ltapRun(["list", "--json"]);
    t_same(0, $r["code"], "list json exits 0");
    $json = json_decode($r["out"], true);
    t_same(7, count($json["checks"]), "list json covers the registry");

    $r = ltapRun(["-version"]);
    t_same(0, $r["code"], "version flag exits 0");
    t_contains("0.1.0", $r["out"], "version flag prints version");

    $r = ltapRun(["-h"]);
    t_same(0, $r["code"], "help flag exits 0");
    t_contains("usage:", $r["out"], "help flag prints usage");

    $r = ltapRun(["probe", $srv["base"], "--json", "--bogus"]);
    t_same(2, $r["code"], "unknown flag exits 2");
    t_contains("unknown flag", $r["err"], "unknown flag message on stderr");

    $r = ltapRun(["probe"]);
    t_same(2, $r["code"], "probe without url exits 2");

    $r = ltapRun(["probe", "not-a-url"]);
    t_same(2, $r["code"], "probe with invalid url exits 2");
    t_contains("http(s)", $r["err"], "invalid url message on stderr");

    $r = ltapRun(["frobnicate"]);
    t_same(2, $r["code"], "unknown command exits 2");

    $r = ltapRun([]);
    t_same(2, $r["code"], "no arguments exits 2");
} finally {
    ltapStopServer($srv);
    ltapStopServer($clean);
    if (is_file($fixtureEnv)) {
        unlink($fixtureEnv);
    }
}

t_ok(!is_resource($srv["proc"]), "vulnerable fixture server terminated");
t_ok(!is_resource($clean["proc"]), "clean fixture server terminated");

t_end("clitest");

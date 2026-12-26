<?php
declare(strict_types=1);

require __DIR__ . "/helpers/assert.php";
require __DIR__ . "/helpers/fixtureserver.php";
require __DIR__ . "/../lib/Probe.php";
require __DIR__ . "/../lib/EnvFile.php";
require __DIR__ . "/../lib/Checks.php";

$srv = ltapStartServer(ltapVulnerableRoutes(), '<body>Whoops, looks like something went wrong. vendor/laravel/framework</body>', 404);
$probe = new Probe(10.0, "laraveltap-test/0.1.0", 3);

$results = Checks::run($srv["base"], $probe);
$byId = array_column($results, null, "id");
t_same(count(Checks::knownIds()), count($results), "runs the full registry");

t_same("HIT", $byId["env-exposure"]["status"], "env-exposure hits on fixture server");
t_same("HIGH", $byId["env-exposure"]["severity"], "env-exposure severity is HIGH");
t_same(["/.env"], $byId["env-exposure"]["detail"]["variants"], "env-exposure reports the exact variant path");
$keys = $byId["env-exposure"]["detail"]["keys"];
t_ok(in_array("APP_KEY", $keys, true), "env-exposure lists APP_KEY key name");
t_ok(in_array("DB_PASSWORD", $keys, true), "env-exposure lists DB_PASSWORD key name");
t_ok(in_array("MAIL_PASSWORD", $keys, true), "env-exposure lists MAIL_PASSWORD key name");
t_ok(in_array("APP_NAME", $byId["env-exposure"]["detail"]["matched"], true), "env-exposure reports matched marker");

$serialized = (string) json_encode($results);
t_not_contains("correct-horse-battery", $serialized, "no db password value in results");
t_not_contains("mail-pass-7788", $serialized, "no mail password value in results");
t_not_contains("base64:" . base64_encode(str_repeat("A", 32)), $serialized, "no app key value in results");
t_not_contains("LaraveltapFixture", $serialized, "no app name value in results");

t_same("HIT", $byId["appkey-leak"]["status"], "appkey-leak derived from env exposure");
t_same("INFO", $byId["appkey-leak"]["severity"], "appkey-leak severity is INFO");
t_same("KEYFORMAT-INFO", $byId["appkey-leak"]["detail"]["code"], "appkey-leak reports KEYFORMAT-INFO");
t_same("base64", $byId["appkey-leak"]["detail"]["format"], "appkey-leak detects base64 format");
t_same(strlen("base64:" . base64_encode(str_repeat("A", 32))), $byId["appkey-leak"]["detail"]["length"], "appkey-leak reports key length");
t_same("[redacted]", $byId["appkey-leak"]["detail"]["value"], "appkey-leak never carries the key value");

t_same("HIT", $byId["debug-mode"]["status"], "debug-mode hits on trace marker 404");
t_same("MEDIUM", $byId["debug-mode"]["severity"], "debug-mode severity is MEDIUM");
t_ok(in_array("vendor/laravel", $byId["debug-mode"]["detail"]["markers"], true), "debug-mode reports vendor marker");
t_ok(str_contains((string) $byId["debug-mode"]["detail"]["path"], "/ltap"), "debug-mode uses a random 404 path");

t_same("HIT", $byId["telescope"]["status"], "telescope hits on fixture server");
t_same("HIGH", $byId["telescope"]["severity"], "telescope severity is HIGH");
t_same(["/_telescope"], $byId["telescope"]["detail"]["variants"], "telescope reports the variant path");

t_same("HIT", $byId["horizon"]["status"], "horizon hits on fixture server");
t_same("MEDIUM", $byId["horizon"]["severity"], "horizon severity is MEDIUM");

t_same("HIT", $byId["storage-open"]["status"], "storage-open hits on fixture server");
t_same("MEDIUM", $byId["storage-open"]["severity"], "storage-open severity is MEDIUM");
t_same(["/storage/", "/storage/kits"], $byId["storage-open"]["detail"]["variants"], "storage-open reports both listing variants");
t_ok(in_array("index of /", $byId["storage-open"]["detail"]["markers"], true), "storage-open reports index marker");

t_same("HIT", $byId["ignition-health"]["status"], "ignition-health hits on fixture server");
t_same("HIGH", $byId["ignition-health"]["severity"], "ignition-health severity is HIGH");
t_contains("detection only", (string) $byId["ignition-health"]["detail"]["note"], "ignition-health states detection only");
t_contains("no exploit payloads", (string) $byId["ignition-health"]["detail"]["note"], "ignition-health states no payloads sent");

ltapStopServer($srv);

$clean = ltapStartServer(ltapCleanRoutes(), "Not Found", 404);
$cleanResults = Checks::run($clean["base"], $probe);
$cleanById = array_column($cleanResults, null, "id");
foreach (Checks::knownIds() as $id) {
    t_same("MISS", $cleanById[$id]["status"], "check " . $id . " misses on clean server");
}
t_contains("Not Found", $probe->get($clean["base"] . "/definitely-absent")["body"], "clean server serves marker free 404");

$onlyResults = Checks::run($clean["base"], $probe, ["debug-mode"]);
t_same(["debug-mode"], array_column($onlyResults, "id"), "check filter restricts execution");
t_same("MISS", $onlyResults[0]["status"], "clean 404 path does not trigger debug-mode");

ltapStopServer($clean);

t_same(["env-exposure", "appkey-leak", "debug-mode", "telescope", "horizon", "storage-open", "ignition-health"], Checks::knownIds(), "registry ids match the documented set");
t_same(null, Checks::resolveOnly(null), "null csv resolves to no filter");
t_same(["telescope"], Checks::resolveOnly("telescope"), "single id csv resolves to filter");
t_same(["telescope", "horizon"], Checks::resolveOnly("telescope, horizon"), "csv resolves to trimmed filter list");

$threw = false;
try {
    Checks::resolveOnly("telescope,nope");
} catch (DomainException $e) {
    $threw = true;
    t_contains("nope", $e->getMessage(), "unknown check id named in exception");
}
t_ok($threw, "unknown check id raises DomainException");

$threw = false;
try {
    Checks::normalizeBase("ftp://bad");
} catch (InvalidArgumentException $e) {
    $threw = true;
}
t_ok($threw, "non http target raises InvalidArgumentException");
t_same("http://127.0.0.1:8000", Checks::normalizeBase("http://127.0.0.1:8000/"), "normalizeBase trims trailing slash");

t_end("checkstest");

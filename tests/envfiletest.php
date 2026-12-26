<?php
declare(strict_types=1);

require __DIR__ . "/helpers/assert.php";
require __DIR__ . "/../lib/EnvFile.php";

t_same(["A" => "1", "B" => "2"], EnvFile::parse("A=1\nB=2"), "parses plain key value pairs");

t_same(["A" => "1"], EnvFile::parse("# header comment\n\nA=1 # trailing note\n"), "skips comments and blanks and strips inline notes");

t_same(["A" => "hello", "B" => "world"], EnvFile::parse("export A=hello\nB = world\n"), "strips export prefix and spaces around key");

t_same(["A" => "hello world", "B" => "raw # value"], EnvFile::parse("A=\"hello world\"\nB='raw # value'"), "handles quoted values and keeps quotes content");

t_same(["A" => "line\nbreak\"q\""], EnvFile::parse("A=\"line\\nbreak\\\"q\\\"\""), "unescapes double quoted values");

t_same(["B" => "\\n"], EnvFile::parse('B=\'\n\''), "keeps single quoted values raw");

t_same(["A" => ""], EnvFile::parse("A="), "parses empty values");

t_same(["A" => "x=y"], EnvFile::parse("A=x=y"), "keeps equals signs inside values");

t_same([], EnvFile::parse("nonsense line\n=nokey\n"), "skips malformed lines");

t_same(["LTAP_DOT.KEY" => "v"], EnvFile::parse("LTAP_DOT.KEY=v"), "allows dots in key names");

t_same(["A", "B"], EnvFile::keyNames(["B" => "2", "A" => "1"]), "returns sorted key names");

$redacted = EnvFile::redact(["APP_KEY" => "base64:QUFB", "DB_PASSWORD" => "correct-horse-battery"]);
t_same("[redacted]", $redacted["DB_PASSWORD"], "redaction replaces every value with a marker");
t_same("[redacted]", $redacted["APP_KEY"], "redaction covers app key too");
t_not_contains("correct-horse-battery", (string) json_encode($redacted), "redaction removes secret material from output");
t_not_contains("QUFB", (string) json_encode($redacted), "redaction removes encoded secret material from output");
t_same(["APP_KEY", "DB_PASSWORD"], EnvFile::keyNames($redacted), "redaction preserves key names");

$appKey = "base64:" . base64_encode(str_repeat("A", 32));
t_same("base64", EnvFile::format($appKey), "detects laravel base64 app key format");
t_same("base64-malformed", EnvFile::format("base64:!!!"), "flags malformed base64 payloads");
t_same("hex", EnvFile::format("deadbeef00"), "detects hex strings");
t_same("numeric", EnvFile::format("6379"), "detects numeric strings");
t_same("empty", EnvFile::format(""), "detects empty values");
t_same("opaque", EnvFile::format("correct-horse-battery"), "defaults to opaque format");

$profiles = EnvFile::profiles(["APP_KEY" => $appKey, "DB_PASSWORD" => "x", "APP_URL" => "http://x.test"]);
$byKey = array_column($profiles, null, "key");
t_same(true, $byKey["DB_PASSWORD"]["sensitive"], "marks DB keys as sensitive");
t_same(true, $byKey["APP_KEY"]["sensitive"], "marks APP_KEY as sensitive");
t_same(false, $byKey["APP_URL"]["sensitive"], "leaves ordinary keys unsensitive");
t_same(strlen($appKey), $byKey["APP_KEY"]["length"], "reports value length without value");
t_ok(EnvFile::sensitive("MAIL_PASSWORD"), "marks MAIL keys as sensitive");
t_ok(!EnvFile::sensitive("APP_NAME"), "does not mark APP_NAME as sensitive");

$fixture = sys_get_temp_dir() . "/ltap-envfile-" . bin2hex(random_bytes(3)) . ".env";
file_put_contents($fixture, "A=1\nB=\"two words\"\n");
t_same(["A" => "1", "B" => "two words"], EnvFile::parseFile($fixture), "parses env files from disk");
unlink($fixture);
t_same(null, EnvFile::parseFile($fixture), "returns null for missing env files");

t_end("envfiletest");

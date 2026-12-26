<?php
declare(strict_types=1);

require __DIR__ . "/helpers/assert.php";
require __DIR__ . "/helpers/fixtureserver.php";
require __DIR__ . "/../lib/Probe.php";

$routes = ltapVulnerableRoutes();
$routes["/slow"] = ["status" => 200, "type" => "text/plain", "body" => "ok", "sleep" => 2.5];
$srv = ltapStartServer($routes, '<body>Whoops, looks like something went wrong. vendor/laravel/framework</body>', 404);
$base = $srv["base"];

$probe = new Probe(10.0, "laraveltap-test/0.1.0", 3);

$res = $probe->get($base . "/.env");
t_same(200, $res["status"], "fetches .env with status 200");
t_contains("APP_KEY=", $res["body"], "fetches .env body content");
t_same("text/plain; charset=utf-8", $res["headers"]["content-type"] ?? "", "parses response headers");

$res = $probe->get($base . "/missing");
t_same(404, $res["status"], "fetches 404 status for unmatched path");
t_contains("vendor/laravel", $res["body"], "fetches 404 body with debug trace marker");

$res = $probe->get("http://127.0.0.1:1/x");
t_same(null, $res["status"], "reports null status on refused connection");
t_ok($res["error"] !== null, "reports an error message on refused connection");

$paths = ["/.env", "/_telescope", "/horizon", "/storage/", "/missing", "/_ignition/health-check", "/nope1", "/nope2"];
$results = $probe->getMany(array_map(fn(string $p): string => $base . $p, $paths), 4);
t_same(count($paths), count($results), "returns one result per requested url");
foreach ($paths as $p) {
    $r = $results[$base . $p] ?? null;
    t_ok($r !== null, "result keyed by url for " . $p);
    t_ok(is_int($r["status"]) && $r["status"] >= 200 && $r["status"] < 600, "result has http status for " . $p);
    t_ok($r["error"] === null, "result has no transport error for " . $p);
}
t_same(200, $results[$base . "/_telescope"]["status"], "concurrent fetch hits telescope route");
t_same(404, $results[$base . "/nope1"]["status"], "concurrent fetch hits default 404");

$many = [];
for ($i = 0; $i < 14; $i++) {
    $many[] = $base . "/.env?i=" . $i;
}
$manyResults = $probe->getMany($many, 6);
t_same(14, count($manyResults), "handles more urls than the concurrency limit");
$okCount = 0;
foreach ($manyResults as $r) {
    if ($r["status"] === 200) {
        $okCount++;
    }
}
t_same(14, $okCount, "all concurrent requests under load return 200");

$parsed = Probe::parseResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", "http://x/y");
t_same("Wikipedia", $parsed["body"], "decodes chunked transfer encoding");
t_same(200, $parsed["status"], "parses status from raw response");

$parsed = Probe::parseResponse("HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nabcxyz", "http://x/y");
t_same("abcxy", $parsed["body"], "truncates body to content length");

$started = microtime(true);
$slow = (new Probe(0.6))->get($base . "/slow");
$elapsed = microtime(true) - $started;
t_same(null, $slow["status"], "enforces per-request timeout");
t_ok($slow["error"] !== null, "timeout produces an error message");
t_ok($elapsed < 2.0, "timeout fires before slow route responds, elapsed " . round($elapsed, 2));

t_same("http://h:8080/storage/other", Probe::resolveLocation("http://h:8080/storage/x", "/storage/other"), "resolves absolute-path redirects");
t_same("http://h:8080/storage/other", Probe::resolveLocation("http://h:8080/storage/x", "other"), "resolves relative-path redirects");
t_same(null, Probe::parseUrl("ftp://x/y"), "rejects non http targets");
t_same(null, Probe::parseUrl("not a url"), "rejects invalid urls");

ltapStopServer($srv);
t_ok(!is_resource($srv["proc"]), "fixture server process is terminated");

$after = $probe->get($base . "/.env");
t_same(null, $after["status"], "no response after server lifecycle cleanup");

t_end("probetest");

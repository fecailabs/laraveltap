<?php
declare(strict_types=1);

function ltapVulnerableRoutes(): array
{
    $env = "APP_NAME=LaraveltapFixture\n"
        . "APP_ENV=local\n"
        . "APP_KEY=" . "base64:" . base64_encode(str_repeat("A", 32)) . "\n"
        . "APP_DEBUG=true\n"
        . "DB_CONNECTION=mysql\n"
        . "DB_HOST=127.0.0.1\n"
        . "DB_PASSWORD=correct-horse-battery\n"
        . "MAIL_MAILER=smtp\n"
        . "MAIL_PASSWORD=mail-pass-7788\n";
    $trace = '<!DOCTYPE html><html><head><title>Whoops, looks like something went wrong.</title></head>'
        . '<body><h1>Whoops, looks like something went wrong.</h1>'
        . '<pre class="exception-message">syntax error, unexpected end of file</pre>'
        . '<pre class="trace">vendor/laravel/framework/src/Illuminate/Foundation/Bootstrap/HandleExceptions.php:42</pre>'
        . '</body></html>';
    $listing = '<html><head><title>Index of /storage/</title></head><body>'
        . '<h1>Index of /storage/</h1><a href="/">Parent Directory</a>'
        . '<a href="/storage/kits/">kits/</a></body></html>';
    return [
        "/.env" => ["status" => 200, "type" => "text/plain; charset=utf-8", "body" => $env],
        "/_telescope" => ["status" => 200, "type" => "text/html; charset=utf-8", "body" => '<html><head><title>Laravel Telescope</title><link rel="stylesheet" href="/_telescope/app.css"></head><body><div id="telescope">Laravel Telescope</div></body></html>'],
        "/horizon" => ["status" => 200, "type" => "text/html; charset=utf-8", "body" => '<html><head><title>Horizon</title><script src="/horizon/app.js"></script></head><body>Horizon Dashboard</body></html>'],
        "/_ignition/health-check" => ["status" => 200, "type" => "application/json", "body" => '{"can":true}'],
        "/storage/" => ["status" => 200, "type" => "text/html; charset=utf-8", "body" => $listing],
        "/storage/kits" => ["status" => 200, "type" => "text/html; charset=utf-8", "body" => $listing],
    ];
}

function ltapCleanRoutes(): array
{
    return [
        "/" => ["status" => 200, "type" => "text/html; charset=utf-8", "body" => '<html><head><title>Welcome</title></head><body>Welcome to the clean fixture</body></html>'],
        "/storage/" => ["status" => 200, "type" => "text/plain; charset=utf-8", "body" => "no listing here"],
    ];
}

function ltapStartServer(array $routes, string $defaultBody = "Not Found", int $defaultStatus = 404): array
{
    $docroot = sys_get_temp_dir() . "/laraveltap-test-" . bin2hex(random_bytes(4));
    if (!mkdir($docroot, 0700, true) && !is_dir($docroot)) {
        throw new RuntimeException("cannot create fixture docroot");
    }
    $router = '<?php' . "\n"
        . '$routes = ' . var_export($routes, true) . ";\n"
        . '$defaultStatus = ' . var_export($defaultStatus, true) . ";\n"
        . '$defaultBody = ' . var_export($defaultBody, true) . ";\n"
        . '$_path = parse_url($_SERVER["REQUEST_URI"] ?? "/", PHP_URL_PATH);' . "\n"
        . 'if ($_path === false || $_path === null) { $_path = "/"; }' . "\n"
        . 'if (isset($routes[$_path])) {' . "\n"
        . '    $_route = $routes[$_path];' . "\n"
        . '    if (isset($_route["sleep"])) { usleep((int) ($_route["sleep"] * 1000000)); }' . "\n"
        . '    http_response_code((int) $_route["status"]);' . "\n"
        . '    header("Content-Type: " . $_route["type"]);' . "\n"
        . '    echo $_route["body"];' . "\n"
        . '    return true;' . "\n"
        . '}' . "\n"
        . 'http_response_code($defaultStatus);' . "\n"
        . 'header("Content-Type: text/html; charset=utf-8");' . "\n"
        . 'echo $defaultBody;' . "\n"
        . 'return true;' . "\n";
    file_put_contents($docroot . "/router.php", $router);
    $srv = [];
    for ($attempt = 0; $attempt < 12; $attempt++) {
        $port = random_int(23000, 39000);
        $cmd = escapeshellarg(PHP_BINARY)
            . " -S 127.0.0.1:" . $port
            . " -t " . escapeshellarg($docroot)
            . " " . escapeshellarg($docroot . "/router.php");
        $proc = proc_open($cmd, [0 => ["file", "/dev/null", "r"], 1 => ["file", "/dev/null", "w"], 2 => ["file", "/dev/null", "w"]], $pipes);
        if (!is_resource($proc)) {
            continue;
        }
        $ready = false;
        for ($i = 0; $i < 80; $i++) {
            usleep(50000);
            $status = proc_get_status($proc);
            if (!$status["running"]) {
                break;
            }
            $ctx = stream_context_create(["http" => ["timeout" => 0.5, "ignore_errors" => true, "follow_location" => 0]]);
            $probe = @file_get_contents("http://127.0.0.1:" . $port . "/", false, $ctx);
            if ($probe !== false) {
                $ready = true;
                break;
            }
        }
        if ($ready) {
            $srv = ["proc" => $proc, "port" => $port, "docroot" => $docroot, "base" => "http://127.0.0.1:" . $port];
            break;
        }
        proc_terminate($proc);
        proc_close($proc);
    }
    if (empty($srv)) {
        ltapRemoveDir($docroot);
        throw new RuntimeException("could not start fixture php server");
    }
    register_shutdown_function(static function () use (&$srv): void {
        ltapStopServer($srv);
    });
    return $srv;
}

function ltapStopServer(array $srv): void
{
    if (isset($srv["proc"]) && is_resource($srv["proc"])) {
        proc_terminate($srv["proc"]);
        proc_close($srv["proc"]);
    }
    if (isset($srv["docroot"]) && is_dir($srv["docroot"])) {
        ltapRemoveDir($srv["docroot"]);
    }
}

function ltapRemoveDir(string $dir): void
{
    foreach (glob($dir . "/*") ?: [] as $file) {
        @unlink($file);
    }
    @rmdir($dir);
}

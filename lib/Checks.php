<?php
declare(strict_types=1);

class Checks
{
    private const DEBUG_MARKERS = ["whoops", "vendor/laravel", "laravel/framework", "ignition-ui", "ignition"];
    private const LISTING_MARKERS = ["index of /", "parent directory", "directory listing for", "<parentdir>"];

    public static function registry(): array
    {
        return [
            [
                "id" => "env-exposure",
                "title" => ".env file exposure",
                "severity" => "HIGH",
                "method" => "GET",
                "paths" => ["/.env", "/.env.bak", "/.env.old", "/.env.save", "/config/.env", "/core/.env", "/api/.env", "/backend/.env"],
                "detect" => [self::class, "detectEnvExposure"],
            ],
            [
                "id" => "appkey-leak",
                "title" => "APP_KEY format validation",
                "severity" => "INFO",
                "method" => "GET",
                "paths" => [],
                "derived" => true,
                "detect" => [self::class, "detectAppKeyLeak"],
            ],
            [
                "id" => "debug-mode",
                "title" => "Debug stack traces on 404",
                "severity" => "MEDIUM",
                "method" => "GET",
                "paths" => [],
                "notfound" => true,
                "detect" => [self::class, "detectDebugMode"],
            ],
            [
                "id" => "telescope",
                "title" => "Laravel Telescope exposed",
                "severity" => "HIGH",
                "method" => "GET",
                "paths" => ["/_telescope", "/telescope"],
                "detect" => [self::class, "detectTelescope"],
            ],
            [
                "id" => "horizon",
                "title" => "Laravel Horizon exposed",
                "severity" => "MEDIUM",
                "method" => "GET",
                "paths" => ["/horizon"],
                "detect" => [self::class, "detectHorizon"],
            ],
            [
                "id" => "storage-open",
                "title" => "Storage directory listing",
                "severity" => "MEDIUM",
                "method" => "GET",
                "paths" => ["/storage/", "/storage/kits"],
                "detect" => [self::class, "detectStorageOpen"],
            ],
            [
                "id" => "ignition-health",
                "title" => "Ignition health-check endpoint",
                "severity" => "HIGH",
                "method" => "GET",
                "paths" => ["/_ignition/health-check"],
                "detect" => [self::class, "detectIgnitionHealth"],
            ],
        ];
    }

    public static function knownIds(): array
    {
        return array_column(self::registry(), "id");
    }

    public static function resolveOnly(?string $csv): ?array
    {
        if ($csv === null || trim($csv) === "") {
            return null;
        }
        $wanted = [];
        foreach (explode(",", $csv) as $id) {
            $id = trim($id);
            if ($id !== "") {
                $wanted[$id] = true;
            }
        }
        $unknown = array_values(array_diff(array_keys($wanted), self::knownIds()));
        if (!empty($unknown)) {
            throw new DomainException("unknown check id(s): " . implode(", ", $unknown));
        }
        return array_keys($wanted);
    }

    public static function normalizeBase(string $base): string
    {
        $base = trim($base);
        $parts = parse_url($base);
        if ($parts === false || !isset($parts["scheme"], $parts["host"]) || !in_array(strtolower($parts["scheme"]), ["http", "https"], true)) {
            throw new InvalidArgumentException("target must be an http(s) URL with a host, e.g. http://127.0.0.1:8000");
        }
        return rtrim($base, "/");
    }

    public static function run(string $base, Probe $probe, ?array $only = null, int $concurrency = 6): array
    {
        $out = [];
        $ctx = [];
        foreach (self::registry() as $check) {
            if ($only !== null && !in_array($check["id"], $only, true)) {
                continue;
            }
            $paths = self::pathsFor($check);
            $urls = [];
            foreach ($paths as $p) {
                $urls[] = rtrim($base, "/") . $p;
            }
            $responses = $urls === [] ? [] : $probe->getMany($urls, $concurrency);
            $allErr = $urls !== [];
            foreach ($responses as $res) {
                if ($res["status"] !== null) {
                    $allErr = false;
                    break;
                }
            }
            $finding = ($check["detect"])($responses, $ctx);
            $out[] = [
                "id" => $check["id"],
                "title" => $check["title"],
                "status" => $finding !== null ? "HIT" : ($allErr ? "ERR" : "MISS"),
                "severity" => $finding["severity"] ?? $check["severity"],
                "detail" => $finding["detail"] ?? [],
            ];
        }
        return $out;
    }

    private static function pathsFor(array $check): array
    {
        if (!empty($check["notfound"])) {
            return ["/ltap" . bin2hex(random_bytes(6))];
        }
        return $check["paths"];
    }

    public static function detectEnvExposure(array $responses, array &$ctx): ?array
    {
        $markers = ["APP_KEY=", "APP_NAME=", "DB_PASSWORD="];
        $variants = [];
        $matched = [];
        $env = null;
        foreach ($responses as $res) {
            $status = $res["status"];
            if ($status === null || $status < 200 || $status >= 300) {
                continue;
            }
            $hitMarkers = [];
            foreach ($markers as $m) {
                if (strpos($res["body"], $m) !== false) {
                    $hitMarkers[] = rtrim($m, "=");
                }
            }
            if (empty($hitMarkers)) {
                continue;
            }
            $variants[] = self::pathOf($res);
            $matched = array_values(array_unique(array_merge($matched, $hitMarkers)));
            if ($env === null) {
                $env = EnvFile::parse($res["body"]);
            }
        }
        if (empty($variants)) {
            return null;
        }
        $ctx["env"] = $env;
        return [
            "severity" => "HIGH",
            "detail" => [
                "variants" => $variants,
                "matched" => $matched,
                "keys" => array_slice(EnvFile::keyNames($env), 0, 60),
                "note" => "key names only, secret values are never printed",
            ],
        ];
    }

    public static function detectAppKeyLeak(array $responses, array &$ctx): ?array
    {
        $env = $ctx["env"] ?? null;
        if (!is_array($env) || !array_key_exists("APP_KEY", $env)) {
            return null;
        }
        $key = (string) $env["APP_KEY"];
        return [
            "severity" => "INFO",
            "detail" => [
                "code" => "KEYFORMAT-INFO",
                "format" => EnvFile::format($key),
                "length" => strlen($key),
                "value" => EnvFile::REDACTED,
                "note" => "APP_KEY format validated from env exposure, value withheld",
            ],
        ];
    }

    public static function detectDebugMode(array $responses, array &$ctx): ?array
    {
        foreach ($responses as $res) {
            if ($res["status"] === null) {
                continue;
            }
            $lower = strtolower($res["body"]);
            $found = [];
            foreach (self::DEBUG_MARKERS as $m) {
                if (strpos($lower, $m) !== false) {
                    $found[] = $m;
                }
            }
            if (empty($found)) {
                continue;
            }
            return [
                "severity" => "MEDIUM",
                "detail" => [
                    "path" => self::pathOf($res),
                    "status" => $res["status"],
                    "markers" => $found,
                    "note" => "unhandled error page leaks framework internals",
                ],
            ];
        }
        return null;
    }

    public static function detectTelescope(array $responses, array &$ctx): ?array
    {
        return self::dashboardHit($responses, "telescope", "HIGH", "telescope dashboard and assets reachable");
    }

    public static function detectHorizon(array $responses, array &$ctx): ?array
    {
        return self::dashboardHit($responses, "horizon", "MEDIUM", "horizon dashboard reachable");
    }

    public static function detectStorageOpen(array $responses, array &$ctx): ?array
    {
        $variants = [];
        $markers = [];
        foreach ($responses as $res) {
            if (!self::isSuccess($res)) {
                continue;
            }
            $lower = strtolower($res["body"]);
            $found = [];
            foreach (self::LISTING_MARKERS as $m) {
                if (strpos($lower, $m) !== false) {
                    $found[] = $m;
                }
            }
            if (empty($found)) {
                continue;
            }
            $variants[] = self::pathOf($res);
            $markers = array_values(array_unique(array_merge($markers, $found)));
        }
        if (empty($variants)) {
            return null;
        }
        return [
            "severity" => "MEDIUM",
            "detail" => [
                "variants" => $variants,
                "markers" => $markers,
                "note" => "public storage disk exposes directory listings",
            ],
        ];
    }

    public static function detectIgnitionHealth(array $responses, array &$ctx): ?array
    {
        foreach ($responses as $res) {
            if (!self::isSuccess($res)) {
                continue;
            }
            if (strpos($res["body"], '"can"') === false) {
                continue;
            }
            return [
                "severity" => "HIGH",
                "detail" => [
                    "endpoint" => self::pathOf($res),
                    "status" => $res["status"],
                    "flag" => "can",
                    "note" => "detection only: laraveltap sends no exploit payloads to ignition endpoints",
                ],
            ];
        }
        return null;
    }

    private static function dashboardHit(array $responses, string $needle, string $severity, string $note): ?array
    {
        $variants = [];
        foreach ($responses as $res) {
            if (!self::isSuccess($res)) {
                continue;
            }
            if (strpos(strtolower($res["body"]), $needle) === false) {
                continue;
            }
            $variants[] = self::pathOf($res);
        }
        if (empty($variants)) {
            return null;
        }
        return [
            "severity" => $severity,
            "detail" => ["variants" => $variants, "markers" => [$needle], "note" => $note],
        ];
    }

    private static function isSuccess(array $res): bool
    {
        return $res["status"] !== null && $res["status"] >= 200 && $res["status"] < 300;
    }

    private static function pathOf(array $res): string
    {
        $path = parse_url($res["url"], PHP_URL_PATH);
        return is_string($path) && $path !== "" ? $path : $res["url"];
    }
}

<?php
declare(strict_types=1);

class EnvFile
{
    public const REDACTED = "[redacted]";

    public static function parse(string $raw): array
    {
        $env = [];
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            $line = trim((string) $line);
            if ($line === "" || $line[0] === "#") {
                continue;
            }
            if (str_starts_with($line, "export ")) {
                $line = trim(substr($line, 7));
            }
            $eq = strpos($line, "=");
            if ($eq === false || $eq === 0) {
                continue;
            }
            $key = trim(substr($line, 0, $eq));
            if (!self::validKey($key)) {
                continue;
            }
            $env[$key] = self::parseValue(trim(substr($line, $eq + 1)));
        }
        return $env;
    }

    public static function parseFile(string $path): ?array
    {
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        $raw = file_get_contents($path);
        if ($raw === false) {
            return null;
        }
        return self::parse($raw);
    }

    public static function validKey(string $key): bool
    {
        return preg_match('/^[A-Za-z_][A-Za-z0-9_.]*$/', $key) === 1;
    }

    public static function parseValue(string $raw): string
    {
        if ($raw === "") {
            return "";
        }
        $first = $raw[0];
        if ($first === '"' || $first === "'") {
            return self::stripQuotes($raw, $first);
        }
        $hash = strpos($raw, " #");
        if ($hash !== false) {
            $raw = rtrim(substr($raw, 0, $hash));
        }
        return $raw;
    }

    private static function stripQuotes(string $raw, string $quote): string
    {
        $out = "";
        $len = strlen($raw);
        for ($i = 1; $i < $len; $i++) {
            $ch = $raw[$i];
            if ($quote === '"' && $ch === "\\") {
                $i++;
                if ($i >= $len) {
                    break;
                }
                $esc = $raw[$i];
                $map = ["n" => "\n", "t" => "\t", "r" => "\r", '"' => '"', "\\" => "\\"];
                $out .= $map[$esc] ?? ("\\" . $esc);
                continue;
            }
            if ($ch === $quote) {
                return $out;
            }
            $out .= $ch;
        }
        return $out;
    }

    public static function keyNames(array $env): array
    {
        $keys = array_map("strval", array_keys($env));
        sort($keys, SORT_STRING);
        return $keys;
    }

    public static function redact(array $env): array
    {
        $out = [];
        foreach ($env as $key => $value) {
            $out[$key] = self::REDACTED;
        }
        return $out;
    }

    public static function sensitive(string $key): bool
    {
        $up = strtoupper($key);
        foreach (["PASSWORD", "SECRET", "TOKEN", "APP_KEY", "DB_", "MAIL_", "AWS_", "REDIS_", "STRIPE_", "PUSHER_", "JWT_", "OAUTH_", "API_KEY"] as $needle) {
            if (str_contains($up, $needle)) {
                return true;
            }
        }
        return false;
    }

    public static function format(string $value): string
    {
        if ($value === "") {
            return "empty";
        }
        if (str_starts_with($value, "base64:")) {
            $payload = substr($value, 7);
            if ($payload !== "" && base64_decode($payload, true) !== false) {
                return "base64";
            }
            return "base64-malformed";
        }
        if (ctype_digit($value)) {
            return "numeric";
        }
        if (preg_match('/^[0-9a-f]+$/i', $value) === 1) {
            return "hex";
        }
        return "opaque";
    }

    public static function profile(string $key, string $value): array
    {
        return [
            "key" => $key,
            "format" => self::format($value),
            "length" => strlen($value),
            "sensitive" => self::sensitive($key),
        ];
    }

    public static function profiles(array $env): array
    {
        $out = [];
        foreach ($env as $key => $value) {
            $out[] = self::profile((string) $key, (string) $value);
        }
        usort($out, static fn(array $a, array $b): int => strcmp($a["key"], $b["key"]));
        return $out;
    }
}

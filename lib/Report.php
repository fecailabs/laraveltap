<?php
declare(strict_types=1);

class Report
{
    public static function build(string $target, array $results, string $version, float $startedAt): array
    {
        $summary = ["hits" => 0, "miss" => 0, "err" => 0, "high" => 0, "medium" => 0, "low" => 0, "info" => 0];
        foreach ($results as $row) {
            if ($row["status"] === "HIT") {
                $summary["hits"]++;
            } elseif ($row["status"] === "MISS") {
                $summary["miss"]++;
            } else {
                $summary["err"]++;
            }
            if ($row["status"] === "HIT") {
                $sev = strtolower((string) $row["severity"]);
                if (array_key_exists($sev, $summary)) {
                    $summary[$sev]++;
                }
            }
        }
        $failed = $summary["high"] > 0;
        return [
            "tool" => "laraveltap",
            "version" => $version,
            "mode" => "probe",
            "target" => $target,
            "started" => gmdate("c", (int) $startedAt),
            "finished" => gmdate("c"),
            "checks" => $results,
            "summary" => $summary,
            "verdict" => $failed ? "FAIL" : "PASS",
            "exit" => $failed ? 1 : 0,
            "notes" => [
                "secret values are never printed, only key names",
                "ignition-health is detection only: no exploit payloads are sent",
                "authorised testing only",
            ],
        ];
    }

    public static function renderText(array $report, bool $color = false, bool $quiet = false): string
    {
        $lines = [];
        if (!$quiet) {
            $lines[] = $report["tool"] . " " . $report["version"] . " - laravel application misconfiguration prober (authorised testing only)";
            $lines[] = "target: " . $report["target"];
            $lines[] = "started: " . $report["started"] . "  finished: " . $report["finished"];
            $lines[] = "";
            $lines[] = str_pad("CHECK", 17) . str_pad("STATUS", 8) . str_pad("SEV", 8) . "EVIDENCE";
        }
        foreach ($report["checks"] as $row) {
            if ($quiet && $row["status"] === "MISS") {
                continue;
            }
            $line = str_pad($row["id"], 17) . str_pad($row["status"], 8) . str_pad((string) $row["severity"], 8) . self::evidence($row);
            $lines[] = $color ? self::paint($line, (string) $row["status"], (string) $row["severity"]) : $line;
        }
        $s = $report["summary"];
        $lines[] = "";
        $lines[] = "summary: " . $s["hits"] . " hit, " . $s["miss"] . " miss, " . $s["err"] . " err | high " . $s["high"] . ", medium " . $s["medium"] . ", low " . $s["low"] . ", info " . $s["info"];
        if ($report["verdict"] === "FAIL") {
            $verdict = "verdict: FAIL - high severity findings present, exit code 1";
            $lines[] = $color ? "\033[31;1m" . $verdict . "\033[0m" : $verdict;
        } else {
            $verdict = "verdict: PASS - no high severity findings";
            $lines[] = $color ? "\033[32;1m" . $verdict . "\033[0m" : $verdict;
        }
        if (!$quiet) {
            foreach ($report["notes"] ?? [] as $note) {
                $lines[] = "note: " . $note;
            }
        }
        return implode("\n", $lines) . "\n";
    }

    public static function renderJson(array $report): string
    {
        return json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    }

    public static function renderRegistry(array $registry): string
    {
        $lines = [
            "laraveltap checks registry",
            "",
            str_pad("ID", 17) . str_pad("SEV", 8) . str_pad("METHOD", 8) . "WHAT",
        ];
        foreach ($registry as $check) {
            $lines[] = str_pad($check["id"], 17) . str_pad($check["severity"], 8) . str_pad($check["method"], 8) . $check["title"];
            $lines[] = str_pad("", 17) . str_pad("", 8) . str_pad("", 8) . "paths: " . self::registryPaths($check);
        }
        $lines[] = "";
        $lines[] = "probe exits 1 when any HIGH severity check hits";
        $lines[] = "ignition-health is detection only: no exploit payloads are sent";
        return implode("\n", $lines) . "\n";
    }

    public static function renderEnvParse(array $profiles, string $file): string
    {
        $lines = [
            "envparse: " . $file . " (" . count($profiles) . " keys, all values redacted)",
            "",
            str_pad("KEY", 26) . str_pad("FORMAT", 18) . str_pad("LEN", 7) . "SENSITIVE",
        ];
        foreach ($profiles as $p) {
            $lines[] = str_pad($p["key"], 26) . str_pad($p["format"], 18) . str_pad((string) $p["length"], 7) . ($p["sensitive"] ? "yes" : "-");
        }
        return implode("\n", $lines) . "\n";
    }

    public static function envParseJson(string $file, array $profiles): array
    {
        return [
            "tool" => "laraveltap",
            "mode" => "envparse",
            "file" => $file,
            "count" => count($profiles),
            "keys" => $profiles,
            "note" => "values redacted by design, only key names and format flags are shown",
        ];
    }

    private static function registryPaths(array $check): string
    {
        if (!empty($check["notfound"])) {
            return "one random non existent path";
        }
        if (empty($check["paths"])) {
            return "derived from env-exposure findings";
        }
        return implode(" ", $check["paths"]);
    }

    private static function evidence(array $row): string
    {
        $d = $row["detail"];
        $parts = [];
        if (!empty($d["variants"])) {
            $parts[] = implode(", ", $d["variants"]);
        }
        if (isset($d["endpoint"])) {
            $parts[] = $d["endpoint"];
        }
        if (isset($d["path"])) {
            $parts[] = "path " . $d["path"];
        }
        if (!empty($d["keys"])) {
            $keys = $d["keys"];
            $shown = implode(", ", array_slice($keys, 0, 8));
            if (count($keys) > 8) {
                $shown .= " +" . (count($keys) - 8) . " more";
            }
            $parts[] = "keys: " . $shown;
        }
        if (isset($d["code"])) {
            $parts[] = $d["code"];
        }
        if (isset($d["format"])) {
            $parts[] = "format=" . $d["format"];
        }
        if (isset($d["length"])) {
            $parts[] = "length=" . $d["length"];
        }
        if (!empty($d["matched"])) {
            $parts[] = "matched: " . implode(", ", $d["matched"]);
        }
        if (!empty($d["markers"])) {
            $parts[] = "markers: " . implode(", ", $d["markers"]);
        }
        if (isset($d["flag"])) {
            $parts[] = "json flag: " . $d["flag"];
        }
        if (isset($d["note"])) {
            $parts[] = $d["note"];
        }
        if (empty($parts)) {
            return "-";
        }
        return implode(" | ", $parts);
    }

    private static function paint(string $line, string $status, string $severity): string
    {
        $code = match (true) {
            $status === "ERR" => "\033[31m",
            $severity === "HIGH" => "\033[31m",
            $severity === "MEDIUM" => "\033[33m",
            $severity === "INFO" => "\033[36m",
            $status === "MISS" => "\033[90m",
            default => "",
        };
        return $code === "" ? $line : $code . $line . "\033[0m";
    }
}

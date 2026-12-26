<?php
declare(strict_types=1);

class Probe
{
    private const MAX_BODY = 8388608;

    private float $timeout;
    private string $userAgent;
    private int $maxRedirects;

    public function __construct(float $timeout = 10.0, string $userAgent = "laraveltap/0.1.0", int $maxRedirects = 3)
    {
        $this->timeout = max(0.2, $timeout);
        $this->userAgent = $userAgent;
        $this->maxRedirects = max(0, $maxRedirects);
    }

    public function get(string $url): array
    {
        $context = stream_context_create(["http" => [
            "method" => "GET",
            "header" => "User-Agent: " . $this->userAgent . "\r\nAccept: */*\r\nConnection: close\r\n",
            "timeout" => $this->timeout,
            "follow_location" => 1,
            "max_redirects" => $this->maxRedirects,
            "ignore_errors" => true,
        ]]);
        $error = null;
        set_error_handler(function (int $severity, string $message) use (&$error): bool {
            if ($error === null) {
                $error = $message;
            }
            return true;
        });
        $body = file_get_contents($url, false, $context);
        restore_error_handler();
        if ($body === false) {
            return ["url" => $url, "status" => null, "headers" => [], "body" => "", "error" => $error ?? "request failed"];
        }
        $headers = self::parseHeaderList($http_response_header ?? []);
        return ["url" => $url, "status" => $headers["@status"], "headers" => $headers, "body" => $body, "error" => null];
    }

    public function getMany(array $urls, int $concurrency): array
    {
        $concurrency = max(1, min(32, $concurrency));
        $results = [];
        $queue = [];
        foreach ($urls as $url) {
            $target = self::parseUrl($url);
            if ($target === null) {
                $results[$url] = ["url" => $url, "status" => null, "headers" => [], "body" => "", "error" => "invalid target url"];
                continue;
            }
            $queue[$url] = $target;
        }
        $active = [];
        while (!empty($queue) || !empty($active)) {
            while (!empty($queue) && count($active) < $concurrency) {
                $url = array_key_first($queue);
                $target = $queue[$url];
                unset($queue[$url]);
                $sock = $this->connect($target);
                if ($sock === null) {
                    $results[$url] = ["url" => $url, "status" => null, "headers" => [], "body" => "", "error" => "connect failed to " . $target["host"] . ":" . $target["port"]];
                    continue;
                }
                $request = "GET " . $target["path"] . " HTTP/1.1\r\n"
                    . "Host: " . $target["hostheader"] . "\r\n"
                    . "User-Agent: " . $this->userAgent . "\r\n"
                    . "Accept: */*\r\n"
                    . "Connection: close\r\n\r\n";
                fwrite($sock, $request);
                stream_set_blocking($sock, false);
                $active[$url] = ["sock" => $sock, "buf" => "", "deadline" => microtime(true) + $this->timeout];
            }
            if (empty($active)) {
                break;
            }
            $read = [];
            foreach ($active as $url => $rec) {
                $read[$url] = $rec["sock"];
            }
            $write = null;
            $except = null;
            $count = @stream_select($read, $write, $except, 0, 250000);
            if ($count === false) {
                break;
            }
            foreach (array_keys($read) as $url) {
                if (!isset($active[$url])) {
                    continue;
                }
                $chunk = @fread($active[$url]["sock"], 65536);
                if ($chunk === false || $chunk === "") {
                    $this->finishActive($active, $results, $url);
                    continue;
                }
                $active[$url]["buf"] .= $chunk;
                if (strlen($active[$url]["buf"]) > self::MAX_BODY) {
                    $this->finishActive($active, $results, $url);
                }
            }
            foreach (array_keys($active) as $url) {
                if (microtime(true) > $active[$url]["deadline"]) {
                    $this->finishActive($active, $results, $url, "timeout after " . $this->timeout . "s");
                }
            }
        }
        foreach ($results as $url => $res) {
            if (in_array($res["status"], [301, 302, 303, 307, 308], true) && isset($res["headers"]["location"])) {
                $location = $res["headers"]["location"];
                if (!str_contains($location, "://")) {
                    $location = self::resolveLocation($url, $location);
                }
                if ($location !== $url) {
                    $followed = $this->get($location);
                    $followed["url"] = $url;
                    $results[$url] = $followed;
                }
            }
        }
        return $results;
    }

    private function connect(array $target)
    {
        $remote = ($target["scheme"] === "https" ? "ssl://" : "tcp://") . $target["host"] . ":" . $target["port"];
        $context = stream_context_create(["ssl" => [
            "verify_peer" => false,
            "verify_peer_name" => false,
            "allow_self_signed" => true,
        ]]);
        return @stream_socket_client($remote, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
    }

    private function finishActive(array &$active, array &$results, string $url, ?string $error = null): void
    {
        $rec = $active[$url];
        @fclose($rec["sock"]);
        unset($active[$url]);
        if ($error !== null) {
            $results[$url] = ["url" => $url, "status" => null, "headers" => [], "body" => "", "error" => $error];
            return;
        }
        $results[$url] = self::parseResponse($rec["buf"], $url);
    }

    public static function parseUrl(string $url): ?array
    {
        $parts = parse_url($url);
        if ($parts === false || !isset($parts["scheme"], $parts["host"]) || !in_array($parts["scheme"], ["http", "https"], true)) {
            return null;
        }
        $scheme = strtolower($parts["scheme"]);
        $port = $parts["port"] ?? ($scheme === "https" ? 443 : 80);
        $path = $parts["path"] ?? "/";
        if (isset($parts["query"])) {
            $path .= "?" . $parts["query"];
        }
        $hostheader = $parts["host"];
        if (!in_array($port, [80, 443], true) || isset($parts["port"])) {
            $hostheader .= ":" . $port;
        }
        return ["scheme" => $scheme, "host" => $parts["host"], "port" => $port, "path" => $path, "hostheader" => $hostheader];
    }

    public static function resolveLocation(string $url, string $location): string
    {
        $parts = parse_url($url);
        if ($parts === false || !isset($parts["scheme"], $parts["host"])) {
            return $location;
        }
        $base = $parts["scheme"] . "://" . $parts["host"] . (isset($parts["port"]) ? ":" . $parts["port"] : "");
        if (str_starts_with($location, "/")) {
            return $base . $location;
        }
        $path = preg_replace('#/[^/]*$#', "/", $parts["path"] ?? "/");
        return $base . $path . $location;
    }

    public static function parseHeaderList(array $lines): array
    {
        $headers = [];
        $status = null;
        foreach ($lines as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#i', $line, $m) === 1) {
                $status = (int) $m[1];
                $headers = [];
                continue;
            }
            $pos = strpos($line, ":");
            if ($pos === false) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $pos)));
            $value = trim(substr($line, $pos + 1));
            if (isset($headers[$name])) {
                $headers[$name] .= "\n" . $value;
            } else {
                $headers[$name] = $value;
            }
        }
        $headers["@status"] = $status;
        return $headers;
    }

    public static function parseResponse(string $raw, string $url): array
    {
        $pos = strpos($raw, "\r\n\r\n");
        $head = $pos === false ? $raw : substr($raw, 0, $pos);
        $body = $pos === false ? "" : substr($raw, $pos + 4);
        $headers = self::parseHeaderList(explode("\r\n", $head));
        $status = $headers["@status"];
        if (isset($headers["transfer-encoding"]) && stripos($headers["transfer-encoding"], "chunked") !== false) {
            $body = self::dechunk($body);
        } elseif (isset($headers["content-length"])) {
            $length = (int) $headers["content-length"];
            if ($length >= 0 && strlen($body) > $length) {
                $body = substr($body, 0, $length);
            }
        }
        return ["url" => $url, "status" => $status, "headers" => $headers, "body" => $body, "error" => $status === null ? "no http response" : null];
    }

    public static function dechunk(string $body): string
    {
        $out = "";
        while (true) {
            $nl = strpos($body, "\r\n");
            if ($nl === false) {
                break;
            }
            $length = hexdec(trim(substr($body, 0, $nl)));
            if ($length <= 0) {
                break;
            }
            $out .= substr($body, $nl + 2, (int) $length);
            $body = substr($body, $nl + 2 + (int) $length + 2);
        }
        return $out;
    }
}

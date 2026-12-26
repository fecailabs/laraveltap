# laraveltap

Laravel application misconfiguration prober for authorised web assessments: env exposure,
debug mode, telescope, horizon, storage and ignition checks.

laraveltap is a single dependency-free PHP 8 CLI tool. It sends plain GET requests to a
web target and reports which Laravel-specific misconfigurations are publicly reachable.
It never prints secret values: when a `.env` file is exposed, only the key names are
reported, with values redacted by design.

## Scope and authorisation

laraveltap is for authorised security testing and research only. Only use it against
systems you own or are explicitly permitted to assess. The tool performs passive
detection with GET requests and sends no exploit payloads of any kind.

## Install

```bash
git clone https://github.com/fecailabs/laraveltap && cd laraveltap
php bin/laraveltap -h
```

Requires PHP 8. No composer, no extensions beyond the standard stream wrappers.

## Modes

### probe

Run all misconfiguration checks against a target:

```bash
php bin/laraveltap probe http://target.example:8000
php bin/laraveltap probe http://target.example:8000 --checks env-exposure,debug-mode
php bin/laraveltap probe http://target.example:8000 --json -o report.json -c 4 -t 5
```

Exit code is `1` when any HIGH severity check hits, `0` on a clean run, `2` on usage
or configuration errors.

### envparse

Offline `.env` parsing for triage: key names, format flags and value lengths only,
values are redacted:

```bash
php bin/laraveltap envparse -f leaky.env
php bin/laraveltap envparse -f leaky.env --json
```

### list

Show the checks registry:

```bash
php bin/laraveltap list
php bin/laraveltap list --json
```

## Flags

| Flag | Description |
| --- | --- |
| `-c N` | concurrent requests, default 6 |
| `-t N` | per-request timeout in seconds, default 10 |
| `--checks CSV` | run only the listed check ids |
| `--user-agent S` | override the user agent header |
| `--json` | machine readable JSON output |
| `-o FILE` | also write the report to FILE |
| `-q` | quiet: suppress banner and MISS rows |
| `-nc` | disable ANSI colors |
| `-version` | print version |
| `-h` | help |

## Checks registry

| Id | Severity | Paths | Detects |
| --- | --- | --- | --- |
| `env-exposure` | HIGH | `/.env`, `/.env.bak`, `/.env.old`, `/.env.save`, `/config/.env`, `/core/.env`, `/api/.env`, `/backend/.env` | `.env` served back (body contains `APP_KEY=`, `APP_NAME=` or `DB_PASSWORD=`), reports variant path and parsed key names, values never printed |
| `appkey-leak` | INFO | derived from env-exposure | `APP_KEY` length and format (`base64:` prefix validation) as `KEYFORMAT-INFO`, value withheld |
| `debug-mode` | MEDIUM | one random non existent path | Laravel stack trace markers (Whoops, `vendor/laravel`, Ignition UI) on a 404 |
| `telescope` | HIGH | `/_telescope`, `/telescope` | Telescope dashboard with asset marker on 200 |
| `horizon` | MEDIUM | `/horizon` | Horizon dashboard marker on 200 |
| `storage-open` | MEDIUM | `/storage/`, `/storage/kits` | directory listing markers (`Index of /`, parent directory links) |
| `ignition-health` | HIGH | `/_ignition/health-check` | 200 with `{"can": ...}` JSON. Detection only: laraveltap sends no exploit payloads to ignition endpoints |

## Example output

```text
laraveltap 0.1.0 - laravel application misconfiguration prober (authorised testing only)
target: http://127.0.0.1:8081
started: 2026-12-26T12:00:00+00:00  finished: 2026-12-26T12:00:00+00:00

CHECK            STATUS  SEV     EVIDENCE
env-exposure     HIT     HIGH    /.env | keys: APP_DEBUG, APP_ENV, APP_KEY, APP_NAME, ... | note: key names only, secret values are never printed
appkey-leak      HIT     INFO    KEYFORMAT-INFO | format=base64 | length=51 | note: APP_KEY format validated from env exposure, value withheld
debug-mode       HIT     MEDIUM  path /ltap9f2c1a... | markers: vendor/laravel
telescope        MISS    MEDIUM  -
horizon          MISS    MEDIUM  -
storage-open     MISS    MEDIUM  -
ignition-health  MISS    HIGH    -

summary: 3 hit, 4 miss, 0 err | high 1, medium 1, low 0, info 1
verdict: FAIL - high severity findings present, exit code 1
```

## Redaction policy

- Values of discovered secrets are never printed, stored in reports or returned in
  JSON. Only key names, format flags (`base64`, `hex`, `numeric`, `opaque`) and value
  lengths are reported.
- The `envparse` mode applies the same policy offline: quoting, comments and escapes
  are parsed, values are replaced by `[redacted]` style output.
- `ignition-health` is detection only and never sends exploit payloads.

## How it works

- HTTP is implemented over `file_get_contents` with an `http` stream context
  (redirects followed, response headers parsed); no composer packages.
- The default `-c 6` runs a real concurrent request pool over non blocking sockets
  with `stream_select`, per-request deadlines and chunked transfer decoding.
- Reports are rendered as text tables or JSON (`--json`), suitable for CI pipelines.

## Development

```bash
php -l bin/laraveltap lib/*.php tests/*.php
php tests/runtests.php
```

The test suite starts throwaway `php -S` fixture servers with `proc_open`, serves
fixture `.env` and dashboard marker pages, runs the real CLI against them, asserts
exit codes, redaction guarantees and JSON schemas, and terminates every server
process afterwards.

## License

MIT, see [LICENSE](LICENSE).

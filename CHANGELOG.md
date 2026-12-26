# Changelog

## 0.1.0 - 2026-12-26

Initial release.

### Added

- `probe` mode running seven Laravel misconfiguration checks: `env-exposure`,
  `appkey-leak`, `debug-mode`, `telescope`, `horizon`, `storage-open`,
  `ignition-health`, with verdict table and exit code 1 on any HIGH hit.
- Built-in redaction: exposed `.env` values are never printed, only key names,
  format flags and value lengths; `APP_KEY` validated as `KEYFORMAT-INFO`.
- `ignition-health` is detection only, no exploit payloads are sent.
- `envparse` mode for offline `.env` triage: key names, quoted/comment parsing,
  format flags (`base64`, `hex`, `numeric`, `opaque`), values redacted.
- `list` mode showing the checks registry (`--json` supported).
- HTTP engine over `file_get_contents` with `http` stream context plus a
  concurrent non-blocking socket pool (`-c`, default 6) with per-request
  deadlines and chunked transfer decoding.
- Flags: `-c`, `-t`, `--checks`, `--user-agent`, `--json`, `-o`, `-q`, `-nc`,
  `-version`, `-h`.
- Evidence-based test suite against throwaway `php -S` fixture servers
  (`proc_open` lifecycle, exit code, JSON schema and redaction assertions).

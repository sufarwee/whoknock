# whoknocks

View-only, 100% local network connection viewer for **macOS** and **Windows** (Go stdlib single binary, no admin/sudo required).

Shows which apps connect **Out ->** to which remote hosts, and which remote hosts connect **In <-** to which app, without admin/sudo privileges.

## Build & Run (Go)

```bash
# Build native binary
go build -o whoknocks .

# Or run directly without building
go run .
```

### Cross-Compile

```bash
# macOS (Apple Silicon / Intel)
GOOS=darwin GOARCH=arm64 go build -o whoknocks-darwin-arm64 .
GOOS=darwin GOARCH=amd64 go build -o whoknocks-darwin-amd64 .

# Windows (x86_64)
GOOS=windows GOARCH=amd64 go build -o whoknocks-windows-amd64.exe .
```

## Usage

```bash
# Default CLI summary table (one row per app)
./whoknocks

# List every connection (Out / In / LISTEN) for an app
./whoknocks --detail rapportd

# Refresh CLI table every 2 seconds (Ctrl+C to stop)
./whoknocks --watch

# Start local 127.0.0.1 web viewer (live SSE + /api fallback)
./whoknocks --web

# Start web viewer without auto-opening browser
./whoknocks --web --no-open

# Skip reverse DNS lookups
./whoknocks --no-dns

# Log snapshots to ~/.whoknocks/log.jsonl (e.g., leave running overnight)
./whoknocks --watch --log

# Summarize what connected in the last 24 hours
./whoknocks --since 24h
```

## Data Sources (No Admin/Sudo)

- **macOS:** `lsof -nP -i +c 0` (active TCP `ESTABLISHED` and `LISTEN` sockets) + `nettop -P -L 1 -x` (per-PID cumulative bytes in/out).
- **Windows:** PowerShell `Get-NetTCPConnection` + `Get-Process`, with automatic fallback to `netstat -ano` + `tasklist`. Per-process byte counts are not available without admin and are shown as `n/a`.
- **Direction:** An `ESTABLISHED` socket is marked `In <-` when its local port matches a `LISTEN` port of the same PID; everything else is marked `Out ->`.
- **Reverse DNS:** Concurrent cached resolver with TTL (`5m` positive, `1m` negative) and strict `1s` timeout (`--no-dns` to skip).
- **Web UI:** Self-contained HTML embedded via `go:embed`, bound strictly to `127.0.0.1:0`, `GET`-only (`/` HTML, `/api` JSON, `/events` SSE; `405` on non-GET).

## Limits

- Polling misses short-lived connections.
- Remote hostnames are often CDN/cloud names; the app name is the reliable part.
- Connections dropped by the firewall are not visible.
- Windows has no per-process byte counts without admin (shown as `n/a`).
- View-only: never blocks, kills, or modifies anything; no telemetry; the web server binds strictly to `127.0.0.1` with `GET`-only endpoints.

## Tests

```bash
# Go test suite (with race detector)
go test -v -race ./...

# Phase 1 Python prototype tests
python3 -m unittest -v test_whoknocks.py
```

*(Phase 1 Python 3 prototype is preserved in `whoknocks.py` and `test_whoknocks.py`.)*

## License & Author

- **License:** [MIT](LICENSE)
- **Author:** Sufarwee Dunyamat (**SufarweeDeDev**) — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

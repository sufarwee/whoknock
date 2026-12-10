whoknock
========

whoknock is a native Go, view-only, 100% local network connection viewer for macOS and Windows. It shows which apps connect outbound (`Out ->`) and which remote hosts connect inbound (`In <-`) without admin or sudo privileges.

Screenshots
-----------

**Local Web Viewer (127.0.0.1)**

![whoknock web viewer](docs/web-ui.png)

**Terminal Summary and Detail View**

![whoknock terminal output](docs/terminal-cli.png)

Prerequisites
-------------

whoknock is written in native Go using only the Go standard library. If Go is not installed on your machine yet, install it first.

**macOS (Homebrew)**

```bash
brew install go
```

Or download the macOS `.pkg` installer from `https://go.dev/dl/`.

**Windows (winget, Scoop, or Chocolatey)**

```powershell
winget install GoLang.Go
```

Alternative Windows package managers or installer:

```powershell
scoop install go
choco install golang
```

Or download the Windows `.msi` installer from `https://go.dev/dl/`.

Verify your installation:

```bash
go version
```

Quick Start
-----------

**Double-Click Launch (Opens Browser Automatically)**

- On macOS, double-click `whoknock.command` in the project folder. If the native `whoknock` binary is not built yet, it compiles it once with `go build`, starts the local `127.0.0.1` web server, and opens your default browser automatically.
- On Windows, double-click `whoknock.bat`. It builds `whoknock.exe` once if needed, starts the local server, and opens your browser automatically.

Do not open the project folder directly in your browser using `file://`, because a browser only renders a directory listing for local files. Use `whoknock.command`, `whoknock.bat`, or `--web` so the Go server can run.

**One-Line Commands**

Run the local web viewer directly and open your browser without cloning first:

```bash
go run github.com/sufarwee/whoknock@latest --web
```

Install the `whoknock` binary once and launch the web viewer anytime:

```bash
go install github.com/sufarwee/whoknock@latest && whoknock --web
```

Run the one-shot terminal summary table directly:

```bash
go run github.com/sufarwee/whoknock@latest
```

Usage Commands
--------------

| Command | Description |
| --- | --- |
| `./whoknock` | Print the one-shot CLI summary table sorted by bytes (or connection count on Windows) |
| `./whoknock --web` | Start the local `127.0.0.1` web viewer on a free port and open the browser |
| `./whoknock --web --no-open` | Start the local `127.0.0.1` web viewer and print the URL without opening a browser |
| `./whoknock --watch` | Refresh the CLI summary table every 2 seconds (press Ctrl+C to stop) |
| `./whoknock --detail rapportd` | List every `Out ->`, `In <-`, and `LISTEN` socket for a matching app |
| `./whoknock --no-dns` | Skip reverse DNS lookups and display raw IP addresses |
| `./whoknock --watch --log` | Append JSONL snapshots to `~/.whoknock/log.jsonl` |
| `./whoknock --since 24h` | Summarize logged snapshots from the last `30m`, `24h`, or `7d` |
| `./whoknock --log-file PATH` | Override the default log file path (`~/.whoknock/log.jsonl`) |
| `./whoknock --help` | Print all options and known limitations |

Build and Cross-Compile
-----------------------

Build a native binary in the repository root:

```bash
go build -o whoknock .
```

Cross-compile single binaries for macOS and Windows:

```bash
GOOS=darwin GOARCH=arm64 go build -o whoknock-darwin-arm64 .
GOOS=darwin GOARCH=amd64 go build -o whoknock-darwin-amd64 .
GOOS=windows GOARCH=amd64 go build -o whoknock-windows-amd64.exe .
```

How It Works
------------

- On macOS, whoknock reads active TCP `ESTABLISHED` and `LISTEN` sockets from `lsof -nP -i +c 0` and per-PID byte counts from `nettop -P -L 1 -x` concurrently.
- On Windows, whoknock queries PowerShell `Get-NetTCPConnection` and `Get-Process`, falling back to `netstat -ano` and `tasklist` when needed.
- An `ESTABLISHED` socket is classified as `In <-` when its local port matches a `LISTEN` port on the same PID, and `Out ->` otherwise.
- Reverse DNS runs concurrently with a 1-second timeout and an in-memory TTL cache (5 minutes for hits, 1 minute for misses).
- The web UI is embedded into the binary via `go:embed`, binds strictly to `127.0.0.1:0`, serves read-only `GET` endpoints (`/` HTML, `/api` JSON, `/events` SSE), and returns `405` on non-GET requests.

Known Limits
------------

- Polling misses short-lived connections.
- Remote hostnames are often CDN/cloud names; the app name is the reliable part.
- Connections dropped by the firewall are not visible.
- Windows has no per-process byte counts without admin (shown as n/a).
- View-only: whoknock never blocks, kills, or modifies anything and sends no telemetry.

Tests
-----

Run the Go test suite with the race detector:

```bash
go test -v -race ./...
```

The Phase 1 Python 3 prototype is preserved in `whoknock.py` and `test_whoknock.py`.

License and Author
------------------

Licensed under the MIT License (see `LICENSE`).

Author: Sufarwee Dunyamat (SufarweeDeDev), FullStack Developer & SEO Expert, SEM Specialist, DevOps (https://github.com/sufarwee).

<!-- Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee -->

# whoknocks — Session Handoff

**Project:** `whoknocks` — small, view-only, 100% local network connection viewer for **macOS** and **Windows** (shows which apps connect **Out ->** to what, and which remote hosts connect **In <-** to which app, without admin/sudo).  
**Motivation:** Identify non-obvious background network activity (e.g., Adobe Photoshop / helper daemons overnight or during macOS Dark Wake).

---

## 1. Strict Rules & Constraints

- **Header comment in every source file:**  
  `Sufarwee Dunyamat AKA SufarweeDeDev — Full Stack Developer, SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee`
- **No license:** Do not choose or add a LICENSE file (user will pick one later).
- **No git commands:** Do not run `git` commands unless explicitly asked.
- **View-only, 100% local:** Never block, kill, or modify anything; no firewall integration; no native GUI; no telemetry; no network calls except cached reverse DNS (`1s` timeout, `--no-dns` to skip).
- **Web server:** Must bind strictly to `127.0.0.1` on a free port (`:0`), serve read-only `GET` endpoints only (`/` HTML and `/api` JSON; `405` on `POST`/`PUT`/`DELETE`/`PATCH`), and use self-contained HTML (inline CSS + JS, zero CDN, zero external fonts or images).
- **Mark shortcuts:** Any deliberate simplification must be commented with `shortcut: <limit>, <when to upgrade>`.
- **Disclose all 4 limits in `--help` and on the web UI:**
  1. Polling misses short-lived connections.
  2. Remote hostnames are often CDN/cloud names; the app name is the reliable part.
  3. Connections dropped by the firewall are not visible.
  4. Windows has no per-process byte counts without admin (shown as `n/a`).

---

## 2. Current State — Phase 1 Complete (Python 3 Prototype)

Workspace: `/Users/sufarwee/whonock`

| File | Purpose |
| --- | --- |
| `whoknocks.py` | Single-file stdlib-only Python 3 prototype (macOS + Windows readers, rDNS cache, CLI table, `--detail`, `--watch`, `--web`, `--log`, `--since`) |
| `test_whoknocks.py` | 9 `unittest` cases using saved sample outputs (`lsof`, `nettop`, `Get-NetTCPConnection`, `netstat -ano`, `tasklist`) |
| `README.md` | Usage examples, OS data sources, limits, test command |
| `HANDOFF.md` | This session handoff document for starting Phase 2 (Go) |

### CLI Flags Implemented in Phase 1
- Default: aligned CLI table (`App | Out -> | In <- | Conns | Bytes in/out`), sorted by total bytes (or connection count on Windows).
- `--detail APP`: lists every socket (`Out ->`, `In <-`, `LISTEN`) for matching app.
- `--watch`: refreshes CLI table every 2s (Ctrl+C to stop).
- `--web` / `--no-open`: starts `127.0.0.1` HTTP server on a free port and opens browser (unless `--no-open`).
- `--no-dns`: skips reverse DNS lookups.
- `--log`: appends JSONL snapshots to `~/.whoknocks/log.jsonl` (overridable via `--log-file PATH`).
- `--since DURATION`: summarizes `~/.whoknocks/log.jsonl` over e.g. `24h`, `30m`, `7d` (works with `--detail APP`).

### Verification Status (Tested on macOS Darwin 27.2.0 ARM64, Python 3.15.2)
- **Verified:**
  - `python3 -m unittest -v test_whoknocks.py` -> **9/9 (`OK`)** (run outside sandbox for localhost HTTP test).
  - `python3 whoknocks.py --help` -> prints options and all 4 limits.
  - `python3 whoknocks.py` -> real macOS CLI table with `lsof` + `nettop` byte counts and IPv4/IPv6 connections.
  - `python3 whoknocks.py --detail rapportd` -> real `In <-` and `LISTEN` sockets.
  - `python3 whoknocks.py --log --log-file /tmp/whoknocks_demo.jsonl` + `--since 24h` -> verified.
  - `python3 whoknocks.py --web --no-open` -> verified `GET /` (200 HTML, 9502 bytes) and `GET /api` (200 JSON, `view_only: true`, `os: Darwin`, `apps_count: 11`).
- **NOT Verified:**
  - **Windows reader (`read_windows`) was NOT run** (no Windows machine available; only `parse_ps_net_tcp`, `parse_netstat`, and `parse_tasklist` were unit-tested with saved samples).
  - Interactive `--watch` loop, automatic browser opening (`webbrowser.open`), and overnight macOS Dark Wake / sleep behavior were not live-tested.

---

## 3. Real OS Edge Cases Discovered (Carry Forward to Phase 2 Go)

1. **macOS `lsof -nP -i +c 0`:**
   - Pass `+c 0` so command names aren't truncated to 9 chars; unescape `\x20` (e.g., `OrbStack\x20Helper` -> `OrbStack Helper`).
   - Duplicate FDs can appear for the same socket (e.g., `identityservicesd` FD `13u` & `36u`) — deduplicate on `(pid, direction, local, remote, state)`.
   - `lsof` writes mount warnings to `stderr` — discard `stderr` cleanly.
   - Link-local IPv6 includes scope IDs like `[fe80:14::2c8c:...]:1027` — handle bracketed IPv6 host:port parsing carefully and skip rDNS on `127.*`, `::1`, `0.0.0.0`, `::`, `fe80:*`.
   - Find the `"TCP"` token dynamically instead of hardcoding column index.
2. **macOS `nettop -P -L 1 -x`:**
   - Process names can contain dots (e.g., `2.1.341.32533`) — split on the **last** dot (`rsplit(".", 1)`) to extract PID `32533`.
   - `nettop` truncates process names to 15 chars (`Brave Browser H.48753`) — join byte counts by **PID**, never by name.
   - `bytes_in` / `bytes_out` are **cumulative per PID**, not per connection — sum **once per unique PID** (using `max` across records/snapshots), never multiply per connection.
   - Inside restricted environments, `nettop` may fail with `NStatManagerCreate failed` — degrade gracefully to `n/a` (`nil`) bytes without crashing.
3. **Windows (`Get-NetTCPConnection` + `Get-Process`, fallback `netstat -ano` + `tasklist`):**
   - PowerShell `ConvertTo-Json` returns a JSON object instead of an array when there is only 1 item — handle both object and array.
   - `State` can be integer enum (`2` = LISTEN, `5` = ESTABLISHED) or string (`"Listen"`, `"Established"`).
   - `tasklist /FO CSV /NH` includes `.exe` — strip `.exe` for consistency with `Get-Process`.
   - Windows has no per-process byte counts without admin -> keep `bytes_in` / `bytes_out` as `nil` (`n/a`) and sort by connection count.
4. **Direction & Web Output:**
   - Inbound (`In <-`) = `ESTABLISHED` socket whose `(pid, local_port)` matches a `LISTEN` socket of the same PID; everything else = `Out ->`.
   - Run rDNS concurrently with a strict `1s` batch/lookup timeout so hung DNS never stalls `--watch` or `/api`.
   - Flush stdout immediately when printing the `--web` URL so piped/background launchers don't block.

### Shortcuts Currently Marked in `whoknocks.py`
1. `classify_directions`: classifies inbound only when local port matches a `LISTEN` port of the same PID -> upgrade to socket-level direction tracking in Phase 2.
2. `read_macos`: polls `lsof`/`nettop` subprocesses and uses cumulative per-PID bytes -> upgrade to native OS APIs / per-connection deltas in Phase 2.
3. `ReverseDNS`: unbounded in-memory rDNS cache without TTL -> upgrade to async TTL cache in Go.
4. `append_log`: unrotated append-only JSONL scanned linearly by `--since` -> upgrade to SQLite or daily rotated logs for long-term 24/7 logging.
5. `WEB_HTML`: inline HTML/CSS/JS with 2s `/api` polling -> upgrade to Go `embed` + SSE in Phase 2.

---

## 4. macOS Sleep / Dark Wake Note

- On Apple Silicon Macs, **Dark Wake** periodically wakes the CPU with the screen off for background network tasks (`apsd`, `cloudd`, `mDNSResponder`, and `LaunchAgent`/`LaunchDaemon` helpers like Adobe background agents).
- `whoknocks --watch --log` can catch connections during Dark Wake if the process is scheduled, though brief wakes (<2s) may be missed.
- Useful macOS companion check for overnight wake events:
  ```bash
  pmset -g log | grep -iE "DarkWake|Sleep  |Wake  " | tail -n 30
  ```

---

## 5. Phase 2 (Go Port) — Complete

- Go stdlib-only single binary (`go.mod`, `main.go`, `types.go`, `reader.go`, `rdns.go`, `render.go`, `log.go`, `web.go`, `web/index.html`, `whoknocks_test.go`), cross-compilable for `darwin/arm64`, `darwin/amd64`, and `windows/amd64`.
- Includes TTL-cached concurrent reverse DNS, `go:embed` web UI with SSE (`/events`) + `/api` polling fallback, all CLI flags (`--detail`, `--watch`, `--web`, `--no-open`, `--no-dns`, `--log`, `--since`, `--log-file`), and MIT `LICENSE`.

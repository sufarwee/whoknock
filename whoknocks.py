# Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee
"""whoknocks: view-only, 100% local network connection viewer for macOS and Windows."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import csv
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import webbrowser

LIMITS = (
    "Polling misses short-lived connections.",
    "Remote hostnames are often CDN/cloud names; the app name is the reliable part.",
    "Connections dropped by the firewall are not visible.",
    "Windows has no per-process byte counts without admin (shown as n/a).",
)

DEFAULT_LOG_PATH = Path.home() / ".whoknocks" / "log.jsonl"
_LSOF_HEX_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)


def unescape_lsof_name(name: str) -> str:
    """Decode lsof \\xHH escapes such as OrbStack\\x20Helper safely."""
    return _LSOF_HEX_RE.sub(lambda m: chr(int(m.group(1), 16)), name)


def split_host_port(addr: str) -> tuple[str, int | None]:
    """Split an endpoint like '[::1]:443', '1.2.3.4:80', or '*:5000' into (host, port)."""
    s = addr.strip()
    if not s:
        return "", None
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            host = s[1:end]
            rest = s[end + 1 :]
            if rest.startswith(":"):
                p = rest[1:]
                return host, int(p) if p.isdigit() else None
            return host, None
    if ":" in s:
        host, p = s.rsplit(":", 1)
        return host, int(p) if p.isdigit() else None
    return s, None


def format_endpoint(host: str, port: int | str | None) -> str:
    """Format host and port, wrapping IPv6 addresses in brackets."""
    h = host.strip()
    if not h:
        return ""
    if ":" in h and not (h.startswith("[") and h.endswith("]")):
        h = f"[{h}]"
    if port is None or port == "":
        return h
    return f"{h}:{port}"


def format_bytes(num: int | None) -> str:
    """Format a byte count into compact human units."""
    if num is None:
        return "n/a"
    val = float(max(0, num))
    for unit in ("B", "K", "M", "G", "T"):
        if val < 1024.0 or unit == "T":
            if unit == "B":
                return f"{int(val)}B"
            return f"{val:.1f}{unit}"
        val /= 1024.0
    return f"{int(num)}B"


def format_bytes_pair(bi: int | None, bo: int | None) -> str:
    """Format an in/out byte pair or 'n/a' when unavailable."""
    if bi is None and bo is None:
        return "n/a"
    return f"{format_bytes(bi)} / {format_bytes(bo)}"


def classify_directions(raw_records: list[dict]) -> list[dict]:
    """Tag LISTEN/in/out and deduplicate repeated socket entries per PID."""
    # shortcut: classifies inbound only when local port matches a LISTEN port of the same PID, upgrade to socket-level direction tracking in Phase 2
    listen_ports: set[tuple[int, int]] = set()
    for rec in raw_records:
        if rec.get("state") == "LISTEN":
            _, port = split_host_port(rec.get("local", ""))
            if port is not None:
                listen_ports.add((rec["pid"], port))

    seen: set[tuple[int, str, str, str, str]] = set()
    out: list[dict] = []
    for rec in raw_records:
        state = rec.get("state", "")
        if state == "LISTEN":
            direction = "listen"
        else:
            _, lport = split_host_port(rec.get("local", ""))
            direction = "in" if (lport is not None and (rec["pid"], lport) in listen_ports) else "out"

        key = (rec["pid"], direction, rec.get("local", ""), rec.get("remote", ""), state)
        if key in seen:
            continue
        seen.add(key)
        item = dict(rec)
        item["direction"] = direction
        out.append(item)
    return out


def run_cmd(args: list[str], timeout: float = 8.0) -> tuple[int, str] | None:
    """Run a local command safely, returning (returncode, stdout) or None on failure."""
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        text = proc.stdout.decode("utf-8", errors="replace")
        return proc.returncode, text
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError):
        return None


def parse_lsof(text: str) -> list[dict]:
    """Parse `lsof -nP -i +c 0` output into raw connection records."""
    records: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("COMMAND "):
            continue
        parts = line.split()
        if len(parts) < 8 or not parts[1].isdigit():
            continue

        tcp_idx = -1
        for idx in range(5, len(parts) - 2):
            if parts[idx] == "TCP":
                tcp_idx = idx
                break
        if tcp_idx == -1:
            continue

        state_tok = parts[tcp_idx + 2]
        if not (state_tok.startswith("(") and state_tok.endswith(")")):
            continue
        state = state_tok[1:-1].upper()
        if state not in ("ESTABLISHED", "LISTEN"):
            continue

        app = unescape_lsof_name(parts[0])
        pid = int(parts[1])
        name = parts[tcp_idx + 1]
        if state == "ESTABLISHED":
            if "->" not in name:
                continue
            local, remote = name.split("->", 1)
        else:
            local, remote = name, ""

        records.append(
            {
                "app": app,
                "pid": pid,
                "direction": "listen" if state == "LISTEN" else "out",
                "local": local,
                "remote": remote,
                "state": state,
                "bytes_in": None,
                "bytes_out": None,
            }
        )
    return records


def parse_nettop(text: str) -> dict[int, tuple[int, int]] | None:
    """Parse `nettop -P -L 1 -x` CSV output into {pid: (bytes_in, bytes_out)}."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None

    reader = csv.reader(io.StringIO("\n".join(lines)))
    rows = list(reader)
    if not rows:
        return None

    header = [col.strip() for col in rows[0]]
    if "bytes_in" not in header or "bytes_out" not in header:
        return None

    in_idx = header.index("bytes_in")
    out_idx = header.index("bytes_out")
    result: dict[int, tuple[int, int]] = {}

    for row in rows[1:]:
        if len(row) <= max(in_idx, out_idx, 1):
            continue
        proc_col = row[1].strip()
        if "." not in proc_col:
            continue
        _, pid_str = proc_col.rsplit(".", 1)
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        try:
            bi = int(row[in_idx].strip() or "0")
            bo = int(row[out_idx].strip() or "0")
        except ValueError:
            continue
        result[pid] = (bi, bo)

    return result if result else None


def read_macos() -> list[dict]:
    """Read active TCP sockets and per-PID byte counts on macOS without sudo."""
    # shortcut: polls lsof/nettop subprocesses and uses nettop cumulative per-PID bytes, upgrade to native OS APIs and per-connection deltas in Phase 2
    lsof_res = run_cmd(["lsof", "-nP", "-i", "+c", "0"])
    if lsof_res is None:
        return []
    records = parse_lsof(lsof_res[1])

    nettop_res = run_cmd(["nettop", "-P", "-L", "1", "-x"])
    pid_bytes = parse_nettop(nettop_res[1]) if nettop_res is not None else None
    if pid_bytes is not None:
        for rec in records:
            bi, bo = pid_bytes.get(rec["pid"], (0, 0))
            rec["bytes_in"] = bi
            rec["bytes_out"] = bo

    return classify_directions(records)


def _normalize_win_state(val: object) -> str | None:
    if isinstance(val, int):
        if val == 2:
            return "LISTEN"
        if val == 5:
            return "ESTABLISHED"
        return None
    s = str(val).strip().upper()
    if s in ("LISTEN", "LISTENING"):
        return "LISTEN"
    if s == "ESTABLISHED":
        return "ESTABLISHED"
    return None


def parse_ps_net_tcp(text: str) -> list[dict]:
    """Parse PowerShell Get-NetTCPConnection + Get-Process JSON output."""
    s = text.strip()
    if not s:
        return []
    try:
        payload = json.loads(s)
    except json.JSONDecodeError:
        return []

    proc_map: dict[int, str] = {}
    if isinstance(payload, dict) and "connections" in payload:
        conns_raw = payload.get("connections") or []
        procs_raw = payload.get("processes") or []
        if isinstance(procs_raw, dict):
            procs_raw = [procs_raw]
        for p in procs_raw:
            if not isinstance(p, dict):
                continue
            pid_val = p.get("Id")
            name_val = p.get("ProcessName")
            if isinstance(pid_val, int) and name_val:
                proc_map[pid_val] = str(name_val)
    else:
        conns_raw = payload

    if isinstance(conns_raw, dict):
        conns_raw = [conns_raw]
    if not isinstance(conns_raw, list):
        return []

    records: list[dict] = []
    for item in conns_raw:
        if not isinstance(item, dict):
            continue
        state = _normalize_win_state(item.get("State"))
        if state is None:
            continue
        pid_raw = item.get("OwningProcess")
        try:
            pid = int(pid_raw)
        except (TypeError, ValueError):
            continue
        app = str(item.get("ProcessName") or proc_map.get(pid) or f"pid:{pid}")
        local = format_endpoint(str(item.get("LocalAddress") or ""), item.get("LocalPort"))
        if state == "ESTABLISHED":
            remote = format_endpoint(str(item.get("RemoteAddress") or ""), item.get("RemotePort"))
        else:
            remote = ""
        records.append(
            {
                "app": app,
                "pid": pid,
                "direction": "listen" if state == "LISTEN" else "out",
                "local": local,
                "remote": remote,
                "state": state,
                "bytes_in": None,
                "bytes_out": None,
            }
        )
    return records


def parse_tasklist(text: str) -> dict[int, str]:
    """Parse `tasklist /FO CSV /NH` output into {pid: process_name}."""
    mapping: dict[int, str] = {}
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if len(row) < 2:
            continue
        name = row[0].strip()
        pid_str = row[1].strip()
        if not pid_str.isdigit():
            continue
        if name.lower().endswith(".exe"):
            name = name[:-4]
        mapping[int(pid_str)] = name or f"pid:{pid_str}"
    return mapping


def parse_netstat(text: str, pid_names: dict[int, str] | None = None) -> list[dict]:
    """Parse `netstat -ano` TCP output with optional PID->name mapping."""
    names = pid_names or {}
    records: list[dict] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        state = _normalize_win_state(parts[3])
        if state is None:
            continue
        if not parts[4].isdigit():
            continue
        pid = int(parts[4])
        local = parts[1]
        remote = parts[2] if state == "ESTABLISHED" else ""
        records.append(
            {
                "app": names.get(pid, f"pid:{pid}"),
                "pid": pid,
                "direction": "listen" if state == "LISTEN" else "out",
                "local": local,
                "remote": remote,
                "state": state,
                "bytes_in": None,
                "bytes_out": None,
            }
        )
    return records


def read_windows() -> list[dict]:
    """Read active TCP sockets on Windows without admin (no per-process bytes)."""
    ps_script = (
        "$c = Get-NetTCPConnection -State Established,Listen -ErrorAction SilentlyContinue "
        "| Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess; "
        "$p = Get-Process -ErrorAction SilentlyContinue | Select-Object Id,ProcessName; "
        "@{connections=$c;processes=$p} | ConvertTo-Json -Compress -Depth 4"
    )
    ps_res = run_cmd(["powershell", "-NoProfile", "-Command", ps_script], timeout=10.0)
    if ps_res is not None and ps_res[0] == 0 and ps_res[1].strip():
        records = parse_ps_net_tcp(ps_res[1])
        if records:
            return classify_directions(records)

    netstat_res = run_cmd(["netstat", "-ano"], timeout=10.0)
    if netstat_res is None:
        return []
    tasklist_res = run_cmd(["tasklist", "/FO", "CSV", "/NH"], timeout=10.0)
    pid_names = parse_tasklist(tasklist_res[1]) if tasklist_res is not None else {}
    return classify_directions(parse_netstat(netstat_res[1], pid_names))


def read_connections() -> list[dict]:
    """Dispatch OS-specific reader based on platform.system()."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        return read_macos()
    if sys_name == "Windows":
        return read_windows()
    print(f"whoknocks: unsupported OS '{sys_name}' (supports macOS and Windows).", file=sys.stderr)
    return []


def _should_skip_rdns(ip: str) -> bool:
    if not ip or ip in ("*", "0.0.0.0", "::", "::1"):
        return True
    low = ip.lower()
    if low.startswith("127.") or low.startswith("fe80:"):
        return True
    return False


class ReverseDNS:
    """Cached reverse DNS resolver with a per-lookup timeout."""

    # shortcut: unbounded in-memory rDNS cache without TTL using ThreadPoolExecutor(timeout=1s), upgrade to async TTL cache in Go
    def __init__(self, enabled: bool = True, timeout: float = 1.0, lookup_fn=None) -> None:
        self.enabled = enabled
        self.timeout = timeout
        self._lookup_fn = lookup_fn or (lambda ip: socket.gethostbyaddr(ip)[0])
        self._cache: dict[str, str] = {}

    def resolve_many(self, ips: list[str] | set[str]) -> dict[str, str]:
        result: dict[str, str] = {}
        pending: list[str] = []
        for ip in ips:
            if not ip:
                continue
            if not self.enabled or _should_skip_rdns(ip):
                result[ip] = ip
            elif ip in self._cache:
                result[ip] = self._cache[ip]
            elif ip not in pending:
                pending.append(ip)

        if not pending:
            return result

        executor = ThreadPoolExecutor(max_workers=min(8, len(pending)))
        futures = {ip: executor.submit(self._lookup_fn, ip) for ip in pending}
        deadline = time.monotonic() + self.timeout
        try:
            for ip, fut in futures.items():
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    host = fut.result(timeout=remaining)
                    resolved = host.strip() if host and host.strip() else ip
                except (FuturesTimeoutError, OSError, socket.herror, socket.gaierror):
                    resolved = ip
                self._cache[ip] = resolved
                result[ip] = resolved
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        return result


def enrich_hosts(records: list[dict], resolver: ReverseDNS) -> list[dict]:
    """Attach resolved 'host' field to each record without mutating input."""
    remote_ips = {
        split_host_port(r.get("remote", ""))[0]
        for r in records
        if r.get("remote") and r.get("direction") in ("in", "out")
    }
    ip_map = resolver.resolve_many(remote_ips)
    enriched: list[dict] = []
    for rec in records:
        item = dict(rec)
        if item.get("remote"):
            rip, _ = split_host_port(item["remote"])
            item["host"] = ip_map.get(rip, rip)
        else:
            item["host"] = ""
        enriched.append(item)
    return enriched


def aggregate_by_app(records: list[dict]) -> list[dict]:
    """Group enriched connection records by app for CLI table and web API."""
    groups: dict[str, dict] = {}
    for rec in records:
        app = rec["app"]
        grp = groups.setdefault(
            app,
            {
                "app": app,
                "pids": set(),
                "pid_bytes": {},
                "out_counts": Counter(),
                "in_counts": Counter(),
                "out_total": 0,
                "in_total": 0,
                "connections": [],
                "listeners": set(),
            },
        )
        pid = rec["pid"]
        grp["pids"].add(pid)

        bi = rec.get("bytes_in")
        bo = rec.get("bytes_out")
        if bi is not None or bo is not None:
            prev_bi, prev_bo = grp["pid_bytes"].get(pid, (0, 0))
            grp["pid_bytes"][pid] = (max(prev_bi, bi or 0), max(prev_bo, bo or 0))

        direction = rec.get("direction")
        if direction == "listen":
            if rec.get("local"):
                grp["listeners"].add(rec["local"])
            continue

        grp["connections"].append(rec)
        host = rec.get("host") or split_host_port(rec.get("remote", ""))[0] or rec.get("remote", "")
        if direction == "out":
            grp["out_total"] += 1
            if host:
                grp["out_counts"][host] += 1
        elif direction == "in":
            grp["in_total"] += 1
            if host:
                grp["in_counts"][host] += 1

    apps: list[dict] = []
    for grp in groups.values():
        conns = grp["out_total"] + grp["in_total"]
        if conns == 0:
            continue
        if grp["pid_bytes"]:
            total_in = sum(v[0] for v in grp["pid_bytes"].values())
            total_out = sum(v[1] for v in grp["pid_bytes"].values())
        else:
            total_in = None
            total_out = None

        top_out = [h for h, _ in grp["out_counts"].most_common(2)]
        top_in = grp["in_counts"].most_common(1)[0][0] if grp["in_counts"] else ""

        apps.append(
            {
                "app": grp["app"],
                "pids": sorted(grp["pids"]),
                "out_hosts": top_out,
                "out_unique": len(grp["out_counts"]),
                "out_total": grp["out_total"],
                "in_count": grp["in_total"],
                "in_top_host": top_in,
                "conns": conns,
                "bytes_in": total_in,
                "bytes_out": total_out,
                "connections": grp["connections"],
                "listeners": sorted(grp["listeners"]),
            }
        )

    has_bytes = any(a["bytes_in"] is not None or a["bytes_out"] is not None for a in apps)
    if has_bytes:
        apps.sort(
            key=lambda a: (
                -((a["bytes_in"] or 0) + (a["bytes_out"] or 0)),
                -a["conns"],
                a["app"].lower(),
            )
        )
    else:
        apps.sort(key=lambda a: (-a["conns"], a["app"].lower()))
    return apps


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "…"


def _format_out_cell(app_row: dict) -> str:
    hosts = app_row["out_hosts"]
    if not hosts:
        return "-"
    s = ", ".join(hosts)
    extra = app_row["out_unique"] - len(hosts)
    if extra > 0:
        s += f" (+{extra})"
    return s


def _format_in_cell(app_row: dict) -> str:
    cnt = app_row["in_count"]
    if cnt <= 0:
        return "-"
    top = app_row["in_top_host"]
    return f"{cnt} ({top})" if top else str(cnt)


def render_table(apps: list[dict], width: int | None = None) -> str:
    """Render the aligned CLI summary table fitting one screen."""
    if not apps:
        return "(no active connections)"

    term_width = width or shutil.get_terminal_size((100, 24)).columns
    usable = max(72, min(term_width, 118))

    w_conns = 5
    w_bytes = 17
    w_app = max(14, min(22, usable // 5))
    rem = usable - (w_app + w_conns + w_bytes + 12)  # 4 separators of " | " (3 chars each)
    w_out = max(20, int(rem * 0.62))
    w_in = max(14, rem - w_out)

    header = (
        f"{'App':<{w_app}} | "
        f"{'Out ->':<{w_out}} | "
        f"{'In <-':<{w_in}} | "
        f"{'Conns':>{w_conns}} | "
        f"{'Bytes in/out':>{w_bytes}}"
    )
    sep = (
        f"{'-' * w_app}-+-"
        f"{'-' * w_out}-+-"
        f"{'-' * w_in}-+-"
        f"{'-' * w_conns}-+-"
        f"{'-' * w_bytes}"
    )

    lines = [header, sep]
    for row in apps:
        app_s = _truncate(row["app"], w_app)
        out_s = _truncate(_format_out_cell(row), w_out)
        in_s = _truncate(_format_in_cell(row), w_in)
        conns_s = str(row["conns"])
        bytes_s = format_bytes_pair(row["bytes_in"], row["bytes_out"])
        lines.append(
            f"{app_s:<{w_app}} | "
            f"{out_s:<{w_out}} | "
            f"{in_s:<{w_in}} | "
            f"{conns_s:>{w_conns}} | "
            f"{bytes_s:>{w_bytes}}"
        )
    return "\n".join(lines)


def _match_app_records(records: list[dict], app_query: str) -> list[dict]:
    q = app_query.strip().lower()
    if not q:
        return []
    exact = [r for r in records if r["app"].lower() == q]
    if exact:
        return exact
    return [r for r in records if q in r["app"].lower()]


def render_detail(records: list[dict], app_query: str) -> str:
    """List every connection (including LISTEN) for a matching app."""
    matched = _match_app_records(records, app_query)
    if not matched:
        return f"No connections found matching '{app_query}'."

    order = {"out": 0, "in": 1, "listen": 2}
    matched.sort(key=lambda r: (r["app"].lower(), order.get(r["direction"], 9), r["pid"], r["local"], r["remote"]))

    lines = [f"Detail for '{app_query}' ({len(matched)} sockets):"]
    lines.append(f"{'App':<20} | {'Dir':<6} | {'PID':>6} | {'Local':<26} | {'Remote / Host':<34} | {'Bytes in/out':>17}")
    lines.append(f"{'-' * 20}-+-{'-' * 6}-+-{'-' * 6}-+-{'-' * 26}-+-{'-' * 34}-+-{'-' * 17}")
    for r in matched:
        dir_lbl = {"out": "Out ->", "in": "In <-", "listen": "LISTEN"}.get(r["direction"], r["direction"])
        rem = r["remote"] or "-"
        host = r.get("host") or ""
        rem_display = f"{rem} ({host})" if host and host not in rem else rem
        bytes_s = format_bytes_pair(r.get("bytes_in"), r.get("bytes_out"))
        lines.append(
            f"{_truncate(r['app'], 20):<20} | "
            f"{dir_lbl:<6} | "
            f"{r['pid']:>6} | "
            f"{_truncate(r['local'], 26):<26} | "
            f"{_truncate(rem_display, 34):<34} | "
            f"{bytes_s:>17}"
        )
    return "\n".join(lines)


def append_log(records: list[dict], log_path: Path = DEFAULT_LOG_PATH) -> None:
    """Append a JSONL snapshot to log_path."""
    # shortcut: unrotated append-only JSONL scanned linearly by --since, upgrade to SQLite or daily rotated logs for long-term 24/7 logging
    log_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "os": platform.system(),
        "records": records,
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def parse_duration(spec: str) -> timedelta:
    """Parse duration strings like '24h', '30m', '7d', '45s'."""
    m = _DURATION_RE.match(spec)
    if not m:
        raise ValueError(f"Invalid duration '{spec}'. Expected e.g. 30m, 24h, 7d.")
    amount = int(m.group(1))
    unit = m.group(2).lower()
    if unit == "s":
        return timedelta(seconds=amount)
    if unit == "m":
        return timedelta(minutes=amount)
    if unit == "h":
        return timedelta(hours=amount)
    return timedelta(days=amount)


def _parse_iso_utc(ts_str: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def summarize_log(
    since_spec: str,
    log_path: Path = DEFAULT_LOG_PATH,
    detail_app: str | None = None,
    now: datetime | None = None,
) -> str:
    """Summarize JSONL snapshots within the requested --since window."""
    delta = parse_duration(since_spec)
    if not log_path.exists():
        return f"No log file found at {log_path}. Run with --log first."

    cutoff = (now or datetime.now(timezone.utc)) - delta
    snapshots = 0
    dedup_records: dict[tuple[str, int, str, str, str, str], dict] = {}
    seen_times: dict[tuple[str, int, str, str, str, str], tuple[str, str]] = {}

    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts_raw = entry.get("ts")
            if not isinstance(ts_raw, str):
                continue
            dt = _parse_iso_utc(ts_raw)
            if dt is None or dt < cutoff:
                continue
            snapshots += 1
            for rec in entry.get("records") or []:
                if not isinstance(rec, dict) or "app" not in rec or "pid" not in rec:
                    continue
                key = (
                    rec["app"],
                    int(rec["pid"]),
                    rec.get("direction", "out"),
                    rec.get("local", ""),
                    rec.get("remote", ""),
                    rec.get("state", ""),
                )
                cur = dedup_records.get(key)
                bi = rec.get("bytes_in")
                bo = rec.get("bytes_out")
                if cur is None:
                    item = dict(rec)
                    if "host" not in item:
                        item["host"] = split_host_port(item.get("remote", ""))[0]
                    dedup_records[key] = item
                    seen_times[key] = (ts_raw, ts_raw)
                else:
                    if bi is not None:
                        cur["bytes_in"] = max(cur.get("bytes_in") or 0, bi)
                    if bo is not None:
                        cur["bytes_out"] = max(cur.get("bytes_out") or 0, bo)
                    first_ts, _ = seen_times[key]
                    seen_times[key] = (first_ts, ts_raw)

    header = f"Summary since {since_spec} ({snapshots} snapshots from {log_path}):"
    if snapshots == 0 or not dedup_records:
        return f"{header}\n(no logged connections in this window)"

    records = list(dedup_records.values())
    if detail_app:
        return f"{header}\n{render_detail(records, detail_app)}"
    apps = aggregate_by_app(records)
    return f"{header}\n{render_table(apps)}"


# shortcut: inline HTML/CSS/JS with 2s /api polling, upgrade to Go embed + SSE in Phase 2
WEB_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>whoknocks — Local View-Only Network Viewer</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #f6f7f9;
    --card: #ffffff;
    --fg: #14181f;
    --muted: #5a6472;
    --border: #dfe3ea;
    --accent: #1d4ed8;
    --out-bg: #dbeafe;
    --out-fg: #1e40af;
    --in-bg: #dcfce7;
    --in-fg: #166534;
    --listen-bg: #f1f5f9;
    --listen-fg: #475569;
    --row-hover: #f1f5f9;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1318;
      --card: #171c23;
      --fg: #e6ebf2;
      --muted: #9aa4b2;
      --border: #2a323d;
      --accent: #60a5fa;
      --out-bg: #1e3a5f;
      --out-fg: #93c5fd;
      --in-bg: #14432a;
      --in-fg: #86efac;
      --listen-bg: #232a34;
      --listen-fg: #cbd5e1;
      --row-hover: #1e252e;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 20px;
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--fg);
    line-height: 1.45;
  }
  .wrap { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 14px;
  }
  h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.01em; }
  .badge {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--muted);
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    margin-bottom: 12px;
  }
  input[type="search"] {
    flex: 1 1 260px;
    padding: 8px 11px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--fg);
    font-size: 0.92rem;
  }
  .meta { font-size: 0.82rem; color: var(--muted); }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td {
    text-align: left;
    padding: 9px 11px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  tr.app-row { cursor: pointer; }
  tr.app-row:hover { background: var(--row-hover); }
  tr.detail-row td { background: var(--bg); padding: 10px 14px; }
  .pill {
    display: inline-block;
    padding: 1px 7px;
    border-radius: 4px;
    font-size: 0.74rem;
    font-weight: 700;
    margin-right: 6px;
  }
  .pill-out { background: var(--out-bg); color: var(--out-fg); }
  .pill-in { background: var(--in-bg); color: var(--in-fg); }
  .pill-listen { background: var(--listen-bg); color: var(--listen-fg); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; }
  .detail-list { margin: 0; padding: 0; list-style: none; display: grid; gap: 5px; }
  .limits {
    margin-top: 14px;
    padding: 11px 14px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--card);
    font-size: 0.82rem;
    color: var(--muted);
  }
  .limits strong { color: var(--fg); }
  .limits ul { margin: 6px 0 0 18px; padding: 0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>whoknocks</h1>
      <div class="meta">View-only network viewer &middot; 100% local (127.0.0.1) &middot; never blocks or modifies anything</div>
    </div>
    <span class="badge" id="status">Loading...</span>
  </header>

  <div class="controls">
    <input id="search" type="search" placeholder="Filter by app, host, IP, or PID..." aria-label="Filter connections">
    <span class="meta" id="summary"></span>
  </div>

  <div class="card">
    <table>
      <thead>
        <tr>
          <th>App</th>
          <th><span class="pill pill-out">Out -&gt;</span>Top remote hosts</th>
          <th><span class="pill pill-in">In &lt;-</span>Inbound</th>
          <th class="num">Conns</th>
          <th class="num">Bytes in/out</th>
        </tr>
      </thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <section class="limits" aria-label="Known limitations">
    <strong>View-only &amp; Known Limits:</strong>
    <ul>
      <li>Polling every 2s misses short-lived connections.</li>
      <li>Remote hostnames are often CDN/cloud names; the app name is the reliable part.</li>
      <li>Connections dropped by the firewall are not visible.</li>
      <li>Windows has no per-process byte counts without admin (shown as n/a).</li>
    </ul>
  </section>
</div>

<script>
const expanded = new Set();
let lastData = null;

function fmtBytes(n) {
  if (n === null || n === undefined) return null;
  const units = ["B", "K", "M", "G", "T"];
  let v = Math.max(0, Number(n));
  for (let i = 0; i < units.length; i++) {
    if (v < 1024 || i === units.length - 1) {
      return i === 0 ? Math.round(v) + "B" : v.toFixed(1) + units[i];
    }
    v /= 1024;
  }
}

function fmtBytesPair(bi, bo) {
  if (bi === null && bo === null) return "n/a";
  return (fmtBytes(bi) || "0B") + " / " + (fmtBytes(bo) || "0B");
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function render(data) {
  const tbody = document.getElementById("tbody");
  const q = document.getElementById("search").value.trim().toLowerCase();
  tbody.textContent = "";

  const apps = (data.apps || []).filter((a) => {
    if (!q) return true;
    if (a.app.toLowerCase().includes(q)) return true;
    if (a.pids.some((p) => String(p).includes(q))) return true;
    return a.connections.some((c) =>
      (c.host || "").toLowerCase().includes(q) ||
      (c.remote || "").toLowerCase().includes(q) ||
      (c.local || "").toLowerCase().includes(q)
    );
  });

  document.getElementById("summary").textContent =
    apps.length + " apps · click a row to expand connections";
  document.getElementById("status").textContent =
    "VIEW-ONLY · " + data.os + " · " + new Date(data.ts).toLocaleTimeString();

  if (apps.length === 0) {
    const tr = el("tr");
    const td = el("td", "meta", "No matching active connections.");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const app of apps) {
    const isOpen = expanded.has(app.app);
    const tr = el("tr", "app-row");
    tr.tabIndex = 0;
    tr.setAttribute("aria-expanded", String(isOpen));

    const toggle = () => {
      if (expanded.has(app.app)) expanded.delete(app.app);
      else expanded.add(app.app);
      render(lastData);
    };
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle();
      }
    });

    const tdApp = el("td");
    tdApp.appendChild(el("strong", "", app.app));
    tdApp.appendChild(el("div", "meta mono", "PID " + app.pids.join(", ")));

    let outTxt = "-";
    if (app.out_hosts && app.out_hosts.length) {
      outTxt = app.out_hosts.join(", ");
      const extra = app.out_unique - app.out_hosts.length;
      if (extra > 0) outTxt += " (+" + extra + ")";
    }
    const tdOut = el("td", "mono", outTxt);

    let inTxt = "-";
    if (app.in_count > 0) {
      inTxt = app.in_top_host ? app.in_count + " (" + app.in_top_host + ")" : String(app.in_count);
    }
    const tdIn = el("td", "mono", inTxt);
    const tdConns = el("td", "num mono", String(app.conns));
    const tdBytes = el("td", "num mono", fmtBytesPair(app.bytes_in, app.bytes_out));

    tr.append(tdApp, tdOut, tdIn, tdConns, tdBytes);
    tbody.appendChild(tr);

    if (isOpen) {
      const dtr = el("tr", "detail-row");
      const dtd = el("td");
      dtd.colSpan = 5;
      const ul = el("ul", "detail-list");
      for (const c of app.connections) {
        const li = el("li", "mono");
        const isOut = c.direction === "out";
        li.appendChild(el("span", "pill " + (isOut ? "pill-out" : "pill-in"), isOut ? "Out ->" : "In <-"));
        const hostNote = c.host && !c.remote.includes(c.host) ? " (" + c.host + ")" : "";
        li.appendChild(document.createTextNode("PID " + c.pid + " · " + c.local + " -> " + c.remote + hostNote));
        ul.appendChild(li);
      }
      for (const l of (app.listeners || [])) {
        const li = el("li", "mono");
        li.appendChild(el("span", "pill pill-listen", "LISTEN"));
        li.appendChild(document.createTextNode(l));
        ul.appendChild(li);
      }
      dtd.appendChild(ul);
      dtr.appendChild(dtd);
      tbody.appendChild(dtr);
    }
  }
}

async function poll() {
  try {
    const res = await fetch("/api", { cache: "no-store" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    lastData = await res.json();
    render(lastData);
  } catch (err) {
    document.getElementById("status").textContent = "Disconnected (" + err.message + ")";
  }
}

document.getElementById("search").addEventListener("input", () => {
  if (lastData) render(lastData);
});

poll();
setInterval(poll, 2000);
</script>
</body>
</html>
"""


def build_snapshot_payload(
    resolver: ReverseDNS,
    log_path: Path | None = None,
    reader_fn=read_connections,
) -> dict:
    """Collect one snapshot, optionally log it, and return JSON-serializable dict."""
    raw = reader_fn()
    enriched = enrich_hosts(raw, resolver)
    if log_path is not None:
        append_log(enriched, log_path)
    apps = aggregate_by_app(enriched)
    return {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "os": platform.system(),
        "view_only": True,
        "limits": list(LIMITS),
        "apps": apps,
    }


def make_web_server(
    resolver: ReverseDNS,
    log_path: Path | None = None,
    reader_fn=read_connections,
) -> ThreadingHTTPServer:
    """Create a read-only HTTP server bound strictly to 127.0.0.1 on a free port."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
            )
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", WEB_HTML.encode("utf-8"))
            elif path == "/api":
                payload = build_snapshot_payload(resolver, log_path=log_path, reader_fn=reader_fn)
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", body)
            else:
                self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found\n")

        def _method_not_allowed(self) -> None:
            self._send_bytes(
                HTTPStatus.METHOD_NOT_ALLOWED,
                "text/plain; charset=utf-8",
                b"Read-only server: GET only.\n",
            )

        do_POST = _method_not_allowed
        do_PUT = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_PATCH = _method_not_allowed

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def run_web(
    resolver: ReverseDNS,
    open_browser: bool = True,
    log_path: Path | None = None,
) -> int:
    """Start the local 127.0.0.1 web viewer and block until Ctrl+C."""
    server = make_web_server(resolver, log_path=log_path)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"whoknocks web viewer (view-only, local only): {url}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    limits_text = "\n".join(f"  - {item}" for item in LIMITS)
    epilog = f"View-only & 100% local (never blocks, kills, or alters anything).\nLimits:\n{limits_text}"
    parser = argparse.ArgumentParser(
        prog="whoknocks",
        description="View-only local network connection viewer for macOS and Windows.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--detail", metavar="APP", help="List every connection for matching app name.")
    parser.add_argument("--watch", action="store_true", help="Refresh CLI output every 2 seconds.")
    parser.add_argument("--web", action="store_true", help="Start local 127.0.0.1 web viewer on a free port.")
    parser.add_argument("--no-open", action="store_true", help="With --web, print URL without opening browser.")
    parser.add_argument("--no-dns", action="store_true", help="Skip reverse DNS lookups.")
    parser.add_argument("--log", action="store_true", help=f"Append JSONL snapshots to {DEFAULT_LOG_PATH}.")
    parser.add_argument("--since", metavar="DURATION", help="Summarize logged snapshots (e.g. 24h, 30m, 7d).")
    parser.add_argument("--log-file", metavar="PATH", help=f"Override log file path (default: {DEFAULT_LOG_PATH}).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log_path = Path(args.log_file).expanduser() if args.log_file else DEFAULT_LOG_PATH

    if args.since:
        try:
            print(summarize_log(args.since, log_path=log_path, detail_app=args.detail))
            return 0
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    resolver = ReverseDNS(enabled=not args.no_dns, timeout=1.0)

    if args.web:
        return run_web(
            resolver,
            open_browser=not args.no_open,
            log_path=log_path if args.log else None,
        )

    def render_once() -> str:
        raw = read_connections()
        enriched = enrich_hosts(raw, resolver)
        if args.log:
            append_log(enriched, log_path)
        if args.detail:
            return render_detail(enriched, args.detail)
        return render_table(aggregate_by_app(enriched))

    if not args.watch:
        print(render_once())
        return 0

    try:
        while True:
            out = render_once()
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            sys.stdout.write("\033[H\033[J")
            sys.stdout.write(f"whoknocks · {ts} · view-only (Ctrl+C to stop)\n\n{out}\n")
            sys.stdout.flush()
            time.sleep(2.0)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee
"""Unit tests for whoknocks.py using saved OS command samples (no live Windows needed)."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import whoknocks as wk


SAMPLE_LSOF = """COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    502 sufarwee   11u  IPv4 0x2a2e2366390e2237      0t0  TCP *:52373 (LISTEN)
rapportd    502 sufarwee   14u  IPv4 0xfff3130808cc47f8      0t0  TCP 172.20.10.2:52373->172.20.10.1:58472 (ESTABLISHED)
rapportd    502 sufarwee   17u  IPv4 0x6715005c0146a7c3      0t0  UDP *:3722
identitys   515 sufarwee   13u  IPv6 0x94c4b1a4e238651c      0t0  TCP [fe80:14::2c8c:1796:e368:2e20]:1027->[fe80:14::5191:47cc:cde2:7927]:1025 (ESTABLISHED)
identitys   515 sufarwee   36u  IPv6 0x94c4b1a4e238651c      0t0  TCP [fe80:14::2c8c:1796:e368:2e20]:1027->[fe80:14::5191:47cc:cde2:7927]:1025 (ESTABLISHED)
2.1.341   32533 sufarwee    9u  IPv6 0xb25099ba79855a65      0t0  TCP [2001:44c8::1]:50258->[2607:6bc0::10]:443 (ESTABLISHED)
2.1.341   32533 sufarwee   10u  IPv6 0xe8b47f0a99b615d6      0t0  TCP [2001:44c8::1]:49562->[2607:6bc0::10]:443 (ESTABLISHED)
OrbStack\\x20Helper 32736 sufarwee 28u IPv6 0x2d6ef8e18d4d7340 0t0 TCP [::1]:5432->[::1]:50357 (ESTABLISHED)
OrbStack\\x20Helper 32736 sufarwee 87u IPv6 0x7cdc9d23cdc01579 0t0 TCP *:5432 (LISTEN)
ControlCenter 567 sufarwee 10u IPv4 0x5ede16a4693248       0t0  TCP *:7000 (LISTEN)
malformed line without pid
"""

SAMPLE_NETTOP = """time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,
02:20:15.492285,rapportd.502,,,42230,39281,46,0,146,
02:20:15.492304,2.1.341.32533,,,63233,570350,3790,1716,6644,
02:20:15.492306,OrbStack Helper.32736,,,1444095,4364561,0,0,0,
02:20:15.492310,Brave Browser H.48753,,,137906,114426,140,0,118,
"""

SAMPLE_PS_JSON = json.dumps(
    {
        "connections": [
            {
                "LocalAddress": "192.168.1.50",
                "LocalPort": 51234,
                "RemoteAddress": "93.184.216.34",
                "RemotePort": 443,
                "State": 5,
                "OwningProcess": 4200,
            },
            {
                "LocalAddress": "::",
                "LocalPort": 445,
                "RemoteAddress": "::",
                "RemotePort": 0,
                "State": "Listen",
                "OwningProcess": 4,
            },
            {
                "LocalAddress": "2001:db8::1",
                "LocalPort": 445,
                "RemoteAddress": "2001:db8::99",
                "RemotePort": 55100,
                "State": "Established",
                "OwningProcess": 4,
            },
            {
                "LocalAddress": "10.0.0.5",
                "LocalPort": 55000,
                "RemoteAddress": "1.1.1.1",
                "RemotePort": 443,
                "State": 5,
                "OwningProcess": 9999,
            },
        ],
        "processes": [
            {"Id": 4200, "ProcessName": "Photoshop"},
            {"Id": 4, "ProcessName": "System"},
        ],
    }
)

SAMPLE_NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       912
  TCP    192.168.1.10:53110     142.250.190.14:443     ESTABLISHED     4200
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:445              [::1]:50012            ESTABLISHED     4
  UDP    0.0.0.0:5353           *:*                                    1200
"""

SAMPLE_TASKLIST = """"svchost.exe","912","Services","0","12,340 K"
"Photoshop.exe","4200","Console","1","450,000 K"
"System","4","Services","0","140 K"
"""


class TestParsersAndCore(unittest.TestCase):
    def test_parse_lsof_macos_sample(self) -> None:
        raw = wk.parse_lsof(SAMPLE_LSOF)
        # UDP and malformed lines should be skipped; 9 TCP lines remain before dedup.
        self.assertEqual(len(raw), 9)
        apps = {r["app"] for r in raw}
        self.assertIn("OrbStack Helper", apps)
        self.assertIn("2.1.341", apps)
        classified = wk.classify_directions(raw)
        # Duplicate identitys FD (13u and 36u) should collapse to 1 record.
        id_recs = [r for r in classified if r["pid"] == 515]
        self.assertEqual(len(id_recs), 1)
        # rapportd 52373 is LISTEN -> ESTABLISHED on 52373 is inbound.
        rap_est = [r for r in classified if r["pid"] == 502 and r["state"] == "ESTABLISHED"]
        self.assertEqual(len(rap_est), 1)
        self.assertEqual(rap_est[0]["direction"], "in")
        # 2.1.341 has no LISTEN on 50258 -> outbound.
        cl_est = [r for r in classified if r["pid"] == 32533]
        self.assertTrue(all(r["direction"] == "out" for r in cl_est))

    def test_parse_nettop_macos_sample(self) -> None:
        parsed = wk.parse_nettop(SAMPLE_NETTOP)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[502], (42230, 39281))
        self.assertEqual(parsed[32533], (63233, 570350))
        self.assertEqual(parsed[32736], (1444095, 4364561))
        self.assertEqual(parsed[48753], (137906, 114426))

        self.assertIsNone(wk.parse_nettop("nettop: NStatManagerCreate failed\n"))
        self.assertIsNone(wk.parse_nettop(""))

    def test_parse_ps_net_tcp_windows_sample(self) -> None:
        raw = wk.parse_ps_net_tcp(SAMPLE_PS_JSON)
        classified = wk.classify_directions(raw)
        self.assertEqual(len(classified), 4)
        ps_rec = [r for r in classified if r["pid"] == 4200][0]
        self.assertEqual(ps_rec["app"], "Photoshop")
        self.assertEqual(ps_rec["direction"], "out")
        self.assertEqual(ps_rec["remote"], "93.184.216.34:443")
        self.assertIsNone(ps_rec["bytes_in"])

        sys_est = [r for r in classified if r["pid"] == 4 and r["state"] == "ESTABLISHED"][0]
        self.assertEqual(sys_est["direction"], "in")
        self.assertEqual(sys_est["remote"], "[2001:db8::99]:55100")

        unknown_pid = [r for r in classified if r["pid"] == 9999][0]
        self.assertEqual(unknown_pid["app"], "pid:9999")

        # Single-object PowerShell JSON quirk (ConvertTo-Json without -AsArray)
        single = json.dumps(
            {
                "connections": {
                    "LocalAddress": "127.0.0.1",
                    "LocalPort": 8080,
                    "RemoteAddress": "0.0.0.0",
                    "RemotePort": 0,
                    "State": "Listen",
                    "OwningProcess": 101,
                },
                "processes": {"Id": 101, "ProcessName": "node"},
            }
        )
        single_recs = wk.parse_ps_net_tcp(single)
        self.assertEqual(len(single_recs), 1)
        self.assertEqual(single_recs[0]["app"], "node")
        self.assertEqual(single_recs[0]["state"], "LISTEN")

    def test_parse_netstat_and_tasklist_windows_fallback(self) -> None:
        names = wk.parse_tasklist(SAMPLE_TASKLIST)
        self.assertEqual(names[4200], "Photoshop")
        self.assertEqual(names[912], "svchost")
        recs = wk.classify_directions(wk.parse_netstat(SAMPLE_NETSTAT, names))
        self.assertEqual(len(recs), 4)
        sys_in = [r for r in recs if r["pid"] == 4 and r["state"] == "ESTABLISHED"][0]
        self.assertEqual(sys_in["direction"], "in")
        ps_out = [r for r in recs if r["pid"] == 4200][0]
        self.assertEqual(ps_out["app"], "Photoshop")
        self.assertEqual(ps_out["direction"], "out")
        self.assertIsNone(ps_out["bytes_out"])

    def test_direction_classification_different_pid(self) -> None:
        raw = [
            {"app": "srv", "pid": 10, "local": "*:8080", "remote": "", "state": "LISTEN", "bytes_in": None, "bytes_out": None},
            {"app": "cli", "pid": 20, "local": "127.0.0.1:8080", "remote": "127.0.0.1:50000", "state": "ESTABLISHED", "bytes_in": None, "bytes_out": None},
        ]
        res = wk.classify_directions(raw)
        cli = [r for r in res if r["pid"] == 20][0]
        self.assertEqual(cli["direction"], "out")

    def test_aggregate_no_double_count_bytes_and_sorting(self) -> None:
        records = [
            {"app": "BigApp", "pid": 100, "direction": "out", "local": "10.0.0.2:1000", "remote": "1.1.1.1:443", "host": "one.one", "state": "ESTABLISHED", "bytes_in": 2000, "bytes_out": 3000},
            {"app": "BigApp", "pid": 100, "direction": "out", "local": "10.0.0.2:1001", "remote": "8.8.8.8:443", "host": "dns.google", "state": "ESTABLISHED", "bytes_in": 2000, "bytes_out": 3000},
            {"app": "ManyConns", "pid": 200, "direction": "out", "local": "10.0.0.2:2000", "remote": "9.9.9.9:443", "host": "quad9", "state": "ESTABLISHED", "bytes_in": 100, "bytes_out": 100},
            {"app": "ManyConns", "pid": 200, "direction": "out", "local": "10.0.0.2:2001", "remote": "9.9.9.9:443", "host": "quad9", "state": "ESTABLISHED", "bytes_in": 100, "bytes_out": 100},
            {"app": "ManyConns", "pid": 200, "direction": "out", "local": "10.0.0.2:2002", "remote": "9.9.9.9:443", "host": "quad9", "state": "ESTABLISHED", "bytes_in": 100, "bytes_out": 100},
            {"app": "ListenOnly", "pid": 300, "direction": "listen", "local": "*:9000", "remote": "", "host": "", "state": "LISTEN", "bytes_in": 500, "bytes_out": 500},
        ]
        apps = wk.aggregate_by_app(records)
        self.assertEqual([a["app"] for a in apps], ["BigApp", "ManyConns"])
        self.assertEqual(apps[0]["bytes_in"], 2000)
        self.assertEqual(apps[0]["bytes_out"], 3000)
        table = wk.render_table(apps, width=100)
        self.assertIn("BigApp", table)
        self.assertIn("one.one, dns.google", table)

        # Windows (None bytes): sorts by connection count and prints n/a.
        win_records = [{**r, "bytes_in": None, "bytes_out": None} for r in records]
        win_apps = wk.aggregate_by_app(win_records)
        self.assertEqual([a["app"] for a in win_apps], ["ManyConns", "BigApp"])
        win_table = wk.render_table(win_apps, width=100)
        self.assertIn("n/a", win_table)

    def test_reverse_dns_cache_skip_and_timeout(self) -> None:
        calls: list[str] = []

        def fake_lookup(ip: str) -> str:
            calls.append(ip)
            if ip == "203.0.113.99":
                time.sleep(0.25)
                return "slow.example"
            return f"host-{ip}"

        # Disabled (--no-dns)
        no_dns = wk.ReverseDNS(enabled=False, lookup_fn=fake_lookup)
        self.assertEqual(no_dns.resolve_many({"93.184.216.34"}), {"93.184.216.34": "93.184.216.34"})
        self.assertEqual(calls, [])

        # Enabled: skips loopback/link-local, caches hits, times out slow lookup
        rdns = wk.ReverseDNS(enabled=True, timeout=0.05, lookup_fn=fake_lookup)
        res1 = rdns.resolve_many({"127.0.0.1", "fe80::1", "93.184.216.34", "203.0.113.99"})
        self.assertEqual(res1["127.0.0.1"], "127.0.0.1")
        self.assertEqual(res1["fe80::1"], "fe80::1")
        self.assertEqual(res1["93.184.216.34"], "host-93.184.216.34")
        self.assertEqual(res1["203.0.113.99"], "203.0.113.99")

        count_after_first = len(calls)
        res2 = rdns.resolve_many({"93.184.216.34"})
        self.assertEqual(res2["93.184.216.34"], "host-93.184.216.34")
        self.assertEqual(len(calls), count_after_first)

    def test_log_and_since_summary(self) -> None:
        self.assertEqual(wk.parse_duration("24h"), timedelta(hours=24))
        self.assertEqual(wk.parse_duration("30m"), timedelta(minutes=30))
        self.assertEqual(wk.parse_duration("7d"), timedelta(days=7))
        with self.assertRaises(ValueError):
            wk.parse_duration("invalid")

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "log.jsonl"
            now = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
            old_ts = (now - timedelta(hours=48)).isoformat().replace("+00:00", "Z")
            new_ts = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")

            old_entry = {
                "ts": old_ts,
                "os": "Darwin",
                "records": [
                    {"app": "OldApp", "pid": 1, "direction": "out", "local": "10.0.0.2:1", "remote": "1.1.1.1:443", "host": "old.host", "state": "ESTABLISHED", "bytes_in": 10, "bytes_out": 20}
                ],
            }
            new_entry = {
                "ts": new_ts,
                "os": "Darwin",
                "records": [
                    {"app": "Photoshop", "pid": 42, "direction": "out", "local": "10.0.0.2:5555", "remote": "52.1.2.3:443", "host": "adobe.edge", "state": "ESTABLISHED", "bytes_in": 100, "bytes_out": 5000}
                ],
            }
            log_path.write_text(
                json.dumps(old_entry) + "\n{corrupt json\n" + json.dumps(new_entry) + "\n",
                encoding="utf-8",
            )

            summary = wk.summarize_log("24h", log_path=log_path, now=now)
            self.assertIn("1 snapshots", summary)
            self.assertIn("Photoshop", summary)
            self.assertNotIn("OldApp", summary)

            detail = wk.summarize_log("24h", log_path=log_path, detail_app="photoshop", now=now)
            self.assertIn("adobe.edge", detail)

    def test_web_server_readonly_and_127_only(self) -> None:
        sample_records = [
            {"app": "TestApp", "pid": 77, "direction": "out", "local": "127.0.0.1:50000", "remote": "1.1.1.1:443", "state": "ESTABLISHED", "bytes_in": 1024, "bytes_out": 2048}
        ]
        resolver = wk.ReverseDNS(enabled=False)
        server = wk.make_web_server(resolver, reader_fn=lambda: sample_records)
        host, port = server.server_address[:2]
        self.assertEqual(host, "127.0.0.1")

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("View-only", html)
                self.assertIn("Polling every 2s misses short-lived connections", html)
                self.assertNotIn("http://", html)
                self.assertNotIn("https://", html)

            with urlopen(f"http://127.0.0.1:{port}/api", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["view_only"])
                self.assertEqual(len(data["apps"]), 1)
                self.assertEqual(data["apps"][0]["app"], "TestApp")

            req = Request(f"http://127.0.0.1:{port}/api", data=b"{}", method="POST")
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req, timeout=3)
            self.assertEqual(ctx.exception.code, 405)

            with self.assertRaises(HTTPError) as ctx404:
                urlopen(f"http://127.0.0.1:{port}/nope", timeout=3)
            self.assertEqual(ctx404.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

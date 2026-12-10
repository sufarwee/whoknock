// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const sampleLsof = `COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    502 sufarwee   11u  IPv4 0x2a2e2366390e2237      0t0  TCP *:52373 (LISTEN)
rapportd    502 sufarwee   14u  IPv4 0xfff3130808cc47f8      0t0  TCP 172.20.10.2:52373->172.20.10.1:58472 (ESTABLISHED)
rapportd    502 sufarwee   17u  IPv4 0x6715005c0146a7c3      0t0  UDP *:3722
identitys   515 sufarwee   13u  IPv6 0x94c4b1a4e238651c      0t0  TCP [fe80:14::2c8c:1796:e368:2e20]:1027->[fe80:14::5191:47cc:cde2:7927]:1025 (ESTABLISHED)
identitys   515 sufarwee   36u  IPv6 0x94c4b1a4e238651c      0t0  TCP [fe80:14::2c8c:1796:e368:2e20]:1027->[fe80:14::5191:47cc:cde2:7927]:1025 (ESTABLISHED)
2.1.341   32533 sufarwee    9u  IPv6 0xb25099ba79855a65      0t0  TCP [2001:44c8::1]:50258->[2607:6bc0::10]:443 (ESTABLISHED)
2.1.341   32533 sufarwee   10u  IPv6 0xe8b47f0a99b615d6      0t0  TCP [2001:44c8::1]:49562->[2607:6bc0::10]:443 (ESTABLISHED)
OrbStack\x20Helper 32736 sufarwee 28u IPv6 0x2d6ef8e18d4d7340 0t0 TCP [::1]:5432->[::1]:50357 (ESTABLISHED)
OrbStack\x20Helper 32736 sufarwee 87u IPv6 0x7cdc9d23cdc01579 0t0 TCP *:5432 (LISTEN)
ControlCenter 567 sufarwee 10u IPv4 0x5ede16a4693248       0t0  TCP *:7000 (LISTEN)
malformed line without pid
`

const sampleNettop = `time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,
02:20:15.492285,rapportd.502,,,42230,39281,46,0,146,
02:20:15.492304,2.1.341.32533,,,63233,570350,3790,1716,6644,
02:20:15.492306,OrbStack Helper.32736,,,1444095,4364561,0,0,0,
02:20:15.492310,Brave Browser H.48753,,,137906,114426,140,0,118,
`

const samplePSJSON = `{
  "connections": [
    {"LocalAddress": "192.168.1.50", "LocalPort": 51234, "RemoteAddress": "93.184.216.34", "RemotePort": 443, "State": 5, "OwningProcess": 4200},
    {"LocalAddress": "::", "LocalPort": 445, "RemoteAddress": "::", "RemotePort": 0, "State": "Listen", "OwningProcess": 4},
    {"LocalAddress": "2001:db8::1", "LocalPort": 445, "RemoteAddress": "2001:db8::99", "RemotePort": 55100, "State": "Established", "OwningProcess": 4},
    {"LocalAddress": "10.0.0.5", "LocalPort": 55000, "RemoteAddress": "1.1.1.1", "RemotePort": 443, "State": 5, "OwningProcess": 9999}
  ],
  "processes": [
    {"Id": 4200, "ProcessName": "Photoshop"},
    {"Id": 4, "ProcessName": "System"}
  ]
}`

const sampleNetstat = `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       912
  TCP    192.168.1.10:53110     142.250.190.14:443     ESTABLISHED     4200
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:445              [::1]:50012            ESTABLISHED     4
  UDP    0.0.0.0:5353           *:*                                    1200
`

const sampleTasklist = `"svchost.exe","912","Services","0","12,340 K"
"Photoshop.exe","4200","Console","1","450,000 K"
"System","4","Services","0","140 K"
`

func TestParseLsofMacOSSample(t *testing.T) {
	raw := ParseLsof(sampleLsof)
	if len(raw) != 9 {
		t.Fatalf("expected 9 TCP records before dedup, got %d", len(raw))
	}
	apps := make(map[string]bool)
	for _, r := range raw {
		apps[r.App] = true
	}
	if !apps["OrbStack Helper"] {
		t.Fatalf("expected unescaped OrbStack Helper in apps: %v", apps)
	}
	if !apps["2.1.341"] {
		t.Fatalf("expected 2.1.341 in apps: %v", apps)
	}

	classified := ClassifyDirections(raw)
	var idCount int
	var rapEst []Record
	var clOut []Record
	for _, r := range classified {
		switch r.PID {
		case 515:
			idCount++
		case 502:
			if r.State == "ESTABLISHED" {
				rapEst = append(rapEst, r)
			}
		case 32533:
			clOut = append(clOut, r)
		}
	}
	if idCount != 1 {
		t.Fatalf("expected duplicate identitys FDs to collapse to 1, got %d", idCount)
	}
	if len(rapEst) != 1 || rapEst[0].Direction != "in" {
		t.Fatalf("expected rapportd ESTABLISHED on LISTEN port to be 'in', got %+v", rapEst)
	}
	for _, r := range clOut {
		if r.Direction != "out" {
			t.Fatalf("expected 2.1.341 connection to be 'out', got %+v", r)
		}
	}
}

func TestParseNettopMacOSSample(t *testing.T) {
	parsed := ParseNettop(sampleNettop)
	if parsed == nil {
		t.Fatal("expected non-nil nettop map")
	}
	want := map[int][2]int64{
		502:   {42230, 39281},
		32533: {63233, 570350},
		32736: {1444095, 4364561},
		48753: {137906, 114426},
	}
	for pid, expected := range want {
		got, ok := parsed[pid]
		if !ok || got != expected {
			t.Fatalf("pid %d: expected %v, got %v (ok=%v)", pid, expected, got, ok)
		}
	}
	if got := ParseNettop("nettop: NStatManagerCreate failed\n"); got != nil {
		t.Fatalf("expected nil on NStatManagerCreate failure, got %v", got)
	}
	if got := ParseNettop(""); got != nil {
		t.Fatalf("expected nil on empty nettop output, got %v", got)
	}
}

func TestParsePsNetTCPWindowsSample(t *testing.T) {
	raw := ParsePsNetTCP(samplePSJSON)
	classified := ClassifyDirections(raw)
	if len(classified) != 4 {
		t.Fatalf("expected 4 records, got %d", len(classified))
	}

	var psRec, sysEst, unknownRec *Record
	for i := range classified {
		r := &classified[i]
		switch {
		case r.PID == 4200:
			psRec = r
		case r.PID == 4 && r.State == "ESTABLISHED":
			sysEst = r
		case r.PID == 9999:
			unknownRec = r
		}
	}
	if psRec == nil || psRec.App != "Photoshop" || psRec.Direction != "out" || psRec.Remote != "93.184.216.34:443" || psRec.BytesIn != nil {
		t.Fatalf("unexpected Photoshop record: %+v", psRec)
	}
	if sysEst == nil || sysEst.Direction != "in" || sysEst.Remote != "[2001:db8::99]:55100" {
		t.Fatalf("unexpected System ESTABLISHED record: %+v", sysEst)
	}
	if unknownRec == nil || unknownRec.App != "pid:9999" {
		t.Fatalf("unexpected unknown PID record: %+v", unknownRec)
	}

	single := `{"connections":{"LocalAddress":"127.0.0.1","LocalPort":8080,"RemoteAddress":"0.0.0.0","RemotePort":0,"State":"Listen","OwningProcess":101},"processes":{"Id":101,"ProcessName":"node"}}`
	singleRecs := ParsePsNetTCP(single)
	if len(singleRecs) != 1 || singleRecs[0].App != "node" || singleRecs[0].State != "LISTEN" {
		t.Fatalf("unexpected single-object PowerShell parse result: %+v", singleRecs)
	}
}

func TestParseNetstatAndTasklistWindowsFallback(t *testing.T) {
	names := ParseTasklist(sampleTasklist)
	if names[4200] != "Photoshop" || names[912] != "svchost" {
		t.Fatalf("unexpected tasklist mapping: %v", names)
	}
	recs := ClassifyDirections(ParseNetstat(sampleNetstat, names))
	if len(recs) != 4 {
		t.Fatalf("expected 4 records, got %d", len(recs))
	}
	var sysIn, psOut *Record
	for i := range recs {
		r := &recs[i]
		if r.PID == 4 && r.State == "ESTABLISHED" {
			sysIn = r
		} else if r.PID == 4200 {
			psOut = r
		}
	}
	if sysIn == nil || sysIn.Direction != "in" {
		t.Fatalf("expected System ESTABLISHED on LISTEN port to be 'in', got %+v", sysIn)
	}
	if psOut == nil || psOut.App != "Photoshop" || psOut.Direction != "out" || psOut.BytesOut != nil {
		t.Fatalf("unexpected netstat Photoshop record: %+v", psOut)
	}
}

func TestDirectionClassificationDifferentPID(t *testing.T) {
	raw := []Record{
		{App: "srv", PID: 10, Local: "*:8080", Remote: "", State: "LISTEN"},
		{App: "cli", PID: 20, Local: "127.0.0.1:8080", Remote: "127.0.0.1:50000", State: "ESTABLISHED"},
	}
	res := ClassifyDirections(raw)
	for _, r := range res {
		if r.PID == 20 && r.Direction != "out" {
			t.Fatalf("expected different PID on same port to remain 'out', got %+v", r)
		}
	}
}

func TestAggregateNoDoubleCountBytesAndSorting(t *testing.T) {
	records := []Record{
		{App: "BigApp", PID: 100, Direction: "out", Local: "10.0.0.2:1000", Remote: "1.1.1.1:443", Host: "one.one", State: "ESTABLISHED", BytesIn: int64Ptr(2000), BytesOut: int64Ptr(3000)},
		{App: "BigApp", PID: 100, Direction: "out", Local: "10.0.0.2:1001", Remote: "8.8.8.8:443", Host: "dns.google", State: "ESTABLISHED", BytesIn: int64Ptr(2000), BytesOut: int64Ptr(3000)},
		{App: "ManyConns", PID: 200, Direction: "out", Local: "10.0.0.2:2000", Remote: "9.9.9.9:443", Host: "quad9", State: "ESTABLISHED", BytesIn: int64Ptr(100), BytesOut: int64Ptr(100)},
		{App: "ManyConns", PID: 200, Direction: "out", Local: "10.0.0.2:2001", Remote: "9.9.9.9:443", Host: "quad9", State: "ESTABLISHED", BytesIn: int64Ptr(100), BytesOut: int64Ptr(100)},
		{App: "ManyConns", PID: 200, Direction: "out", Local: "10.0.0.2:2002", Remote: "9.9.9.9:443", Host: "quad9", State: "ESTABLISHED", BytesIn: int64Ptr(100), BytesOut: int64Ptr(100)},
		{App: "ListenOnly", PID: 300, Direction: "listen", Local: "*:9000", Remote: "", Host: "", State: "LISTEN", BytesIn: int64Ptr(500), BytesOut: int64Ptr(500)},
	}
	apps := AggregateByApp(records)
	if len(apps) != 2 || apps[0].App != "BigApp" || apps[1].App != "ManyConns" {
		t.Fatalf("unexpected app order: %+v", apps)
	}
	if apps[0].BytesIn == nil || *apps[0].BytesIn != 2000 || apps[0].BytesOut == nil || *apps[0].BytesOut != 3000 {
		t.Fatalf("expected non-double-counted bytes (2000, 3000), got (%v, %v)", apps[0].BytesIn, apps[0].BytesOut)
	}
	table := RenderTable(apps, 100)
	if !strings.Contains(table, "BigApp") || (!strings.Contains(table, "one.one") && !strings.Contains(table, "dns.google")) {
		t.Fatalf("unexpected table output:\n%s", table)
	}

	winRecords := make([]Record, len(records))
	for i, r := range records {
		r.BytesIn = nil
		r.BytesOut = nil
		winRecords[i] = r
	}
	winApps := AggregateByApp(winRecords)
	if len(winApps) != 2 || winApps[0].App != "ManyConns" || winApps[1].App != "BigApp" {
		t.Fatalf("unexpected Windows sort order: %+v", winApps)
	}
	winTable := RenderTable(winApps, 100)
	if !strings.Contains(winTable, "n/a") {
		t.Fatalf("expected n/a in Windows table:\n%s", winTable)
	}
}

func TestReverseDNSCacheSkipTimeoutAndTTL(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	fakeLookup := func(ctx context.Context, ip string) (string, error) {
		mu.Lock()
		calls = append(calls, ip)
		mu.Unlock()
		if ip == "203.0.113.99" {
			select {
			case <-time.After(250 * time.Millisecond):
				return "slow.example", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "host-" + ip, nil
	}

	noDNS := NewReverseDNS(false, time.Second)
	noDNS.lookupFn = fakeLookup
	resNo := noDNS.ResolveMany([]string{"93.184.216.34"})
	if resNo["93.184.216.34"] != "93.184.216.34" || len(calls) != 0 {
		t.Fatalf("expected --no-dns to skip lookup, got %v (calls=%v)", resNo, calls)
	}

	rdns := NewReverseDNS(true, 50*time.Millisecond)
	rdns.lookupFn = fakeLookup
	rdns.nowFn = func() time.Time { return now }

	res1 := rdns.ResolveMany([]string{"127.0.0.1", "fe80::1", "93.184.216.34", "203.0.113.99"})
	if res1["127.0.0.1"] != "127.0.0.1" || res1["fe80::1"] != "fe80::1" {
		t.Fatalf("expected loopback/link-local skip, got %v", res1)
	}
	if res1["93.184.216.34"] != "host-93.184.216.34" {
		t.Fatalf("expected resolved host, got %v", res1)
	}
	if res1["203.0.113.99"] != "203.0.113.99" {
		t.Fatalf("expected timeout fallback to IP, got %v", res1)
	}

	mu.Lock()
	countAfterFirst := len(calls)
	mu.Unlock()

	res2 := rdns.ResolveMany([]string{"93.184.216.34"})
	mu.Lock()
	countAfterSecond := len(calls)
	mu.Unlock()
	if res2["93.184.216.34"] != "host-93.184.216.34" || countAfterSecond != countAfterFirst {
		t.Fatalf("expected cache hit without new lookup, got %v (calls %d -> %d)", res2, countAfterFirst, countAfterSecond)
	}

	// Advance clock past TTL (5m) -> should trigger fresh lookup.
	now = now.Add(6 * time.Minute)
	_ = rdns.ResolveMany([]string{"93.184.216.34"})
	mu.Lock()
	countAfterExpiry := len(calls)
	mu.Unlock()
	if countAfterExpiry != countAfterFirst+1 {
		t.Fatalf("expected lookup after TTL expiry, calls %d -> %d", countAfterFirst, countAfterExpiry)
	}
}

func TestLogAndSinceSummary(t *testing.T) {
	if d, err := ParseDuration("24h"); err != nil || d != 24*time.Hour {
		t.Fatalf("unexpected 24h duration: %v, %v", d, err)
	}
	if d, err := ParseDuration("30m"); err != nil || d != 30*time.Minute {
		t.Fatalf("unexpected 30m duration: %v, %v", d, err)
	}
	if d, err := ParseDuration("7d"); err != nil || d != 7*24*time.Hour {
		t.Fatalf("unexpected 7d duration: %v, %v", d, err)
	}
	if _, err := ParseDuration("invalid"); err == nil {
		t.Fatal("expected error for invalid duration")
	}

	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "log.jsonl")
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	oldEntry := LogEntry{
		TS: now.Add(-48 * time.Hour).Format(time.RFC3339),
		OS: "Darwin",
		Records: []Record{
			{App: "OldApp", PID: 1, Direction: "out", Local: "10.0.0.2:1", Remote: "1.1.1.1:443", Host: "old.host", State: "ESTABLISHED", BytesIn: int64Ptr(10), BytesOut: int64Ptr(20)},
		},
	}
	newEntry := LogEntry{
		TS: now.Add(-2 * time.Hour).Format(time.RFC3339),
		OS: "Darwin",
		Records: []Record{
			{App: "Photoshop", PID: 42, Direction: "out", Local: "10.0.0.2:5555", Remote: "52.1.2.3:443", Host: "adobe.edge", State: "ESTABLISHED", BytesIn: int64Ptr(100), BytesOut: int64Ptr(5000)},
		},
	}
	oldB, _ := json.Marshal(oldEntry)
	newB, _ := json.Marshal(newEntry)
	content := string(oldB) + "\n{corrupt json\n" + string(newB) + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	summary, err := SummarizeLog("24h", logPath, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "1 snapshots") || !strings.Contains(summary, "Photoshop") || strings.Contains(summary, "OldApp") {
		t.Fatalf("unexpected summary output:\n%s", summary)
	}

	detail, err := SummarizeLog("24h", logPath, "photoshop", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "adobe.edge") {
		t.Fatalf("expected adobe.edge in detail output:\n%s", detail)
	}
}

func TestWebServerReadOnly127AndSSE(t *testing.T) {
	sample := []Record{
		{App: "TestApp", PID: 77, Direction: "out", Local: "127.0.0.1:50000", Remote: "1.1.1.1:443", State: "ESTABLISHED", BytesIn: int64Ptr(1024), BytesOut: int64Ptr(2048)},
	}
	resolver := NewReverseDNS(false, time.Second)
	srv, ln, baseURL, err := StartWebServer(resolver, "", func() []Record { return sample }, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(baseURL, "http://127.0.0.1:") {
		t.Fatalf("expected 127.0.0.1 bind, got %s", baseURL)
	}

	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := &http.Client{Timeout: 3 * time.Second}

	resp, err := client.Get(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	html := string(htmlBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /, got %d", resp.StatusCode)
	}
	if !strings.Contains(html, "View-only") {
		t.Fatal("expected View-only in HTML")
	}
	for _, lim := range Limits {
		if !strings.Contains(html, lim) {
			t.Fatalf("expected limit %q in HTML", lim)
		}
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatal("HTML must not contain external http:// or https:// links")
	}

	apiResp, err := client.Get(baseURL + "api")
	if err != nil {
		t.Fatal(err)
	}
	apiBytes, _ := io.ReadAll(apiResp.Body)
	apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /api, got %d", apiResp.StatusCode)
	}
	var payload SnapshotPayload
	if err := json.Unmarshal(apiBytes, &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.ViewOnly || len(payload.Apps) != 1 || payload.Apps[0].App != "TestApp" {
		t.Fatalf("unexpected /api payload: %+v", payload)
	}

	sseReq, _ := http.NewRequest(http.MethodGet, baseURL+"events", nil)
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		sseResp.Body.Close()
		t.Fatalf("unexpected /events response: %d %s", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	scanner := bufio.NewScanner(sseResp.Body)
	var sseDataLine string
	for scanner.Scan() {
		ln := scanner.Text()
		if strings.HasPrefix(ln, "data: ") {
			sseDataLine = strings.TrimPrefix(ln, "data: ")
			break
		}
	}
	sseResp.Body.Close()
	var ssePayload SnapshotPayload
	if err := json.Unmarshal([]byte(sseDataLine), &ssePayload); err != nil || !ssePayload.ViewOnly || len(ssePayload.Apps) != 1 {
		t.Fatalf("unexpected SSE payload %q: %v", sseDataLine, err)
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req, _ := http.NewRequest(method, baseURL+"api", strings.NewReader("{}"))
		mResp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		mResp.Body.Close()
		if mResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for %s, got %d", method, mResp.StatusCode)
		}
	}

	nopeResp, err := client.Get(baseURL + "nope")
	if err != nil {
		t.Fatal(err)
	}
	nopeResp.Body.Close()
	if nopeResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /nope, got %d", nopeResp.StatusCode)
	}
}

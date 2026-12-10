// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"fmt"
	"math"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits lists the known limitations disclosed in --help, /api, and the web UI.
var Limits = []string{
	"Polling misses short-lived connections.",
	"Remote hostnames are often CDN/cloud names; the app name is the reliable part.",
	"Connections dropped by the firewall are not visible.",
	"Windows has no per-process byte counts without admin (shown as n/a).",
}

var lsofHexRe = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)

// Record represents a single parsed socket entry.
type Record struct {
	App       string `json:"app"`
	PID       int    `json:"pid"`
	Direction string `json:"direction"`
	Local     string `json:"local"`
	Remote    string `json:"remote"`
	Host      string `json:"host"`
	State     string `json:"state"`
	BytesIn   *int64 `json:"bytes_in"`
	BytesOut  *int64 `json:"bytes_out"`
}

// AppSummary is the aggregated per-app view used by the CLI table and web API.
type AppSummary struct {
	App         string   `json:"app"`
	PIDs        []int    `json:"pids"`
	OutHosts    []string `json:"out_hosts"`
	OutUnique   int      `json:"out_unique"`
	OutTotal    int      `json:"out_total"`
	InCount     int      `json:"in_count"`
	InTopHost   string   `json:"in_top_host"`
	Conns       int      `json:"conns"`
	BytesIn     *int64   `json:"bytes_in"`
	BytesOut    *int64   `json:"bytes_out"`
	Connections []Record `json:"connections"`
	Listeners   []string `json:"listeners"`
}

// SnapshotPayload is the JSON payload served by /api and /events.
type SnapshotPayload struct {
	TS       string       `json:"ts"`
	OS       string       `json:"os"`
	ViewOnly bool         `json:"view_only"`
	Limits   []string     `json:"limits"`
	Apps     []AppSummary `json:"apps"`
}

// LogEntry is a single JSONL snapshot line written by --log.
type LogEntry struct {
	TS      string   `json:"ts"`
	OS      string   `json:"os"`
	Records []Record `json:"records"`
}

func osDisplayName() string {
	switch runtime.GOOS {
	case "darwin":
		return "Darwin"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}

// UnescapeLsofName decodes lsof \xHH escapes such as OrbStack\x20Helper safely.
func UnescapeLsofName(name string) string {
	return lsofHexRe.ReplaceAllStringFunc(name, func(match string) string {
		if len(match) != 4 {
			return match
		}
		v, err := strconv.ParseUint(match[2:], 16, 8)
		if err != nil {
			return match
		}
		return string(rune(v))
	})
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// SplitHostPort splits an endpoint like '[::1]:443', '1.2.3.4:80', or '*:5000' into (host, port, ok).
func SplitHostPort(addr string) (string, int, bool) {
	s := strings.TrimSpace(addr)
	if s == "" {
		return "", 0, false
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end != -1 {
			host := s[1:end]
			rest := s[end+1:]
			if strings.HasPrefix(rest, ":") {
				p := rest[1:]
				if isAllDigits(p) {
					port, err := strconv.Atoi(p)
					if err == nil {
						return host, port, true
					}
				}
			}
			return host, 0, false
		}
	}
	if idx := strings.LastIndexByte(s, ':'); idx != -1 {
		host := s[:idx]
		p := s[idx+1:]
		if isAllDigits(p) {
			port, err := strconv.Atoi(p)
			if err == nil {
				return host, port, true
			}
		}
		return host, 0, false
	}
	return s, 0, false
}

// FormatEndpoint formats host and port, wrapping IPv6 addresses in brackets.
func FormatEndpoint(host string, port int, hasPort bool) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") && !(strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]")) {
		h = "[" + h + "]"
	}
	if !hasPort {
		return h
	}
	return fmt.Sprintf("%s:%d", h, port)
}

// FormatBytes formats a byte count into compact human units (B, K, M, G, T) or n/a.
func FormatBytes(num *int64) string {
	if num == nil {
		return "n/a"
	}
	val := float64(*num)
	if val < 0 {
		val = 0
	}
	units := []string{"B", "K", "M", "G", "T"}
	for i, unit := range units {
		if val < 1024.0 || i == len(units)-1 {
			if unit == "B" {
				return fmt.Sprintf("%dB", int64(math.Round(val)))
			}
			return fmt.Sprintf("%.1f%s", val, unit)
		}
		val /= 1024.0
	}
	return fmt.Sprintf("%dB", *num)
}

// FormatBytesPair formats an in/out byte pair or 'n/a' when both are unavailable.
func FormatBytesPair(bi, bo *int64) string {
	if bi == nil && bo == nil {
		return "n/a"
	}
	return FormatBytes(bi) + " / " + FormatBytes(bo)
}

// Truncate trims text to at most width runes, appending an ellipsis when truncated.
func Truncate(text string, width int) string {
	if width <= 0 {
		return ""
	}
	if utf8.RuneCountInString(text) <= width {
		return text
	}
	runes := []rune(text)
	if width == 1 {
		return string(runes[:1])
	}
	return string(runes[:width-1]) + "…"
}

// ClassifyDirections tags listen/in/out and deduplicates repeated socket entries per PID.
func ClassifyDirections(raw []Record) []Record {
	// shortcut: classifies inbound only when local port matches a LISTEN port of the same PID, upgrade to socket-level direction tracking if native OS socket APIs are added
	type pidPort struct {
		pid  int
		port int
	}
	listenPorts := make(map[pidPort]struct{})
	for _, rec := range raw {
		if rec.State == "LISTEN" {
			_, port, ok := SplitHostPort(rec.Local)
			if ok {
				listenPorts[pidPort{pid: rec.PID, port: port}] = struct{}{}
			}
		}
	}

	type dedupKey struct {
		pid       int
		direction string
		local     string
		remote    string
		state     string
	}
	seen := make(map[dedupKey]struct{}, len(raw))
	out := make([]Record, 0, len(raw))

	for _, rec := range raw {
		var dir string
		if rec.State == "LISTEN" {
			dir = "listen"
		} else {
			_, lport, ok := SplitHostPort(rec.Local)
			if ok {
				if _, matched := listenPorts[pidPort{pid: rec.PID, port: lport}]; matched {
					dir = "in"
				} else {
					dir = "out"
				}
			} else {
				dir = "out"
			}
		}

		key := dedupKey{
			pid:       rec.PID,
			direction: dir,
			local:     rec.Local,
			remote:    rec.Remote,
			state:     rec.State,
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		item := rec
		item.Direction = dir
		out = append(out, item)
	}
	return out
}

func int64Ptr(v int64) *int64 {
	return &v
}

func topHosts(counts map[string]int, limit int) []string {
	if len(counts) == 0 || limit <= 0 {
		return []string{}
	}
	type pair struct {
		host  string
		count int
	}
	pairs := make([]pair, 0, len(counts))
	for h, c := range counts {
		pairs = append(pairs, pair{host: h, count: c})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].count != pairs[j].count {
			return pairs[i].count > pairs[j].count
		}
		return pairs[i].host < pairs[j].host
	})
	if len(pairs) > limit {
		pairs = pairs[:limit]
	}
	res := make([]string, len(pairs))
	for i, p := range pairs {
		res[i] = p.host
	}
	return res
}

// AggregateByApp groups enriched connection records by app for CLI table and web API.
func AggregateByApp(records []Record) []AppSummary {
	type appGroup struct {
		app         string
		pids        map[int]struct{}
		pidBytes    map[int][2]int64
		outCounts   map[string]int
		inCounts    map[string]int
		outTotal    int
		inTotal     int
		connections []Record
		listeners   map[string]struct{}
	}

	groups := make(map[string]*appGroup)
	for _, rec := range records {
		grp, ok := groups[rec.App]
		if !ok {
			grp = &appGroup{
				app:         rec.App,
				pids:        make(map[int]struct{}),
				pidBytes:    make(map[int][2]int64),
				outCounts:   make(map[string]int),
				inCounts:    make(map[string]int),
				connections: make([]Record, 0),
				listeners:   make(map[string]struct{}),
			}
			groups[rec.App] = grp
		}
		grp.pids[rec.PID] = struct{}{}

		if rec.BytesIn != nil || rec.BytesOut != nil {
			var bi, bo int64
			if rec.BytesIn != nil {
				bi = *rec.BytesIn
			}
			if rec.BytesOut != nil {
				bo = *rec.BytesOut
			}
			prev := grp.pidBytes[rec.PID]
			if bi > prev[0] {
				prev[0] = bi
			}
			if bo > prev[1] {
				prev[1] = bo
			}
			grp.pidBytes[rec.PID] = prev
		}

		if rec.Direction == "listen" {
			if rec.Local != "" {
				grp.listeners[rec.Local] = struct{}{}
			}
			continue
		}

		grp.connections = append(grp.connections, rec)
		host := rec.Host
		if host == "" {
			if rip, _, ok := SplitHostPort(rec.Remote); ok || rip != "" {
				host = rip
			} else {
				host = rec.Remote
			}
		}
		switch rec.Direction {
		case "out":
			grp.outTotal++
			if host != "" {
				grp.outCounts[host]++
			}
		case "in":
			grp.inTotal++
			if host != "" {
				grp.inCounts[host]++
			}
		}
	}

	apps := make([]AppSummary, 0, len(groups))
	for _, grp := range groups {
		conns := grp.outTotal + grp.inTotal
		if conns == 0 {
			continue
		}

		var totalInPtr, totalOutPtr *int64
		if len(grp.pidBytes) > 0 {
			var sumIn, sumOut int64
			for _, v := range grp.pidBytes {
				sumIn += v[0]
				sumOut += v[1]
			}
			totalInPtr = int64Ptr(sumIn)
			totalOutPtr = int64Ptr(sumOut)
		}

		pids := make([]int, 0, len(grp.pids))
		for p := range grp.pids {
			pids = append(pids, p)
		}
		sort.Ints(pids)

		listeners := make([]string, 0, len(grp.listeners))
		for l := range grp.listeners {
			listeners = append(listeners, l)
		}
		sort.Strings(listeners)

		topOut := topHosts(grp.outCounts, 2)
		topInList := topHosts(grp.inCounts, 1)
		topIn := ""
		if len(topInList) > 0 {
			topIn = topInList[0]
		}

		apps = append(apps, AppSummary{
			App:         grp.app,
			PIDs:        pids,
			OutHosts:    topOut,
			OutUnique:   len(grp.outCounts),
			OutTotal:    grp.outTotal,
			InCount:     grp.inTotal,
			InTopHost:   topIn,
			Conns:       conns,
			BytesIn:     totalInPtr,
			BytesOut:    totalOutPtr,
			Connections: grp.connections,
			Listeners:   listeners,
		})
	}

	hasBytes := false
	for _, a := range apps {
		if a.BytesIn != nil || a.BytesOut != nil {
			hasBytes = true
			break
		}
	}

	if hasBytes {
		sort.Slice(apps, func(i, j int) bool {
			ti := int64(0)
			if apps[i].BytesIn != nil {
				ti += *apps[i].BytesIn
			}
			if apps[i].BytesOut != nil {
				ti += *apps[i].BytesOut
			}
			tj := int64(0)
			if apps[j].BytesIn != nil {
				tj += *apps[j].BytesIn
			}
			if apps[j].BytesOut != nil {
				tj += *apps[j].BytesOut
			}
			if ti != tj {
				return ti > tj
			}
			if apps[i].Conns != apps[j].Conns {
				return apps[i].Conns > apps[j].Conns
			}
			return strings.ToLower(apps[i].App) < strings.ToLower(apps[j].App)
		})
	} else {
		sort.Slice(apps, func(i, j int) bool {
			if apps[i].Conns != apps[j].Conns {
				return apps[i].Conns > apps[j].Conns
			}
			return strings.ToLower(apps[i].App) < strings.ToLower(apps[j].App)
		})
	}

	return apps
}

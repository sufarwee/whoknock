// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var durationRe = regexp.MustCompile(`(?i)^\s*(\d+)\s*([smhd])\s*$`)

// DefaultLogPath returns ~/.whoknocks/log.jsonl.
func DefaultLogPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".whoknocks", "log.jsonl")
	}
	return filepath.Join(home, ".whoknocks", "log.jsonl")
}

// ExpandHome expands a leading ~/ to the user's home directory.
func ExpandHome(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// ParseDuration parses duration strings like '24h', '30m', '7d', '45s'.
func ParseDuration(spec string) (time.Duration, error) {
	m := durationRe.FindStringSubmatch(spec)
	if m == nil {
		return 0, fmt.Errorf("Invalid duration '%s'. Expected e.g. 30m, 24h, 7d.", spec)
	}
	amount, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("Invalid duration '%s'. Expected e.g. 30m, 24h, 7d.", spec)
	}
	switch strings.ToLower(m[2]) {
	case "s":
		return time.Duration(amount) * time.Second, nil
	case "m":
		return time.Duration(amount) * time.Minute, nil
	case "h":
		return time.Duration(amount) * time.Hour, nil
	default:
		return time.Duration(amount) * 24 * time.Hour, nil
	}
}

// AppendLog appends a JSONL snapshot to logPath.
func AppendLog(records []Record, logPath string) error {
	// shortcut: unrotated append-only JSONL scanned linearly by --since, upgrade to SQLite or daily rotated logs for long-term 24/7 logging
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return err
	}
	entry := LogEntry{
		TS:      time.Now().UTC().Format(time.RFC3339Nano),
		OS:      osDisplayName(),
		Records: records,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(append(line, '\n'))
	return err
}

func parseISOUTC(tsRaw string) (time.Time, bool) {
	if tsRaw == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, tsRaw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// SummarizeLog summarizes JSONL snapshots within the requested --since window.
func SummarizeLog(sinceSpec, logPath, detailApp string, now time.Time) (string, error) {
	delta, err := ParseDuration(sinceSpec)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(logPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf("No log file found at %s. Run with --log first.", logPath), nil
	} else if err != nil {
		return "", err
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().Add(-delta)

	f, err := os.Open(logPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	type dedupKey struct {
		app       string
		pid       int
		direction string
		local     string
		remote    string
		state     string
	}

	snapshots := 0
	dedupOrder := make([]dedupKey, 0)
	dedupRecords := make(map[dedupKey]Record)

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry LogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		dt, ok := parseISOUTC(entry.TS)
		if !ok || dt.Before(cutoff) {
			continue
		}
		snapshots++

		for _, rec := range entry.Records {
			if rec.App == "" {
				continue
			}
			dir := rec.Direction
			if dir == "" {
				dir = "out"
			}
			key := dedupKey{
				app:       rec.App,
				pid:       rec.PID,
				direction: dir,
				local:     rec.Local,
				remote:    rec.Remote,
				state:     rec.State,
			}
			cur, exists := dedupRecords[key]
			if !exists {
				item := rec
				item.Direction = dir
				if item.Host == "" && item.Remote != "" {
					rip, _, _ := SplitHostPort(item.Remote)
					item.Host = rip
				}
				dedupRecords[key] = item
				dedupOrder = append(dedupOrder, key)
				continue
			}

			if rec.BytesIn != nil {
				prev := int64(0)
				if cur.BytesIn != nil {
					prev = *cur.BytesIn
				}
				if *rec.BytesIn > prev {
					cur.BytesIn = int64Ptr(*rec.BytesIn)
				} else if cur.BytesIn == nil {
					cur.BytesIn = int64Ptr(prev)
				}
			}
			if rec.BytesOut != nil {
				prev := int64(0)
				if cur.BytesOut != nil {
					prev = *cur.BytesOut
				}
				if *rec.BytesOut > prev {
					cur.BytesOut = int64Ptr(*rec.BytesOut)
				} else if cur.BytesOut == nil {
					cur.BytesOut = int64Ptr(prev)
				}
			}
			dedupRecords[key] = cur
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}

	header := fmt.Sprintf("Summary since %s (%d snapshots from %s):", sinceSpec, snapshots, logPath)
	if snapshots == 0 || len(dedupRecords) == 0 {
		return header + "\n(no logged connections in this window)", nil
	}

	records := make([]Record, 0, len(dedupOrder))
	for _, k := range dedupOrder {
		records = append(records, dedupRecords[k])
	}

	if detailApp != "" {
		return header + "\n" + RenderDetail(records, detailApp), nil
	}
	apps := AggregateByApp(records)
	return header + "\n" + RenderTable(apps, 0), nil
}

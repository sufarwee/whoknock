// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

func detectTerminalWidth() int {
	if cols := os.Getenv("COLUMNS"); cols != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(cols)); err == nil && n > 0 {
			return n
		}
	}
	return 100
}

func formatOutCell(row AppSummary) string {
	if len(row.OutHosts) == 0 {
		return "-"
	}
	s := strings.Join(row.OutHosts, ", ")
	extra := row.OutUnique - len(row.OutHosts)
	if extra > 0 {
		s += fmt.Sprintf(" (+%d)", extra)
	}
	return s
}

func formatInCell(row AppSummary) string {
	if row.InCount <= 0 {
		return "-"
	}
	if row.InTopHost != "" {
		return fmt.Sprintf("%d (%s)", row.InCount, row.InTopHost)
	}
	return strconv.Itoa(row.InCount)
}

func padRight(s string, width int) string {
	n := len([]rune(s))
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func padLeft(s string, width int) string {
	n := len([]rune(s))
	if n >= width {
		return s
	}
	return strings.Repeat(" ", width-n) + s
}

// RenderTable renders the aligned CLI summary table fitting one screen.
func RenderTable(apps []AppSummary, width int) string {
	if len(apps) == 0 {
		return "(no active connections)"
	}
	if width <= 0 {
		width = detectTerminalWidth()
	}
	usable := width
	if usable < 72 {
		usable = 72
	}
	if usable > 118 {
		usable = 118
	}

	wConns := 5
	wBytes := 17
	wApp := usable / 5
	if wApp < 14 {
		wApp = 14
	}
	if wApp > 22 {
		wApp = 22
	}
	rem := usable - (wApp + wConns + wBytes + 12)
	wOut := int(float64(rem) * 0.62)
	if wOut < 20 {
		wOut = 20
	}
	wIn := rem - wOut
	if wIn < 14 {
		wIn = 14
	}

	header := fmt.Sprintf(
		"%s | %s | %s | %s | %s",
		padRight("App", wApp),
		padRight("Out ->", wOut),
		padRight("In <-", wIn),
		padLeft("Conns", wConns),
		padLeft("Bytes in/out", wBytes),
	)
	sep := fmt.Sprintf(
		"%s-+-%s-+-%s-+-%s-+-%s",
		strings.Repeat("-", wApp),
		strings.Repeat("-", wOut),
		strings.Repeat("-", wIn),
		strings.Repeat("-", wConns),
		strings.Repeat("-", wBytes),
	)

	lines := make([]string, 0, len(apps)+2)
	lines = append(lines, header, sep)
	for _, row := range apps {
		appS := Truncate(row.App, wApp)
		outS := Truncate(formatOutCell(row), wOut)
		inS := Truncate(formatInCell(row), wIn)
		connsS := strconv.Itoa(row.Conns)
		bytesS := FormatBytesPair(row.BytesIn, row.BytesOut)
		lines = append(lines, fmt.Sprintf(
			"%s | %s | %s | %s | %s",
			padRight(appS, wApp),
			padRight(outS, wOut),
			padRight(inS, wIn),
			padLeft(connsS, wConns),
			padLeft(bytesS, wBytes),
		))
	}
	return strings.Join(lines, "\n")
}

func matchAppRecords(records []Record, appQuery string) []Record {
	q := strings.ToLower(strings.TrimSpace(appQuery))
	if q == "" {
		return nil
	}
	var exact []Record
	for _, r := range records {
		if strings.ToLower(r.App) == q {
			exact = append(exact, r)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	var partial []Record
	for _, r := range records {
		if strings.Contains(strings.ToLower(r.App), q) {
			partial = append(partial, r)
		}
	}
	return partial
}

func dirSortOrder(dir string) int {
	switch dir {
	case "out":
		return 0
	case "in":
		return 1
	case "listen":
		return 2
	default:
		return 9
	}
}

// RenderDetail lists every connection (including LISTEN) for a matching app.
func RenderDetail(records []Record, appQuery string) string {
	matched := matchAppRecords(records, appQuery)
	if len(matched) == 0 {
		return fmt.Sprintf("No connections found matching '%s'.", appQuery)
	}

	sort.Slice(matched, func(i, j int) bool {
		ai := strings.ToLower(matched[i].App)
		aj := strings.ToLower(matched[j].App)
		if ai != aj {
			return ai < aj
		}
		di := dirSortOrder(matched[i].Direction)
		dj := dirSortOrder(matched[j].Direction)
		if di != dj {
			return di < dj
		}
		if matched[i].PID != matched[j].PID {
			return matched[i].PID < matched[j].PID
		}
		if matched[i].Local != matched[j].Local {
			return matched[i].Local < matched[j].Local
		}
		return matched[i].Remote < matched[j].Remote
	})

	lines := make([]string, 0, len(matched)+3)
	lines = append(lines, fmt.Sprintf("Detail for '%s' (%d sockets):", appQuery, len(matched)))
	lines = append(lines, fmt.Sprintf(
		"%s | %s | %s | %s | %s | %s",
		padRight("App", 20),
		padRight("Dir", 6),
		padLeft("PID", 6),
		padRight("Local", 26),
		padRight("Remote / Host", 34),
		padLeft("Bytes in/out", 17),
	))
	lines = append(lines, fmt.Sprintf(
		"%s-+-%s-+-%s-+-%s-+-%s-+-%s",
		strings.Repeat("-", 20),
		strings.Repeat("-", 6),
		strings.Repeat("-", 6),
		strings.Repeat("-", 26),
		strings.Repeat("-", 34),
		strings.Repeat("-", 17),
	))

	for _, r := range matched {
		dirLbl := r.Direction
		switch r.Direction {
		case "out":
			dirLbl = "Out ->"
		case "in":
			dirLbl = "In <-"
		case "listen":
			dirLbl = "LISTEN"
		}
		rem := r.Remote
		if rem == "" {
			rem = "-"
		}
		remDisplay := rem
		if r.Host != "" && !strings.Contains(rem, r.Host) {
			remDisplay = fmt.Sprintf("%s (%s)", rem, r.Host)
		}
		bytesS := FormatBytesPair(r.BytesIn, r.BytesOut)
		lines = append(lines, fmt.Sprintf(
			"%s | %s | %s | %s | %s | %s",
			padRight(Truncate(r.App, 20), 20),
			padRight(dirLbl, 6),
			padLeft(strconv.Itoa(r.PID), 6),
			padRight(Truncate(r.Local, 26), 26),
			padRight(Truncate(remDisplay, 34), 34),
			padLeft(bytesS, 17),
		))
	}
	return strings.Join(lines, "\n")
}

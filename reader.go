// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

func runCmd(timeout time.Duration, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard

	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			return "", -1, err
		}
	}
	return out.String(), code, nil
}

// ParseLsof parses `lsof -nP -i +c 0` output into raw connection records.
func ParseLsof(text string) []Record {
	records := make([]Record, 0)
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "COMMAND ") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 8 || !isAllDigits(parts[1]) {
			continue
		}

		tcpIdx := -1
		for idx := 5; idx < len(parts)-2; idx++ {
			if parts[idx] == "TCP" {
				tcpIdx = idx
				break
			}
		}
		if tcpIdx == -1 {
			continue
		}

		stateTok := parts[tcpIdx+2]
		if !strings.HasPrefix(stateTok, "(") || !strings.HasSuffix(stateTok, ")") || len(stateTok) < 3 {
			continue
		}
		state := strings.ToUpper(stateTok[1 : len(stateTok)-1])
		if state != "ESTABLISHED" && state != "LISTEN" {
			continue
		}

		pid, err := strconv.Atoi(parts[1])
		if err != nil {
			continue
		}
		app := UnescapeLsofName(parts[0])
		name := parts[tcpIdx+1]

		var local, remote, dir string
		if state == "ESTABLISHED" {
			arrow := strings.Index(name, "->")
			if arrow == -1 {
				continue
			}
			local = name[:arrow]
			remote = name[arrow+2:]
			dir = "out"
		} else {
			local = name
			remote = ""
			dir = "listen"
		}

		records = append(records, Record{
			App:       app,
			PID:       pid,
			Direction: dir,
			Local:     local,
			Remote:    remote,
			State:     state,
		})
	}
	return records
}

// ParseNettop parses `nettop -P -L 1 -x` CSV output into pid -> [bytes_in, bytes_out].
func ParseNettop(text string) map[int][2]int64 {
	var nonEmpty []string
	for _, ln := range strings.Split(text, "\n") {
		if strings.TrimSpace(ln) != "" {
			nonEmpty = append(nonEmpty, ln)
		}
	}
	if len(nonEmpty) == 0 {
		return nil
	}

	r := csv.NewReader(strings.NewReader(strings.Join(nonEmpty, "\n")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 {
		return nil
	}

	inIdx, outIdx := -1, -1
	for i, col := range rows[0] {
		c := strings.TrimSpace(col)
		if c == "bytes_in" {
			inIdx = i
		} else if c == "bytes_out" {
			outIdx = i
		}
	}
	if inIdx == -1 || outIdx == -1 {
		return nil
	}

	minCols := inIdx
	if outIdx > minCols {
		minCols = outIdx
	}
	if minCols < 1 {
		minCols = 1
	}

	result := make(map[int][2]int64)
	for _, row := range rows[1:] {
		if len(row) <= minCols {
			continue
		}
		procCol := strings.TrimSpace(row[1])
		dot := strings.LastIndexByte(procCol, '.')
		if dot == -1 {
			continue
		}
		pidStr := procCol[dot+1:]
		if !isAllDigits(pidStr) {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}

		inStr := strings.TrimSpace(row[inIdx])
		if inStr == "" {
			inStr = "0"
		}
		outStr := strings.TrimSpace(row[outIdx])
		if outStr == "" {
			outStr = "0"
		}
		bi, errIn := strconv.ParseInt(inStr, 10, 64)
		bo, errOut := strconv.ParseInt(outStr, 10, 64)
		if errIn != nil || errOut != nil {
			continue
		}
		result[pid] = [2]int64{bi, bo}
	}

	if len(result) == 0 {
		return nil
	}
	return result
}

// ReadMacOS reads active TCP sockets and per-PID byte counts on macOS without sudo.
func ReadMacOS() []Record {
	// shortcut: polls lsof/nettop subprocesses and uses cumulative per-PID bytes, upgrade to native Darwin libproc/NStat APIs for per-connection deltas
	var (
		lsofOut   string
		lsofErr   error
		nettopOut string
		nettopErr error
		wg        sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		lsofOut, _, lsofErr = runCmd(8*time.Second, "lsof", "-nP", "-i", "+c", "0")
	}()
	go func() {
		defer wg.Done()
		nettopOut, _, nettopErr = runCmd(8*time.Second, "nettop", "-P", "-L", "1", "-x")
	}()
	wg.Wait()

	if lsofErr != nil {
		return []Record{}
	}
	records := ParseLsof(lsofOut)

	if nettopErr == nil {
		if pidBytes := ParseNettop(nettopOut); pidBytes != nil {
			for i := range records {
				pair, ok := pidBytes[records[i].PID]
				var bi, bo int64
				if ok {
					bi = pair[0]
					bo = pair[1]
				}
				records[i].BytesIn = int64Ptr(bi)
				records[i].BytesOut = int64Ptr(bo)
			}
		}
	}

	return ClassifyDirections(records)
}

func normalizeWinState(raw any) string {
	switch v := raw.(type) {
	case float64:
		switch int(v) {
		case 2:
			return "LISTEN"
		case 5:
			return "ESTABLISHED"
		default:
			return ""
		}
	case int:
		switch v {
		case 2:
			return "LISTEN"
		case 5:
			return "ESTABLISHED"
		default:
			return ""
		}
	case string:
		s := strings.ToUpper(strings.TrimSpace(v))
		switch s {
		case "LISTEN", "LISTENING":
			return "LISTEN"
		case "ESTABLISHED":
			return "ESTABLISHED"
		default:
			return ""
		}
	default:
		return ""
	}
}

func decodeOneOrMany(raw json.RawMessage) []json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err == nil {
			return items
		}
		return nil
	}
	if trimmed[0] == '{' {
		return []json.RawMessage{trimmed}
	}
	return nil
}

// ParsePsNetTCP parses PowerShell Get-NetTCPConnection + Get-Process JSON output.
func ParsePsNetTCP(text string) []Record {
	s := strings.TrimSpace(text)
	if s == "" {
		return []Record{}
	}

	type psConn struct {
		LocalAddress  string `json:"LocalAddress"`
		LocalPort     int    `json:"LocalPort"`
		RemoteAddress string `json:"RemoteAddress"`
		RemotePort    int    `json:"RemotePort"`
		State         any    `json:"State"`
		OwningProcess *int   `json:"OwningProcess"`
		ProcessName   string `json:"ProcessName"`
	}
	type psProc struct {
		ID          *int   `json:"Id"`
		ProcessName string `json:"ProcessName"`
	}

	procMap := make(map[int]string)
	var connMessages []json.RawMessage

	var topObj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &topObj); err == nil && topObj != nil {
		if rawConns, hasConns := topObj["connections"]; hasConns {
			connMessages = decodeOneOrMany(rawConns)
			if rawProcs, hasProcs := topObj["processes"]; hasProcs {
				for _, pRaw := range decodeOneOrMany(rawProcs) {
					var p psProc
					if err := json.Unmarshal(pRaw, &p); err == nil && p.ID != nil && p.ProcessName != "" {
						procMap[*p.ID] = p.ProcessName
					}
				}
			}
		} else {
			connMessages = []json.RawMessage{json.RawMessage(s)}
		}
	} else {
		connMessages = decodeOneOrMany(json.RawMessage(s))
	}

	records := make([]Record, 0, len(connMessages))
	for _, cRaw := range connMessages {
		var item psConn
		if err := json.Unmarshal(cRaw, &item); err != nil {
			continue
		}
		state := normalizeWinState(item.State)
		if state == "" || item.OwningProcess == nil {
			continue
		}
		pid := *item.OwningProcess
		app := item.ProcessName
		if app == "" {
			if name, ok := procMap[pid]; ok && name != "" {
				app = name
			} else {
				app = fmt.Sprintf("pid:%d", pid)
			}
		}

		local := FormatEndpoint(item.LocalAddress, item.LocalPort, item.LocalAddress != "")
		remote := ""
		dir := "listen"
		if state == "ESTABLISHED" {
			remote = FormatEndpoint(item.RemoteAddress, item.RemotePort, item.RemoteAddress != "")
			dir = "out"
		}

		records = append(records, Record{
			App:       app,
			PID:       pid,
			Direction: dir,
			Local:     local,
			Remote:    remote,
			State:     state,
		})
	}
	return records
}

// ParseTasklist parses `tasklist /FO CSV /NH` output into pid -> process name.
func ParseTasklist(text string) map[int]string {
	mapping := make(map[int]string)
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return mapping
	}
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		name := strings.TrimSpace(row[0])
		pidStr := strings.TrimSpace(row[1])
		if !isAllDigits(pidStr) {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}
		if len(name) >= 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
			name = name[:len(name)-4]
		}
		if name == "" {
			name = fmt.Sprintf("pid:%d", pid)
		}
		mapping[pid] = name
	}
	return mapping
}

// ParseNetstat parses `netstat -ano` TCP output with optional PID->name mapping.
func ParseNetstat(text string, pidNames map[int]string) []Record {
	records := make([]Record, 0)
	for _, line := range strings.Split(text, "\n") {
		parts := strings.Fields(line)
		if len(parts) < 5 || strings.ToUpper(parts[0]) != "TCP" {
			continue
		}
		state := normalizeWinState(parts[3])
		if state == "" || !isAllDigits(parts[4]) {
			continue
		}
		pid, err := strconv.Atoi(parts[4])
		if err != nil {
			continue
		}
		app := fmt.Sprintf("pid:%d", pid)
		if pidNames != nil {
			if name, ok := pidNames[pid]; ok && name != "" {
				app = name
			}
		}
		local := parts[1]
		remote := ""
		dir := "listen"
		if state == "ESTABLISHED" {
			remote = parts[2]
			dir = "out"
		}
		records = append(records, Record{
			App:       app,
			PID:       pid,
			Direction: dir,
			Local:     local,
			Remote:    remote,
			State:     state,
		})
	}
	return records
}

// ReadWindows reads active TCP sockets on Windows without admin (no per-process bytes).
func ReadWindows() []Record {
	psScript := "$c = Get-NetTCPConnection -State Established,Listen -ErrorAction SilentlyContinue " +
		"| Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess; " +
		"$p = Get-Process -ErrorAction SilentlyContinue | Select-Object Id,ProcessName; " +
		"@{connections=$c;processes=$p} | ConvertTo-Json -Compress -Depth 4"

	if psOut, code, err := runCmd(10*time.Second, "powershell", "-NoProfile", "-Command", psScript); err == nil && code == 0 && strings.TrimSpace(psOut) != "" {
		records := ParsePsNetTCP(psOut)
		if len(records) > 0 {
			return ClassifyDirections(records)
		}
	}

	netstatOut, _, err := runCmd(10*time.Second, "netstat", "-ano")
	if err != nil {
		return []Record{}
	}
	var pidNames map[int]string
	if tlOut, _, tlErr := runCmd(10*time.Second, "tasklist", "/FO", "CSV", "/NH"); tlErr == nil {
		pidNames = ParseTasklist(tlOut)
	}
	return ClassifyDirections(ParseNetstat(netstatOut, pidNames))
}

// ReadConnections dispatches the OS-specific socket reader.
func ReadConnections() []Record {
	switch runtime.GOOS {
	case "darwin":
		return ReadMacOS()
	case "windows":
		return ReadWindows()
	default:
		fmt.Fprintf(os.Stderr, "whoknock: unsupported OS '%s' (supports macOS and Windows).\n", runtime.GOOS)
		return []Record{}
	}
}

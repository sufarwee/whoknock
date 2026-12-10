// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func printUsage(fs *flag.FlagSet, defaultLog string) {
	out := fs.Output()
	fmt.Fprintln(out, "usage: whoknocks [--detail APP] [--watch] [--web] [--no-open] [--no-dns] [--log] [--since DURATION] [--log-file PATH]")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "View-only local network connection viewer for macOS and Windows.")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "options:")
	fmt.Fprintln(out, "  --detail APP        List every connection for matching app name.")
	fmt.Fprintln(out, "  --watch             Refresh CLI output every 2 seconds.")
	fmt.Fprintln(out, "  --web               Start local 127.0.0.1 web viewer on a free port.")
	fmt.Fprintln(out, "  --no-open           With --web, print URL without opening browser.")
	fmt.Fprintln(out, "  --no-dns            Skip reverse DNS lookups.")
	fmt.Fprintf(out, "  --log               Append JSONL snapshots to %s.\n", defaultLog)
	fmt.Fprintln(out, "  --since DURATION    Summarize logged snapshots (e.g. 24h, 30m, 7d).")
	fmt.Fprintf(out, "  --log-file PATH     Override log file path (default: %s).\n", defaultLog)
	fmt.Fprintln(out, "  -h, --help          Show this help message and exit.")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "View-only & 100% local (never blocks, kills, or alters anything).")
	fmt.Fprintln(out, "Limits:")
	for _, item := range Limits {
		fmt.Fprintf(out, "  - %s\n", item)
	}
}

func run(args []string) int {
	defaultLog := DefaultLogPath()
	fs := flag.NewFlagSet("whoknocks", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)

	detailApp := fs.String("detail", "", "List every connection for matching app name.")
	watch := fs.Bool("watch", false, "Refresh CLI output every 2 seconds.")
	web := fs.Bool("web", false, "Start local 127.0.0.1 web viewer on a free port.")
	noOpen := fs.Bool("no-open", false, "With --web, print URL without opening browser.")
	noDNS := fs.Bool("no-dns", false, "Skip reverse DNS lookups.")
	logFlag := fs.Bool("log", false, "Append JSONL snapshots to log file.")
	since := fs.String("since", "", "Summarize logged snapshots (e.g. 24h, 30m, 7d).")
	logFile := fs.String("log-file", "", "Override log file path.")

	fs.Usage = func() {
		printUsage(fs, defaultLog)
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	logPath := defaultLog
	if *logFile != "" {
		logPath = ExpandHome(*logFile)
	}

	if *since != "" {
		summary, err := SummarizeLog(*since, logPath, *detailApp, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 2
		}
		fmt.Println(summary)
		return 0
	}

	resolver := NewReverseDNS(!*noDNS, time.Second)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *web {
		activeLog := ""
		if *logFlag {
			activeLog = logPath
		}
		if err := RunWeb(ctx, resolver, !*noOpen, activeLog); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		return 0
	}

	renderOnce := func() string {
		raw := ReadConnections()
		enriched := EnrichHosts(raw, resolver)
		if *logFlag {
			if err := AppendLog(enriched, logPath); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to write log: %v\n", err)
			}
		}
		if *detailApp != "" {
			return RenderDetail(enriched, *detailApp)
		}
		return RenderTable(AggregateByApp(enriched), 0)
	}

	if !*watch {
		fmt.Println(renderOnce())
		return 0
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		out := renderOnce()
		ts := time.Now().Format("2006-01-02 15:04:05")
		fmt.Printf("\033[H\033[Jwhoknocks · %s · view-only (Ctrl+C to stop)\n\n%s\n", ts, out)

		select {
		case <-ctx.Done():
			fmt.Println("\nStopped.")
			return 0
		case <-ticker.C:
		}
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

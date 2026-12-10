// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"time"
)

//go:embed web/index.html
var webHTML []byte

// BuildSnapshotPayload collects one snapshot, optionally logs it, and returns the API payload.
func BuildSnapshotPayload(resolver *ReverseDNS, logPath string, readerFn func() []Record) SnapshotPayload {
	if readerFn == nil {
		readerFn = ReadConnections
	}
	raw := readerFn()
	enriched := EnrichHosts(raw, resolver)
	if logPath != "" {
		_ = AppendLog(enriched, logPath)
	}
	apps := AggregateByApp(enriched)
	limitsCopy := make([]string, len(Limits))
	copy(limitsCopy, Limits)
	return SnapshotPayload{
		TS:       time.Now().UTC().Format(time.RFC3339Nano),
		OS:       osDisplayName(),
		ViewOnly: true,
		Limits:   limitsCopy,
		Apps:     apps,
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
}

// NewWebHandler returns the read-only HTTP handler for /, /api, and /events.
func NewWebHandler(resolver *ReverseDNS, logPath string, readerFn func() []Record, sseInterval time.Duration) http.Handler {
	if sseInterval <= 0 {
		sseInterval = 2 * time.Second
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte("Read-only server: GET only.\n"))
			return
		}

		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(webHTML)
		case "/api":
			payload := BuildSnapshotPayload(resolver, logPath, readerFn)
			body, err := json.Marshal(payload)
			if err != nil {
				http.Error(w, "Internal Server Error\n", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "/events":
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "Streaming unsupported\n", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)

			sendEvent := func() bool {
				payload := BuildSnapshotPayload(resolver, logPath, readerFn)
				body, err := json.Marshal(payload)
				if err != nil {
					return false
				}
				if _, err := fmt.Fprintf(w, "data: %s\n\n", body); err != nil {
					return false
				}
				flusher.Flush()
				return true
			}

			if !sendEvent() {
				return
			}
			ticker := time.NewTicker(sseInterval)
			defer ticker.Stop()

			for {
				select {
				case <-r.Context().Done():
					return
				case <-ticker.C:
					if !sendEvent() {
						return
					}
				}
			}
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Not Found\n"))
		}
	})
}

// StartWebServer binds strictly to 127.0.0.1 on a free port and returns the server, listener, and base URL.
func StartWebServer(resolver *ReverseDNS, logPath string, readerFn func() []Record, sseInterval time.Duration) (*http.Server, net.Listener, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, "", err
	}
	srv := &http.Server{
		Handler:           NewWebHandler(resolver, logPath, readerFn, sseInterval),
		ReadHeaderTimeout: 5 * time.Second,
	}
	url := fmt.Sprintf("http://%s/", ln.Addr().String())
	return srv, ln, url, nil
}

func openBrowserURL(url string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", url).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

// RunWeb starts the local 127.0.0.1 web viewer and blocks until ctx is cancelled.
func RunWeb(ctx context.Context, resolver *ReverseDNS, openBrowser bool, logPath string) error {
	srv, ln, url, err := StartWebServer(resolver, logPath, ReadConnections, 2*time.Second)
	if err != nil {
		return err
	}
	fmt.Printf("whoknocks web viewer (view-only, local only): %s\n", url)
	fmt.Println("Press Ctrl+C to stop.")
	if openBrowser {
		openBrowserURL(url)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		fmt.Println("\nStopped.")
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

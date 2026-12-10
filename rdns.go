// Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee

package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type rdnsEntry struct {
	host      string
	expiresAt time.Time
}

// ReverseDNS resolves remote IPs concurrently with a strict timeout and TTL cache.
type ReverseDNS struct {
	enabled    bool
	timeout    time.Duration
	ttl        time.Duration
	negTTL     time.Duration
	maxEntries int
	lookupFn   func(ctx context.Context, ip string) (string, error)
	nowFn      func() time.Time

	mu    sync.RWMutex
	cache map[string]rdnsEntry
}

// NewReverseDNS constructs a cached reverse DNS resolver.
func NewReverseDNS(enabled bool, timeout time.Duration) *ReverseDNS {
	if timeout <= 0 {
		timeout = time.Second
	}
	return &ReverseDNS{
		enabled:    enabled,
		timeout:    timeout,
		ttl:        5 * time.Minute,
		negTTL:     1 * time.Minute,
		maxEntries: 4096,
		lookupFn: func(ctx context.Context, ip string) (string, error) {
			names, err := net.DefaultResolver.LookupAddr(ctx, ip)
			if err != nil || len(names) == 0 {
				return "", err
			}
			return strings.TrimSuffix(strings.TrimSpace(names[0]), "."), nil
		},
		nowFn: time.Now,
		cache: make(map[string]rdnsEntry),
	}
}

func shouldSkipRDNS(ip string) bool {
	if ip == "" || ip == "*" || ip == "0.0.0.0" || ip == "::" || ip == "::1" {
		return true
	}
	low := strings.ToLower(ip)
	return strings.HasPrefix(low, "127.") || strings.HasPrefix(low, "fe80:")
}

// ResolveMany resolves a slice of IPs concurrently, respecting the configured timeout and TTL cache.
func (r *ReverseDNS) ResolveMany(ips []string) map[string]string {
	result := make(map[string]string, len(ips))
	pending := make([]string, 0)
	pendingSeen := make(map[string]struct{})
	now := r.nowFn()

	r.mu.RLock()
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		if !r.enabled || shouldSkipRDNS(ip) {
			result[ip] = ip
			continue
		}
		if entry, ok := r.cache[ip]; ok && now.Before(entry.expiresAt) {
			result[ip] = entry.host
			continue
		}
		if _, dup := pendingSeen[ip]; !dup {
			pendingSeen[ip] = struct{}{}
			pending = append(pending, ip)
		}
	}
	r.mu.RUnlock()

	if len(pending) == 0 {
		return result
	}

	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	type lookupRes struct {
		ip       string
		host     string
		resolved bool
	}

	outCh := make(chan lookupRes, len(pending))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup

	for _, ip := range pending {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				outCh <- lookupRes{ip: target, host: target, resolved: false}
				return
			}

			host, err := r.lookupFn(ctx, target)
			host = strings.TrimSpace(host)
			if err != nil || host == "" {
				outCh <- lookupRes{ip: target, host: target, resolved: false}
				return
			}
			outCh <- lookupRes{ip: target, host: host, resolved: true}
		}(ip)
	}

	wg.Wait()
	close(outCh)

	nowDone := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.cache) >= r.maxEntries {
		for k, v := range r.cache {
			if !nowDone.Before(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= r.maxEntries {
			r.cache = make(map[string]rdnsEntry)
		}
	}

	for item := range outCh {
		ttl := r.negTTL
		if item.resolved {
			ttl = r.ttl
		}
		r.cache[item.ip] = rdnsEntry{
			host:      item.host,
			expiresAt: nowDone.Add(ttl),
		}
		result[item.ip] = item.host
	}

	return result
}

// EnrichHosts attaches resolved Host fields to records without mutating the input slice.
func EnrichHosts(records []Record, resolver *ReverseDNS) []Record {
	ips := make([]string, 0, len(records))
	for _, rec := range records {
		if rec.Remote != "" && (rec.Direction == "in" || rec.Direction == "out") {
			if rip, _, _ := SplitHostPort(rec.Remote); rip != "" {
				ips = append(ips, rip)
			}
		}
	}

	var ipMap map[string]string
	if resolver != nil {
		ipMap = resolver.ResolveMany(ips)
	}

	enriched := make([]Record, len(records))
	for i, rec := range records {
		item := rec
		if item.Remote != "" {
			rip, _, _ := SplitHostPort(item.Remote)
			if h, ok := ipMap[rip]; ok && h != "" {
				item.Host = h
			} else {
				item.Host = rip
			}
		} else {
			item.Host = ""
		}
		enriched[i] = item
	}
	return enriched
}

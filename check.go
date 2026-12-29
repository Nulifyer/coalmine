package main

import (
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/nulifyer/coalmine/internal/guard"
)

const (
	errorNoClient = "no_client_address"
	errorPanic    = "panic"
)

// checker answers Traefik ForwardAuth requests: 200 lets the request through,
// 403 refuses it.
type checker struct {
	engine  *guard.Engine
	logger  *slog.Logger
	metrics *metrics
}

func (c *checker) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/check", c.check)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	return mux
}

func (c *checker) check(w http.ResponseWriter, r *http.Request) {
	// A bug in the guard must not take the sites down, so it allows.
	defer func() {
		if failure := recover(); failure != nil {
			c.metrics.errors.WithLabelValues(errorPanic).Inc()
			c.logger.Error("check_error", "error", failure, "stack", string(debug.Stack()))
			w.WriteHeader(http.StatusOK)
		}
	}()

	started := time.Now()
	rules := c.engine.Rules()
	peer, ok := peerAddress(r.Header)
	if !ok {
		c.metrics.errors.WithLabelValues(errorNoClient).Inc()
		c.logger.Error("check_error", "error", "X-Forwarded-For holds no valid address",
			"x_forwarded_for", clean(r.Header.Get("X-Forwarded-For"), 200))
		w.WriteHeader(http.StatusOK)
		return
	}
	client, proxied := rules.ResolveClient(peer, r.Header)
	request := guard.Request{
		Client:  client,
		Proxied: proxied,
		Scheme:  r.Header.Get("X-Forwarded-Proto"),
		Host:    r.Header.Get("X-Forwarded-Host"),
		Method:  r.Header.Get("X-Forwarded-Method"),
		URI:     r.Header.Get("X-Forwarded-Uri"),
		Header:  r.Header,
	}
	verdict := c.engine.Decide(started, request)
	c.metrics.record(verdict, rules.Mode, time.Since(started))
	for _, outcome := range verdict.Outcomes {
		c.log(request, peer, verdict.Key, outcome)
	}

	if verdict.Block {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// peerAddress reads the address of the TCP peer. Traefik writes it as the last
// entry of X-Forwarded-For. Entries before it can come from the client.
func peerAddress(header http.Header) (netip.Addr, bool) {
	values := header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return netip.Addr{}, false
	}
	last := values[len(values)-1]
	last = strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])
	addr, err := netip.ParseAddr(last)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

func (c *checker) log(request guard.Request, peer netip.Addr, key string, outcome guard.Outcome) {
	path, _, _ := strings.Cut(request.URI, "?") // a query can hold tokens
	c.logger.Info("decision",
		"mode", outcome.Mode,
		"action", outcome.Action,
		"rules", outcome.Rules,
		"points", outcome.Points,
		"window_score", outcome.WindowScore,
		"client_ip", request.Client.String(),
		"key", key,
		"peer_ip", peer.String(),
		"proxied", request.Proxied,
		"scheme", clean(request.Scheme, 16),
		"host", clean(guard.NormalizeHost(request.Host), 255),
		"method", clean(request.Method, 32),
		"path", clean(path, 1024),
		"user_agent", clean(request.Header.Get("User-Agent"), 300),
		"sec_fetch_site", clean(request.Header.Get("Sec-Fetch-Site"), 32),
	)
	if ban := outcome.Ban; ban != nil {
		c.logger.Warn("ban",
			"mode", outcome.Mode,
			"action", "ban",
			"client_ip", request.Client.String(),
			"key", key,
			"reason", ban.Reason,
			"offence", ban.Offence,
			"duration_s", int(ban.Duration.Seconds()),
			"expires", ban.Until.UTC().Format(time.RFC3339),
			"proxied", request.Proxied,
			"firewall", ban.Firewall,
		)
	}
}

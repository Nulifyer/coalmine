package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/nulifyer/coalmine/internal/guard"
)

type fixture struct {
	t       *testing.T
	log     *bytes.Buffer
	engine  *guard.Engine
	metrics *metrics
	checker *checker
	rules   *rulesFile
	path    string
}

func setup(t *testing.T, mode string) *fixture {
	t.Helper()
	data, err := os.ReadFile("rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rules.yaml")
	text := strings.Replace(string(data), "\nmode: observe", "\nmode: "+mode, 1)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	output := &bytes.Buffer{}
	logger, err := newLogger(output, "INFO")
	if err != nil {
		t.Fatal(err)
	}
	engine := guard.NewEngine(guard.Disabled())
	m := newMetrics(engine)
	f := &fixture{
		t: t, log: output, engine: engine, metrics: m, path: path,
		checker: &checker{engine: engine, logger: logger, metrics: m},
		rules:   &rulesFile{path: path, engine: engine, logger: logger, metrics: m},
	}
	if !f.rules.reload() {
		t.Fatal("rules did not load: ", output)
	}
	return f
}

// ask sends a ForwardAuth request the way Traefik does.
func (f *fixture) ask(peer, host, uri string, extra ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.Header.Set("X-Forwarded-For", peer)
	r.Header.Set("X-Forwarded-Host", host)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Method", "GET")
	r.Header.Set("X-Forwarded-Uri", uri)
	for i := 0; i < len(extra); i += 2 {
		r.Header.Set(extra[i], extra[i+1])
	}
	w := httptest.NewRecorder()
	f.checker.handler().ServeHTTP(w, r)
	return w
}

// events returns the log lines with this event name.
func (f *fixture) events(name string) []map[string]any {
	f.t.Helper()
	var found []map[string]any
	for line := range strings.Lines(f.log.String()) {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			f.t.Fatalf("log line is not JSON: %q", line)
		}
		if entry["event"] == name {
			found = append(found, entry)
		}
	}
	return found
}

func (f *fixture) metric(line string) bool {
	w := httptest.NewRecorder()
	f.metrics.handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return strings.Contains(w.Body.String(), "\n"+line+"\n")
}

func TestCheckEnforces(t *testing.T) {
	f := setup(t, "enforce")
	if got := f.ask("203.0.113.1", "nulteck.com", "/").Code; got != http.StatusOK {
		t.Fatalf("clean request: %d", got)
	}
	if len(f.events("decision")) != 0 {
		t.Error("clean requests must not be logged")
	}
	refused := f.ask("203.0.113.1", "nulteck.com", "/.env?token=secret", "User-Agent", "x\ny")
	if refused.Code != http.StatusForbidden || refused.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("canary: %d %v", refused.Code, refused.Header())
	}
	if got := f.ask("203.0.113.1", "immich.nulteck.com", "/").Code; got != http.StatusForbidden {
		t.Errorf("a ban must cover every host: %d", got)
	}
	if strings.Contains(f.log.String(), "secret") {
		t.Error("the query was logged")
	}
	ban := f.events("ban")
	if len(ban) != 1 || ban[0]["client_ip"] != "203.0.113.1" || ban[0]["reason"] != "canary" || ban[0]["firewall"] != false || ban[0]["mode"] != "enforce" {
		t.Errorf("ban event: %v", ban)
	}
	for _, line := range []string{
		`coalmine_requests_total{action="allow",mode="enforce"} 1`,
		`coalmine_requests_total{action="ban",mode="enforce"} 1`,
		`coalmine_requests_total{action="block",mode="enforce"} 1`,
		`coalmine_active_bans{mode="enforce"} 1`,
		`coalmine_config_ok 1`,
	} {
		if !f.metric(line) {
			t.Errorf("missing metric %s", line)
		}
	}
}

func TestCheckObserves(t *testing.T) {
	f := setup(t, "observe")
	for range 3 {
		if got := f.ask("203.0.113.1", "nulteck.com", "/.env").Code; got != http.StatusOK {
			t.Fatalf("observe mode answered %d", got)
		}
	}
	if bans := f.events("ban"); len(bans) != 1 || bans[0]["mode"] != "observe" {
		t.Errorf("would-be bans: %v", bans)
	}
}

func TestClientAddress(t *testing.T) {
	f := setup(t, "enforce")
	// The first entries come from the client. Traefik adds the last one.
	f.ask("198.51.100.9, 203.0.113.1", "nulteck.com", "/.env", "X-Real-Ip", "198.51.100.8", "Cf-Connecting-Ip", "198.51.100.7")
	// Through Cloudflare the visitor is in Cf-Connecting-Ip.
	f.ask("172.64.1.1", "nulteck.com", "/.env", "Cf-Connecting-Ip", "2001:db8::7")
	bans := f.events("ban")
	if len(bans) != 2 || bans[0]["client_ip"] != "203.0.113.1" || bans[1]["client_ip"] != "2001:db8::7" || bans[1]["key"] != "2001:db8::/64" {
		t.Fatalf("banned the wrong source: %v", bans)
	}
	if got := f.ask("172.64.1.1", "nulteck.com", "/", "Cf-Connecting-Ip", "198.51.100.50").Code; got != http.StatusOK {
		t.Errorf("another visitor behind the same Cloudflare address got %d", got)
	}
}

func TestCheckFailsOpen(t *testing.T) {
	f := setup(t, "enforce")
	for _, peer := range []string{"", "junk", "203.0.113.1, "} {
		if got := f.ask(peer, "nulteck.com", "/.env").Code; got != http.StatusOK {
			t.Errorf("peer %q: %d", peer, got)
		}
	}
	f.engine.OnChange = func(string, *guard.Record) { panic("boom") }
	if got := f.ask("203.0.113.1", "nulteck.com", "/.env").Code; got != http.StatusOK {
		t.Errorf("a panic answered %d", got)
	}
	if !f.metric(`coalmine_errors_total{reason="panic"} 1`) || !f.metric(`coalmine_errors_total{reason="no_client_address"} 3`) {
		t.Error("errors were not counted")
	}
	f.engine.OnChange = nil
	done := make(chan int)
	go func() { done <- f.ask("203.0.113.2", "nulteck.com", "/").Code }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the panic left the engine locked")
	}
}

func TestReload(t *testing.T) {
	f := setup(t, "enforce")
	write := func(text string) {
		if err := os.WriteFile(f.path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good, _ := os.ReadFile(f.path)
	if f.rules.reload() {
		t.Error("an unchanged file was applied again")
	}
	write("mode: enforce\nrules: [")
	for range 3 {
		f.rules.reload()
	}
	if got := f.ask("203.0.113.1", "nulteck.com", "/.env").Code; got != http.StatusForbidden || !f.metric("coalmine_config_ok 0") {
		t.Errorf("a broken file must leave the old rules in force: %d", got)
	}
	if got := len(f.events("config")); got != 2 {
		t.Errorf("%d config events, want one load and one rejection", got)
	}
	os.Remove(f.path)
	f.rules.reload()
	write(string(good))
	if !f.rules.reload() || !f.metric("coalmine_config_ok 1") {
		t.Error("the repaired file was not applied")
	}
	if f.ask("203.0.113.1", "nulteck.com", "/").Code != http.StatusForbidden {
		t.Error("a reload dropped the bans")
	}
}

func TestStartWithoutRulesAllows(t *testing.T) {
	f := setup(t, "enforce")
	f.engine.SetRules(guard.Disabled())
	if got := f.ask("203.0.113.1", "nulteck.com", "/.env").Code; got != http.StatusOK {
		t.Errorf("no rules: %d", got)
	}
}

type fakeDNS struct {
	addrs []netip.Addr
	err   error
}

func (d *fakeDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return d.addrs, d.err
}

func TestAllowHostnames(t *testing.T) {
	f := setup(t, "enforce")
	dns := &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("::ffff:198.51.100.1")}}
	allow := newAllowlist(f.engine, f.checker.logger, f.metrics)
	allow.resolver = dns
	allow.refresh(t.Context())
	home := func(ip string) int { return f.ask(ip, "nulteck.com", "/.env").Code }
	if got := home("198.51.100.1"); got != http.StatusOK {
		t.Fatalf("home address: %d", got)
	}
	dns.addrs, dns.err = nil, errors.New("timeout")
	allow.refresh(t.Context())
	if got := home("198.51.100.1"); got != http.StatusOK {
		t.Fatalf("a failed lookup dropped the last good address: %d", got)
	}
	dns.addrs, dns.err = []netip.Addr{netip.MustParseAddr("198.51.100.2")}, nil
	allow.refresh(t.Context())
	if home("198.51.100.2") != http.StatusOK || home("198.51.100.1") != http.StatusForbidden {
		t.Error("the allowlist did not follow the new address")
	}
}

func TestAdmin(t *testing.T) {
	f := setup(t, "enforce")
	f.ask("203.0.113.1", "nulteck.com", "/.env")
	server := httptest.NewServer(adminHandler(f.engine, f.checker.logger))
	defer server.Close()
	cfg := settings{adminAddr: strings.TrimPrefix(server.URL, "http://")}

	var out bytes.Buffer
	if err := command([]string{"bans"}, cfg, &out); err != nil || !strings.Contains(out.String(), "203.0.113.1  enforce  canary  1") {
		t.Fatalf("bans: %v\n%s", err, out.String())
	}
	if err := command([]string{"unban", "nonsense"}, cfg, &out); err == nil {
		t.Error("unban accepted nonsense")
	}
	if err := command([]string{"unban", "192.0.2.1"}, cfg, &out); err == nil {
		t.Error("unban of an unknown source should say so")
	}
	if err := command([]string{"unban", "203.0.113.1"}, cfg, &out); err != nil {
		t.Fatal(err)
	}
	if f.ask("203.0.113.1", "nulteck.com", "/").Code != http.StatusOK || len(f.events("unban")) != 1 {
		t.Error("unban had no effect or was not logged")
	}
	if err := command([]string{"validate", "rules.yaml"}, cfg, &out); err != nil {
		t.Error(err)
	}
	if err := requireLoopback("0.0.0.0:9091"); err == nil {
		t.Error("the admin address may only be loopback")
	}
}

func TestDecisionsSurviveAnOfflineStore(t *testing.T) {
	f := setup(t, "enforce")
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 100 * time.Millisecond})
	defer client.Close()
	saved := newStore(client, f.engine, f.checker.logger, f.metrics)
	if saved.tryLoad(t.Context()) {
		t.Fatal("loaded from nothing")
	}
	f.engine.OnChange = saved.enqueue
	started := time.Now()
	for i := range storeQueue + 50 { // nothing drains the queue
		f.engine.Unban(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}))
	}
	if f.ask("203.0.113.1", "nulteck.com", "/.env").Code != http.StatusForbidden || time.Since(started) > 5*time.Second {
		t.Error("the store slowed or changed a decision")
	}
	if !f.metric(`coalmine_store_errors_total{operation="dropped"} 51`) {
		t.Error("dropped changes were not counted")
	}
}

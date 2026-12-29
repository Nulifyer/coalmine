package guard

import (
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

const base = `
mode: enforce
window: 10m
threshold: 10
ban_ladder: [1h, 24h, 168h]
offence_memory: 720h
known_hosts: [example.com, app.example.com]
own_domain: example.com
allow_cidrs: [10.0.0.0/8]
proxy_header: Cf-Connecting-Ip
proxy_cidrs: [173.245.48.0/20, "2400:cb00::/32"]
path_sets:
  canary: ['^/(.*/)?\.env$', '^/(.*/)?\.git/.*$']
rules:
`

func parse(t *testing.T, rules string) *RuleSet {
	t.Helper()
	rs, err := ParseRules([]byte(base + rules))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func shipped(t testing.TB, mode Mode) *RuleSet {
	t.Helper()
	data, err := os.ReadFile("../../rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := ParseRules(data)
	if err != nil {
		t.Fatal(err)
	}
	rs.Mode = mode
	return rs
}

func get(client, uri string) Request {
	return Request{Client: netip.MustParseAddr(client), Scheme: "https", Host: "example.com", Method: "GET", URI: uri, Header: http.Header{}}
}

func TestNormalize(t *testing.T) {
	long := strings.Repeat("a", maxInspect)
	for _, test := range []struct {
		uri, path, full string
		oversize        bool
	}{
		{"/%2F.env", "/.env", "/.env", false},
		{"/%5C.%5C.env", "/./.env", "/./.env", false},
		{"/a/..%252f..%252fetc%252fpasswd", "/a/../../etc/passwd", "/a/../../etc/passwd", false},
		{"/projects/.agents/", "/projects/.agents/", "/projects/.agents/", false},
		{"//x///y", "/x/y", "/x/y", false},
		{"/Admin?Q=A+B%2BC", "/admin", "/admin?q=a b+c", false},
		{"/x?file=..%5C..%5Cwin.ini", "/x", "/x?file=../../win.ini", false},
		{"/100%", "/100%", "/100%", false},
		{"/%zz%4", "/%zz%4", "/%zz%4", false},
		{"", "/", "/", false},
		{"*", "*", "*", false},
		{"http://other.example/a?b", "/a", "/a?b", false},
		{"http://other.example", "/", "/", false},
		{"/" + long, "/" + long[1:], "/" + long[1:], true},
	} {
		got := normalize(test.uri)
		if got.path != test.path || got.uri != test.full || got.oversize != test.oversize {
			t.Errorf("normalize(%.40q) = %.60q %.60q %v", test.uri, got.path, got.uri, got.oversize)
		}
	}
	if got := normalize("/?" + long + "x"); !got.oversize {
		t.Error("a long query is not marked oversize")
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM:443": "example.com", "example.com.": "example.com", "[2001:db8::1]:443": "2001:db8::1",
		"[2001:db8::1]": "2001:db8::1", " a ": "a", "": "",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchFields(t *testing.T) {
	for _, test := range []struct {
		match string
		edit  func(*Request)
		want  bool
	}{
		{`{ host: [EXAMPLE.com] }`, func(r *Request) { r.Host = "example.com:443" }, true},
		{`{ host: [example.com] }`, func(r *Request) { r.Host = "app.example.com" }, false},
		{`{ host_known: false }`, func(r *Request) { r.Host = "203.0.113.9" }, true},
		{`{ host_known: false }`, func(r *Request) {}, false},
		{`{ host_in_own_domain: true }`, func(r *Request) { r.Host = "git.example.com" }, true},
		{`{ host_in_own_domain: true }`, func(r *Request) { r.Host = "notexample.com" }, false},
		{`{ scheme: http }`, func(r *Request) { r.Scheme = "HTTP" }, true},
		{`{ scheme: http }`, func(r *Request) {}, false},
		{`{ method: [post] }`, func(r *Request) { r.Method = "POST" }, true},
		{`{ not_method: [GET] }`, func(r *Request) {}, false},
		{`{ not_method: [GET] }`, func(r *Request) { r.Method = "PROPFIND" }, true},
		{`{ path: '^/ADMIN$' }`, func(r *Request) { r.URI = "/admin?x" }, true},
		{`{ path: '^/a', not_path: '^/ab' }`, func(r *Request) { r.URI = "/abc" }, false},
		{`{ path: '^/a', not_path: '^/ab' }`, func(r *Request) { r.URI = "/acc" }, true},
		{`{ path_set: canary }`, func(r *Request) { r.URI = "/x/.git/HEAD" }, true},
		{`{ path_set: canary }`, func(r *Request) { r.URI = "/a%0a/.env" }, true}, // a newline must not hide the rest
		{`{ uri: 'union select' }`, func(r *Request) { r.URI = "/?q=UNION+SELECT" }, true},
		{`{ header: { user-agent: '^bad' } }`, func(r *Request) { r.Header.Set("User-Agent", "Bad/1") }, true},
		{`{ header: { user-agent: '.*' } }`, func(r *Request) {}, false}, // absent never matches
		{`{ source: [203.0.113.0/24] }`, func(r *Request) {}, true},
		{`{ source: [198.51.100.0/24] }`, func(r *Request) {}, false},
		{`{ proxied: true }`, func(r *Request) { r.Proxied = true }, true},
		{`{ proxied: false }`, func(r *Request) { r.Proxied = true }, false},
		{`{ path_set: canary, scheme: http }`, func(r *Request) { r.URI = "/.env" }, false}, // all fields must match
	} {
		e := NewEngine(parse(t, "  - { id: x, action: block, match: "+test.match+" }"))
		req := get("203.0.113.1", "/")
		test.edit(&req)
		if got := e.Decide(start, req).Block; got != test.want {
			t.Errorf("%s: matched %v, want %v (%+v)", test.match, got, test.want, req)
		}
	}
}

func TestRuleOrder(t *testing.T) {
	rs := parse(t, `
  - { id: ok, action: allow, match: { path: '^/good' } }
  - { id: note, action: log, match: { path: '^/' } }
  - { id: p, action: score, points: 3, match: { path: '^/s' } }
  - { id: q, action: score, points: 4, match: { path: '^/s' } }
  - { id: no, action: block, match: { path: '^/(good|bad|s/bad)' } }
  - { id: late, action: ban, match: { path: '^/bad' } }`)
	decide := func(uri string) Verdict { return NewEngine(rs).Decide(start, get("203.0.113.1", uri)) }

	if v := decide("/good"); v.Block || len(v.Outcomes) != 0 {
		t.Errorf("allow did not end the evaluation: %+v", v)
	}
	if v := decide("/bad"); !v.Block || v.Outcomes[0].Action != "block" || v.Outcomes[0].Ban != nil {
		t.Errorf("block did not end the evaluation: %+v", v)
	}
	if v := decide("/s"); v.Block || v.Outcomes[0].Points != 7 || !slices.Equal(v.Outcomes[0].Rules, []string{"note", "p", "q"}) {
		t.Errorf("scores did not add up: %+v", v)
	}
	if v := decide("/x"); v.Block || v.Outcomes[0].Action != "log" {
		t.Errorf("log rule: %+v", v)
	}
}

func TestScoreWindowAndLadder(t *testing.T) {
	rs := parse(t, `  - { id: s, action: score, points: 5, match: { path: '^/s$' } }`)
	e := NewEngine(rs)
	ask := func(at time.Time, uri string) Verdict { return e.Decide(at, get("203.0.113.1", uri)) }

	ask(start, "/s")
	if v := ask(start.Add(11*time.Minute), "/s"); v.Outcomes[0].WindowScore != 5 || v.Outcomes[0].Ban != nil {
		t.Fatalf("a hit older than the window still counts: %+v", v)
	}
	now := start.Add(12 * time.Minute)
	v := ask(now, "/s")
	if v.Block || v.Outcomes[0].Ban == nil || v.Outcomes[0].Ban.Duration != time.Hour {
		t.Fatalf("the request that reaches the threshold must pass and start a 1h ban: %+v", v)
	}
	if v := ask(now.Add(59*time.Minute), "/"); !v.Block || v.Outcomes[0].Rules[0] != reasonBanned {
		t.Fatalf("a banned source got through: %+v", v)
	}
	now = now.Add(time.Hour)
	if v := ask(now, "/"); v.Block {
		t.Fatal("the ban did not end on time; requests during it must not extend it")
	}
	for offence, want := range map[int]time.Duration{2: 24 * time.Hour} {
		ask(now, "/s")
		ban := ask(now, "/s").Outcomes[0].Ban
		if ban == nil || ban.Offence != offence || ban.Duration != want {
			t.Fatalf("offence %d: %+v", offence, ban)
		}
	}
	for offence := 3; offence <= 4; offence++ {
		now = now.Add(8 * 24 * time.Hour)
		ask(now, "/s")
		if ban := ask(now, "/s").Outcomes[0].Ban; ban.Offence != offence || ban.Duration != 7*24*time.Hour {
			t.Fatalf("offence %d: %+v", offence, ban)
		}
	}
	now = now.Add(31 * 24 * time.Hour)
	ask(now, "/s")
	if ban := ask(now, "/s").Outcomes[0].Ban; ban.Offence != 1 || ban.Duration != time.Hour {
		t.Fatalf("offences older than the memory still count: %+v", ban)
	}
}

func TestObserveNeverBlocks(t *testing.T) {
	rs := shipped(t, ModeObserve)
	e := NewEngine(rs)
	req := get("203.0.113.1", "/.env")
	req.Host = "nulteck.com"
	first := e.Decide(start, req)
	if first.Block || first.Outcomes[0].Mode != ModeObserve || first.Outcomes[0].Ban == nil || first.Outcomes[0].Ban.Firewall {
		t.Fatalf("observe mode: %+v", first)
	}
	req.URI = "/"
	if v := e.Decide(start, req); v.Block || v.Outcomes[0].Rules[0] != reasonBanned {
		t.Fatalf("a would-be ban should be reported and not enforced: %+v", v)
	}
	// Going live must not turn observed bans into real ones.
	e.SetRules(shipped(t, ModeEnforce))
	if v := e.Decide(start, req); v.Block {
		t.Fatalf("an observed ban was enforced: %+v", v)
	}
	req.URI = "/.env"
	if v := e.Decide(start, req); !v.Block || v.Outcomes[0].Ban == nil || v.Outcomes[0].Ban.Offence != 1 {
		t.Fatalf("enforce mode: %+v", v)
	}
	// Going back to observe is the rollback, so it must open the door at once.
	e.SetRules(rs)
	if v := e.Decide(start, req); v.Block {
		t.Fatalf("rollback to observe still blocks: %+v", v)
	}
}

func TestRuleInObserveMode(t *testing.T) {
	e := NewEngine(parse(t, `
  - { id: trial, mode: observe, action: ban, match: { path: '^/t' } }
  - { id: real, action: score, points: 5, match: { path: '^/' } }`))
	v := e.Decide(start, get("203.0.113.1", "/t"))
	if v.Block || len(v.Outcomes) != 2 || v.Outcomes[0].Mode != ModeEnforce || v.Outcomes[0].Points != 5 || v.Outcomes[1].Ban == nil {
		t.Fatalf("a trial rule must report its ban and leave the other rules working: %+v", v)
	}
	if v := e.Decide(start, get("203.0.113.1", "/t")); v.Block || v.Outcomes[0].Rules[0] != "real" && v.Outcomes[1].Rules[0] != "real" {
		t.Fatalf("second request: %+v", v)
	}
	if v := e.Decide(start, get("203.0.113.1", "/")); !v.Block {
		t.Fatalf("the enforced rule did not ban at 10 points: %+v", v)
	}
}

func TestBurstCountsAsOneOffence(t *testing.T) {
	e := NewEngine(parse(t, `  - { id: c, action: ban, match: { path_set: canary } }`))
	var group sync.WaitGroup
	for range 200 {
		group.Go(func() {
			if !e.Decide(start, get("203.0.113.1", "/.env")).Block {
				t.Error("a canary request got through")
			}
		})
	}
	group.Wait()
	if bans := e.Bans(start); len(bans) != 1 || bans[0].Offences != 1 || !bans[0].Until.Equal(start.Add(time.Hour)) {
		t.Fatalf("bans: %+v", bans)
	}
}

func TestKeys(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "::ffff:203.0.113.7": "203.0.113.7", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
	} {
		if got := KeyFor(netip.MustParseAddr(in)); got != want {
			t.Errorf("KeyFor(%s) = %s, want %s", in, got, want)
		}
	}
	e := NewEngine(parse(t, `  - { id: c, action: ban, match: { path_set: canary } }`))
	e.Decide(start, get("2001:db8:1:2::1", "/.env"))
	if !e.Decide(start, get("2001:db8:1:2:ffff::9", "/")).Block || e.Decide(start, get("2001:db8:1:3::1", "/")).Block {
		t.Error("an IPv6 ban must cover its /64 and nothing else")
	}
}

func TestResolveClient(t *testing.T) {
	rs := parse(t, `  - { id: c, action: ban, match: { path_set: canary } }`)
	for _, test := range []struct {
		peer, header, want string
		proxied            bool
	}{
		{"203.0.113.1", "", "203.0.113.1", false},
		{"203.0.113.1", "198.51.100.5", "203.0.113.1", false}, // a direct client cannot choose its address
		{"173.245.48.9", "198.51.100.5", "198.51.100.5", true},
		{"::ffff:173.245.48.9", "2001:db8::5", "2001:db8::5", true},
		{"2400:cb00::1", " 198.51.100.5 ", "198.51.100.5", true},
		{"173.245.48.9", "junk", "173.245.48.9", true},
		{"173.245.48.9", "", "173.245.48.9", true},
	} {
		header := http.Header{}
		if test.header != "" {
			header.Set("Cf-Connecting-Ip", test.header)
		}
		got, proxied := rs.ResolveClient(netip.MustParseAddr(test.peer), header)
		if got.String() != test.want || proxied != test.proxied {
			t.Errorf("%s with %q: got %s %v", test.peer, test.header, got, proxied)
		}
	}
}

func TestExempt(t *testing.T) {
	e := NewEngine(parse(t, `  - { id: c, action: ban, match: { path_set: canary } }`))
	e.SetDynamicAllow([]netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8:9::1")})
	for _, ip := range []string{"10.1.2.3", "198.51.100.1", "2001:db8:9::abcd"} {
		if v := e.Decide(start, get(ip, "/.env")); !v.Exempt || v.Block || len(v.Outcomes) != 0 {
			t.Errorf("%s: %+v", ip, v)
		}
	}
	// An address that is banned first and allowlisted later gets in.
	e.Decide(start, get("203.0.113.1", "/.env"))
	e.SetDynamicAllow([]netip.Addr{netip.MustParseAddr("203.0.113.1")})
	if e.Decide(start, get("203.0.113.1", "/")).Block {
		t.Error("the allowlist must win over a ban")
	}
}

func TestFirewallFlag(t *testing.T) {
	rules := `  - { id: c, action: ban, match: { path_set: canary } }`
	second := func(client string, proxied bool) *Ban {
		e := NewEngine(parse(t, rules))
		req := get(client, "/.env")
		req.Proxied = proxied
		if e.Decide(start, req).Outcomes[0].Ban.Firewall {
			t.Error("a first offence must stay at the guard")
		}
		return e.Decide(start.Add(2*time.Hour), req).Outcomes[0].Ban
	}
	if !second("203.0.113.1", false).Firewall {
		t.Error("a direct repeat offender should go to the firewall")
	}
	if second("203.0.113.1", true).Firewall || second("2001:db8::1", false).Firewall {
		t.Error("the firewall cannot act on proxied or IPv6 clients")
	}
}

func TestUnbanAndRestore(t *testing.T) {
	rs := parse(t, `  - { id: c, action: ban, match: { path_set: canary } }`)
	saved := map[string]*Record{}
	e := NewEngine(rs)
	e.OnChange = func(key string, record *Record) {
		if record == nil {
			delete(saved, key)
		} else {
			saved[key] = record
		}
	}
	e.Decide(start, get("203.0.113.1", "/.env"))
	e.Decide(start, get("203.0.113.2", "/.env"))

	restarted := NewEngine(rs)
	if got := restarted.Restore(saved); got != 2 || !restarted.Decide(start, get("203.0.113.1", "/")).Block {
		t.Fatalf("restored %d sources", got)
	}
	if ban := restarted.Decide(start.Add(2*time.Hour), get("203.0.113.1", "/.env")).Outcomes[0].Ban; ban.Offence != 2 {
		t.Fatalf("offences were not restored: %+v", ban)
	}
	if _, found := e.Unban(netip.MustParseAddr("203.0.113.1")); !found || len(saved) != 1 {
		t.Fatalf("unban: found %v, saved %v", found, saved)
	}
	if e.Decide(start, get("203.0.113.1", "/")).Block || !e.Decide(start, get("203.0.113.2", "/")).Block {
		t.Error("unban must free one source only")
	}
	if ban := e.Decide(start, get("203.0.113.1", "/.env")).Outcomes[0].Ban; ban.Offence != 1 {
		t.Errorf("unban must clear the history: %+v", ban)
	}
	if _, found := e.Unban(netip.MustParseAddr("192.0.2.1")); found {
		t.Error("found an unknown source")
	}
}

func TestSweepAndLimits(t *testing.T) {
	rs := parse(t, `
  - { id: c, action: ban, match: { path_set: canary } }
  - { id: s, action: score, points: 1, match: { path: '^/s$' } }`)
	e := NewEngine(rs)
	e.Decide(start, get("203.0.113.1", "/.env"))
	e.Decide(start, get("203.0.113.2", "/s"))
	e.Sweep(start.Add(time.Hour))
	if got := e.Tracked(); got != 1 {
		t.Errorf("after an hour %d sources are tracked, want the offender only", got)
	}
	e.Sweep(start.Add(31 * 24 * time.Hour))
	if got := e.Tracked(); got != 0 {
		t.Errorf("after a month %d sources are tracked", got)
	}
	tab := newTable()
	for i := range maxWindows + 10 {
		tab.addPoints(fmt.Sprint(i), 1, start, time.Hour)
	}
	if len(tab.windows) != maxWindows || tab.order.Len() != maxWindows {
		t.Errorf("%d windows", len(tab.windows))
	}
	if _, kept := tab.windows["0"]; kept {
		t.Error("the least recently used window should go first")
	}
}

func TestOversizeScores(t *testing.T) {
	e := NewEngine(parse(t, `  - { id: c, action: ban, match: { path_set: canary } }`))
	v := e.Decide(start, get("203.0.113.1", "/"+strings.Repeat("a", 3000)))
	if v.Block || v.Outcomes[0].Points != 5 || v.Outcomes[0].Rules[0] != ruleOversize {
		t.Errorf("%+v", v)
	}
}

func TestBadRulesAreRejected(t *testing.T) {
	good := `  - { id: a, action: block, match: { path: '^/x' } }`
	for name, text := range map[string]string{
		"unknown field":     strings.Replace(base, "window:", "windwo:", 1) + good,
		"no mode":           strings.Replace(base, "mode: enforce", "", 1) + good,
		"bad mode":          strings.Replace(base, "mode: enforce", "mode: on", 1) + good,
		"number window":     strings.Replace(base, "window: 10m", "window: 10", 1) + good,
		"shrinking ladder":  strings.Replace(base, "[1h, 24h, 168h]", "[24h, 1h]", 1) + good,
		"bad cidr":          strings.Replace(base, "10.0.0.0/8", "10.0.0.0/99", 1) + good,
		"no proxy header":   strings.Replace(base, "proxy_header: Cf-Connecting-Ip", "", 1) + good,
		"empty match":       base + `  - { id: a, action: ban, match: {} }`,
		"bad regex":         base + `  - { id: a, action: ban, match: { path: '(' } }`,
		"long regex":        base + `  - { id: a, action: ban, match: { path: '` + strings.Repeat("a", 1001) + `' } }`,
		"unknown path set":  base + `  - { id: a, action: ban, match: { path_set: nope } }`,
		"unknown action":    base + `  - { id: a, action: drop, match: { path: x } }`,
		"score, no points":  base + `  - { id: a, action: score, match: { path: x } }`,
		"points on a ban":   base + `  - { id: a, action: ban, points: 3, match: { path: x } }`,
		"rule enforces":     base + `  - { id: a, mode: enforce, action: ban, match: { path: x } }`,
		"duplicate id":      base + good + "\n" + good,
		"reserved id":       base + `  - { id: banned, action: ban, match: { path: x } }`,
		"no id":             base + `  - { action: ban, match: { path: x } }`,
		"second document":   base + good + "\n---\nmode: off\n",
		"empty file":        "",
		"empty set pattern": strings.Replace(base, `'^/(.*/)?\.env$'`, `''`, 1) + good,
	} {
		if _, err := ParseRules([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDisabledAllowsEverything(t *testing.T) {
	e := NewEngine(Disabled())
	if v := e.Decide(start, get("203.0.113.1", "/.env")); v.Block || len(v.Outcomes) != 0 {
		t.Errorf("%+v", v)
	}
	e.Sweep(start)
}

// TestShippedRules pins what rules.yaml does with requests seen in the logs.
func TestShippedRules(t *testing.T) {
	rs := shipped(t, ModeEnforce)
	const browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	for _, test := range []struct {
		name, host, uri string
		edit            func(*Request)
		action, rule    string // empty means nothing matched
	}{
		{"env", "nulteck.com", "/.env", nil, "ban", "canary"},
		{"encoded env", "nulteck.com", "/%2F.env", nil, "ban", "canary"},
		{"backslash env", "nulteck.com", "/%5C.%5C.env", nil, "ban", "canary"},
		{"git", "immich.nulteck.com", "/.git/config", nil, "ban", "canary"},
		{"wordpress", "zettabytes.nulteck.com", "/blog/wp-login.php", nil, "ban", "canary"},
		{"vpn", "198.51.100.200", "/+CSCOE+/logon.html", nil, "ban", "canary"},
		{"router", "198.51.100.200", "/userRpm/WlanNetworkRpm.htm", nil, "ban", "canary"},
		{"sap", "198.51.100.200", "/developmentserver/metadatauploader", nil, "ban", "canary"},
		{"traversal", "nulteck.com", "/?file=..%2f..%2fetc", nil, "ban", "payload"},
		{"embedded image", "nulteck.com", "/.env", func(r *Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, "block", "canary-embedded"},
		{"embedded over http", "nulteck.com", "/.env", func(r *Request) { r.Scheme = "http"; r.Header.Set("User-Agent", browser) }, "block", "canary-http-browser"},
		{"curl over http", "nulteck.com", "/.env", func(r *Request) { r.Scheme = "http"; r.Header.Set("User-Agent", "curl/8") }, "ban", "canary"},
		{"typed address", "nulteck.com", "/.env", func(r *Request) { r.Header.Set("Sec-Fetch-Site", "none") }, "ban", "canary"},
		{"bare ip", "198.51.100.200", "/", nil, "score", "unknown-host"},
		{"foreign host", "httpbin.org", "/get", nil, "score", "unknown-host"},
		{"lan name from outside", "git.nulteck.com", "/", nil, "log", "own-domain-guess"},
		{"dotfile", "nulteck.com", "/.cursor/mcp.json", nil, "score", "dotfile"},
		{"backup", "nulteck.com", "/site.zip", nil, "score", "probe-extension"},
		{"scanner", "nulteck.com", "/", func(r *Request) { r.Header.Set("User-Agent", "RootEvidence/1.0") }, "score", "scanner-ua"},
		{"method", "nulteck.com", "/", func(r *Request) { r.Method = "PROPFIND" }, "score", "odd-method"},

		{"real dot page", "nulteck.com", "/projects/.agents/", nil, "", ""},
		{"home page", "nulteck.com", "/", nil, "", ""},
		{"security.txt", "nulteck.com", "/.well-known/security.txt", nil, "", ""},
		{"feed", "nulteck.com", "/index.xml", nil, "", ""},
		{"immich config", "immich.nulteck.com", "/api/admin/config", nil, "", ""},
		{"immich thumbnail", "immich.nulteck.com", "/api/assets/0b9d2f5e-8f0c-4a63-9a3c-0d5a7a1f2b3c/thumbnail?size=preview&c=ab%2Bc%3D", nil, "", ""},
		{"immich socket", "immich.nulteck.com", "/api/socket.io/?EIO=4&transport=websocket", nil, "", ""},
		{"immich upload", "immich.nulteck.com", "/api/assets", func(r *Request) { r.Method = "POST" }, "", ""},
		{"zettabytes admin", "zettabytes.nulteck.com", "/admin/users", nil, "", ""},
		{"zettabytes search", "zettabytes.nulteck.com", "/search?q=c%2B%2B+union+types", nil, "", ""},
		{"jitsi room", "meet.nulteck.com", "/FamilyCall?jwt=a.b-c_d", nil, "", ""},
		{"jitsi bosh", "meet.nulteck.com", "/http-bind?room=familycall", func(r *Request) { r.Method = "POST" }, "", ""},
		{"lunchloxs blob", "lunchloxs.nulteck.com", "/api/vaults/a1/blobs/9f86d081884c7d65", func(r *Request) { r.Method = "PUT" }, "", ""},
		{"lunchloxs socket", "lunchloxs.nulteck.com", "/ws", nil, "", ""},
	} {
		req := get("203.0.113.1", test.uri)
		req.Host = test.host
		if test.edit != nil {
			test.edit(&req)
		}
		action, rule := "", ""
		if v := NewEngine(rs).Decide(start, req); len(v.Outcomes) > 0 {
			action, rule = v.Outcomes[0].Action, v.Outcomes[0].Rules[len(v.Outcomes[0].Rules)-1]
		}
		if action != test.action || rule != test.rule {
			t.Errorf("%s: got %q by %q, want %q by %q", test.name, action, rule, test.action, test.rule)
		}
	}

	login := get("203.0.113.1", "/api/auth/login")
	login.Host, login.Method = "immich.nulteck.com", "POST"
	e := NewEngine(rs)
	for range 50 {
		if e.Decide(start, login).Block {
			t.Fatal("login-attempts must only observe")
		}
	}
}

func FuzzDecide(f *testing.F) {
	f.Add("/%2F.env?x=%25%32", "example.com:1", "GET")
	f.Add("*", "[::1", "")
	rs := shipped(f, ModeEnforce)
	f.Fuzz(func(t *testing.T, uri, host, method string) {
		req := get("203.0.113.1", uri)
		req.Host, req.Method = host, method
		NewEngine(rs).Decide(start, req)
	})
}

func BenchmarkDecideClean(b *testing.B) {
	e := NewEngine(shipped(b, ModeEnforce))
	req := get("203.0.113.1", "/api/assets/0b9d2f5e-8f0c-4a63-9a3c-0d5a7a1f2b3c/thumbnail?size=preview")
	req.Host = "immich.nulteck.com"
	req.Header.Set("User-Agent", "immich-android/3.4.2")
	for b.Loop() {
		e.Decide(start, req)
	}
}

func BenchmarkDecideLongest(b *testing.B) {
	e := NewEngine(shipped(b, ModeEnforce))
	req := get("203.0.113.1", strings.Repeat("/a", 1000)+"?"+strings.Repeat("a/", 1000))
	req.Host = "nulteck.com"
	for b.Loop() {
		e.Decide(start, req)
	}
}

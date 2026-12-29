// Package guard decides whether a request is allowed. It matches requests
// against rules, keeps a sliding window of points for each source, and bans
// sources for a limited time. It does no I/O.
package guard

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const maxPatternLength = 1000

// Mode says what the guard does with the decisions its rules reach.
type Mode string

const (
	ModeOff     Mode = "off"     // evaluate nothing
	ModeObserve Mode = "observe" // evaluate and report, allow every request
	ModeEnforce Mode = "enforce" // evaluate and act
)

type action string

const (
	actionAllow action = "allow"
	actionLog   action = "log"
	actionScore action = "score"
	actionBlock action = "block"
	actionBan   action = "ban"
)

// fileConfig is the rules file as written.
type fileConfig struct {
	Mode           Mode                `yaml:"mode"`
	Window         time.Duration       `yaml:"window"`
	Threshold      int                 `yaml:"threshold"`
	BanLadder      []time.Duration     `yaml:"ban_ladder"`
	OffenceMemory  time.Duration       `yaml:"offence_memory"`
	OversizePoints int                 `yaml:"oversize_points"`
	KnownHosts     []string            `yaml:"known_hosts"`
	OwnDomain      string              `yaml:"own_domain"`
	AllowCIDRs     []string            `yaml:"allow_cidrs"`
	AllowHostnames []string            `yaml:"allow_hostnames"`
	ProxyCIDRs     []string            `yaml:"proxy_cidrs"`
	ProxyHeader    string              `yaml:"proxy_header"`
	PathSets       map[string][]string `yaml:"path_sets"`
	Rules          []fileRule          `yaml:"rules"`
}

type fileRule struct {
	ID     string    `yaml:"id"`
	Mode   Mode      `yaml:"mode"`
	Match  fileMatch `yaml:"match"`
	Action action    `yaml:"action"`
	Points int       `yaml:"points"`
}

type fileMatch struct {
	Host            []string          `yaml:"host"`
	HostKnown       *bool             `yaml:"host_known"`
	HostInOwnDomain *bool             `yaml:"host_in_own_domain"`
	Scheme          string            `yaml:"scheme"`
	Method          []string          `yaml:"method"`
	NotMethod       []string          `yaml:"not_method"`
	Path            string            `yaml:"path"`
	NotPath         string            `yaml:"not_path"`
	PathSet         string            `yaml:"path_set"`
	URI             string            `yaml:"uri"`
	Header          map[string]string `yaml:"header"`
	Source          []string          `yaml:"source"`
	Proxied         *bool             `yaml:"proxied"`
}

// RuleSet is a validated, compiled rules file. It is immutable.
type RuleSet struct {
	Mode           Mode
	Window         time.Duration
	Threshold      int
	BanLadder      []time.Duration
	OffenceMemory  time.Duration
	AllowHostnames []string

	oversizePoints int
	knownHosts     map[string]struct{}
	ownDomain      string
	allow          []netip.Prefix
	proxies        []netip.Prefix
	proxyHeader    string
	rules          []rule
}

type rule struct {
	id      string
	observe bool
	action  action
	points  int
	match   func(*facts) bool
}

// facts is what rules can match on for one request.
type facts struct {
	target
	client    netip.Addr
	proxied   bool
	scheme    string
	host      string
	hostKnown bool
	hostOwn   bool
	method    string
	header    http.Header
	sets      map[*regexp.Regexp]bool // path sets already tested
}

// inSet tests a path set once per request, however many rules use it.
func (f *facts) inSet(set *regexp.Regexp) bool {
	matched, tested := f.sets[set]
	if !tested {
		matched = set.MatchString(f.path)
		if f.sets == nil {
			f.sets = make(map[*regexp.Regexp]bool, 1)
		}
		f.sets[set] = matched
	}
	return matched
}

// Disabled is the rule set used when no valid rules file has been loaded. It
// allows everything, because refusing would take every site down.
func Disabled() *RuleSet { return &RuleSet{Mode: ModeOff} }

// RuleCount returns the number of rules in the file.
func (rs *RuleSet) RuleCount() int { return len(rs.rules) }

// ParseRules reads a rules file. One mistake rejects the whole file.
func ParseRules(data []byte) (*RuleSet, error) {
	file := fileConfig{
		Window:         24 * time.Hour,
		Threshold:      10,
		BanLadder:      []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour},
		OffenceMemory:  30 * 24 * time.Hour,
		OversizePoints: 5,
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse rules: the file must hold exactly one YAML document")
	}

	rs := &RuleSet{
		Mode:           file.Mode,
		Window:         file.Window,
		Threshold:      file.Threshold,
		BanLadder:      file.BanLadder,
		OffenceMemory:  file.OffenceMemory,
		AllowHostnames: file.AllowHostnames,
		oversizePoints: file.OversizePoints,
		knownHosts:     hostSet(file.KnownHosts),
		ownDomain:      NormalizeHost(file.OwnDomain),
		proxyHeader:    file.ProxyHeader,
	}

	switch file.Mode {
	case ModeOff, ModeObserve, ModeEnforce:
	default:
		return nil, fmt.Errorf("mode %q: want off, observe or enforce", file.Mode)
	}
	if file.Window < time.Second {
		return nil, fmt.Errorf("window %s: want at least 1s", file.Window)
	}
	if file.Threshold < 1 {
		return nil, fmt.Errorf("threshold %d: want at least 1", file.Threshold)
	}
	if file.OversizePoints < 0 {
		return nil, fmt.Errorf("oversize_points %d: want 0 or more", file.OversizePoints)
	}
	if len(file.BanLadder) == 0 {
		return nil, errors.New("ban_ladder is empty")
	}
	for i, step := range file.BanLadder {
		if step < time.Second || (i > 0 && step < file.BanLadder[i-1]) {
			return nil, fmt.Errorf("ban_ladder step %d (%s): steps must be at least 1s and must not get shorter", i+1, step)
		}
	}
	if file.OffenceMemory < time.Second {
		return nil, fmt.Errorf("offence_memory %s: want at least 1s", file.OffenceMemory)
	}

	var err error
	if rs.allow, err = parsePrefixes(file.AllowCIDRs); err != nil {
		return nil, fmt.Errorf("allow_cidrs: %w", err)
	}
	if rs.proxies, err = parsePrefixes(file.ProxyCIDRs); err != nil {
		return nil, fmt.Errorf("proxy_cidrs: %w", err)
	}
	if len(rs.proxies) > 0 && rs.proxyHeader == "" {
		return nil, errors.New("proxy_cidrs needs proxy_header")
	}

	pathSets := make(map[string]*regexp.Regexp, len(file.PathSets))
	for name, patterns := range file.PathSets {
		if pathSets[name], err = compileSet(patterns); err != nil {
			return nil, fmt.Errorf("path set %q: %w", name, err)
		}
	}

	seen := make(map[string]struct{}, len(file.Rules))
	for i, raw := range file.Rules {
		if raw.ID == "" {
			return nil, fmt.Errorf("rule %d has no id", i+1)
		}
		if _, duplicate := seen[raw.ID]; duplicate || raw.ID == ruleOversize || raw.ID == reasonBanned {
			return nil, fmt.Errorf("rule id %q is already used", raw.ID)
		}
		seen[raw.ID] = struct{}{}
		compiled, err := compileRule(raw, pathSets)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", raw.ID, err)
		}
		rs.rules = append(rs.rules, compiled)
	}
	return rs, nil
}

func compileRule(raw fileRule, pathSets map[string]*regexp.Regexp) (rule, error) {
	compiled := rule{id: raw.ID, action: raw.Action, points: raw.Points, observe: raw.Mode == ModeObserve}
	switch raw.Mode {
	case "", ModeObserve:
	default:
		return rule{}, fmt.Errorf("mode %q: a rule can only set observe", raw.Mode)
	}
	switch raw.Action {
	case actionScore:
		if raw.Points < 1 {
			return rule{}, errors.New("a score rule needs points of 1 or more")
		}
	case actionAllow, actionLog, actionBlock, actionBan:
		if raw.Points != 0 {
			return rule{}, fmt.Errorf("points are only for score rules, not %q", raw.Action)
		}
	default:
		return rule{}, fmt.Errorf("action %q: want allow, log, score, block or ban", raw.Action)
	}

	conditions, err := compileMatch(raw.Match, pathSets)
	if err != nil {
		return rule{}, err
	}
	if len(conditions) == 0 {
		return rule{}, errors.New("match is empty, so the rule would apply to every request")
	}
	compiled.match = func(f *facts) bool {
		for _, condition := range conditions {
			if !condition(f) {
				return false
			}
		}
		return true
	}
	return compiled, nil
}

// compileMatch returns one condition per field, cheapest first.
func compileMatch(m fileMatch, pathSets map[string]*regexp.Regexp) ([]func(*facts) bool, error) {
	var conditions []func(*facts) bool
	add := func(condition func(*facts) bool) { conditions = append(conditions, condition) }

	if m.HostKnown != nil {
		want := *m.HostKnown
		add(func(f *facts) bool { return f.hostKnown == want })
	}
	if m.HostInOwnDomain != nil {
		want := *m.HostInOwnDomain
		add(func(f *facts) bool { return f.hostOwn == want })
	}
	if m.Proxied != nil {
		want := *m.Proxied
		add(func(f *facts) bool { return f.proxied == want })
	}
	if m.Scheme != "" {
		if m.Scheme != "http" && m.Scheme != "https" {
			return nil, fmt.Errorf("scheme %q: want http or https", m.Scheme)
		}
		add(func(f *facts) bool { return f.scheme == m.Scheme })
	}
	if m.Host != nil {
		hosts := hostSet(m.Host)
		if len(hosts) == 0 {
			return nil, errors.New("host is empty")
		}
		add(func(f *facts) bool { _, ok := hosts[f.host]; return ok })
	}
	if m.Method != nil {
		methods := upper(m.Method)
		add(func(f *facts) bool { return slices.Contains(methods, f.method) })
	}
	if m.NotMethod != nil {
		methods := upper(m.NotMethod)
		add(func(f *facts) bool { return !slices.Contains(methods, f.method) })
	}
	if m.Source != nil {
		sources, err := parsePrefixes(m.Source)
		if err != nil {
			return nil, fmt.Errorf("source: %w", err)
		}
		add(func(f *facts) bool { return contains(sources, f.client) })
	}
	if m.PathSet != "" {
		set, ok := pathSets[m.PathSet]
		if !ok {
			return nil, fmt.Errorf("path set %q is not defined", m.PathSet)
		}
		add(func(f *facts) bool { return f.inSet(set) })
	}
	for _, field := range []struct {
		name, pattern string
		value         func(*facts) string
		want          bool
	}{
		{"path", m.Path, func(f *facts) string { return f.path }, true},
		{"not_path", m.NotPath, func(f *facts) string { return f.path }, false},
		{"uri", m.URI, func(f *facts) string { return f.uri }, true},
	} {
		if field.pattern == "" {
			continue
		}
		pattern, err := compile(field.pattern)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field.name, err)
		}
		add(func(f *facts) bool { return pattern.MatchString(field.value(f)) == field.want })
	}
	for name, raw := range m.Header {
		pattern, err := compile(raw)
		if err != nil {
			return nil, fmt.Errorf("header %s: %w", name, err)
		}
		key := textproto.CanonicalMIMEHeaderKey(name)
		// A header that is absent never matches, whatever the pattern.
		add(func(f *facts) bool { return slices.ContainsFunc(f.header[key], pattern.MatchString) })
	}
	return conditions, nil
}

// compile builds a pattern that ignores case and lets "." match a newline, so
// an encoded line break in a path cannot hide the rest of it.
func compile(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxPatternLength {
		return nil, fmt.Errorf("pattern is %d characters, the limit is %d", len(pattern), maxPatternLength)
	}
	return regexp.Compile("(?is)" + pattern)
}

func compileSet(patterns []string) (*regexp.Regexp, error) {
	if len(patterns) == 0 {
		return nil, errors.New("no patterns")
	}
	groups := make([]string, len(patterns))
	for i, pattern := range patterns {
		if _, err := compile(pattern); err != nil {
			return nil, err
		}
		if pattern == "" {
			return nil, errors.New("an empty pattern matches every path")
		}
		groups[i] = "(?:" + pattern + ")"
	}
	return regexp.Compile("(?is)" + strings.Join(groups, "|"))
}

func hostSet(hosts []string) map[string]struct{} {
	set := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		set[NormalizeHost(host)] = struct{}{}
	}
	return set
}

func upper(values []string) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = strings.ToUpper(value)
	}
	return out
}

func parsePrefixes(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		if !strings.Contains(value, "/") {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func contains(prefixes []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// ResolveClient returns the visitor's address for a request whose TCP peer is
// peer. The proxy header counts only when the peer is a trusted proxy, so a
// direct client cannot choose its own address.
func (rs *RuleSet) ResolveClient(peer netip.Addr, header http.Header) (client netip.Addr, proxied bool) {
	peer = peer.Unmap().WithZone("")
	if !contains(rs.proxies, peer) {
		return peer, false
	}
	values := header.Values(rs.proxyHeader)
	if len(values) != 1 {
		return peer, true
	}
	claimed, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil {
		return peer, true
	}
	return claimed.Unmap().WithZone(""), true
}

// ClearAllowlist removes the static allowlist. Only the replay tool uses it, to
// check that ordinary LAN traffic matches no rule even without the exemption.
func (rs *RuleSet) ClearAllowlist() { rs.allow = nil }

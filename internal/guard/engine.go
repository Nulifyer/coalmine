package guard

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	reasonBanned = "banned"
	ruleOversize = "oversize"
)

// Request is one incoming request as the reverse proxy describes it.
type Request struct {
	Client  netip.Addr // the visitor, from RuleSet.ResolveClient
	Proxied bool
	Scheme  string
	Host    string
	Method  string
	URI     string // path and query, still encoded
	Header  http.Header
}

// Outcome is what the rules concluded, for the log and the metrics.
type Outcome struct {
	Mode        Mode // observe means the request was not affected
	Action      string
	Rules       []string
	Points      int
	WindowScore int
	Ban         *Ban // set when this request started a ban
}

// Ban describes a ban that has just started.
type Ban struct {
	Reason   string
	Offence  int
	Duration time.Duration
	Until    time.Time
	// Firewall marks a ban worth handing to the network firewall: a repeat
	// offence, enforced, from an IPv4 client that connects directly.
	Firewall bool
}

// Verdict is the guard's answer for one request.
type Verdict struct {
	Block    bool
	Exempt   bool // on the allowlist, no rule ran
	Key      string
	Outcomes []Outcome // enforced first
}

// ActiveBan is one row of the ban list.
type ActiveBan struct {
	Key      string    `json:"key"`
	Mode     Mode      `json:"mode"`
	Client   string    `json:"client"`
	Reason   string    `json:"reason"`
	Offences int       `json:"offences"`
	Until    time.Time `json:"until"`
}

// Engine applies a rule set and keeps scores and bans. It is safe for
// concurrent use.
//
// Observed decisions live in their own table. A would-be ban therefore never
// turns into a real one when the mode changes to enforce.
type Engine struct {
	// OnChange, when set, receives every change to an enforced source: its new
	// record, or nil once it is forgiven. It runs under the engine's lock and
	// must not block. Set it before the first request.
	OnChange func(key string, record *Record)

	rules   atomic.Pointer[RuleSet]
	dynamic atomic.Pointer[map[string]struct{}] // keys from allow_hostnames

	mu       sync.Mutex
	enforced *table
	observed *table
}

// NewEngine returns an engine that uses rs.
func NewEngine(rs *RuleSet) *Engine {
	e := &Engine{enforced: newTable(), observed: newTable()}
	e.rules.Store(rs)
	e.dynamic.Store(&map[string]struct{}{})
	return e
}

// Rules returns the rule set in use.
func (e *Engine) Rules() *RuleSet { return e.rules.Load() }

// SetRules replaces the rule set. Enforced scores and bans stay. Observed ones
// are dropped when the mode changes, because they describe the old mode.
func (e *Engine) SetRules(rs *RuleSet) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if old := e.rules.Swap(rs); old.Mode != rs.Mode {
		e.observed = newTable()
	}
}

// SetDynamicAllow replaces the allowlisted addresses that came from DNS.
func (e *Engine) SetDynamicAllow(addrs []netip.Addr) {
	keys := make(map[string]struct{}, len(addrs))
	for _, addr := range addrs {
		keys[KeyFor(addr)] = struct{}{}
	}
	e.dynamic.Store(&keys)
}

// tally collects what one table's rules say about a request.
type tally struct {
	mode     Mode
	table    *table
	rules    []string
	points   int
	terminal action
	logged   bool
	done     bool
}

func (t *tally) apply(r *rule) {
	switch r.action {
	case actionAllow:
		t.done, t.points, t.rules, t.logged = true, 0, nil, false
		return
	case actionBlock, actionBan:
		t.done, t.terminal = true, r.action
	case actionScore:
		t.points += r.points
	case actionLog:
		t.logged = true
	}
	t.rules = append(t.rules, r.id)
}

// Decide evaluates one request at time now.
func (e *Engine) Decide(now time.Time, req Request) Verdict {
	rs := e.rules.Load()
	verdict := Verdict{Key: KeyFor(req.Client)}
	if rs.Mode == ModeOff {
		return verdict
	}
	if _, ok := (*e.dynamic.Load())[verdict.Key]; ok || contains(rs.allow, req.Client) {
		verdict.Exempt = true
		return verdict
	}

	enforcing := rs.Mode == ModeEnforce
	live := tally{mode: ModeEnforce, done: !enforcing}
	shadow := tally{mode: ModeObserve}

	e.mu.Lock()
	live.table, shadow.table = e.enforced, e.observed
	if enforcing {
		if _, banned := live.table.banned(verdict.Key, now); banned {
			e.mu.Unlock()
			verdict.Block = true
			verdict.Outcomes = []Outcome{bannedOutcome(ModeEnforce)}
			return verdict
		}
	}
	_, shadowBanned := shadow.table.banned(verdict.Key, now)
	shadow.done = shadowBanned
	e.mu.Unlock()

	// Matching runs outside the lock: it is the slow part.
	rs.match(req, enforcing, &live, &shadow)

	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range []*tally{&live, &shadow} {
		outcome, ok := e.settle(t, verdict.Key, now, req, rs)
		if !ok {
			continue
		}
		verdict.Outcomes = append(verdict.Outcomes, outcome)
		if t.mode == ModeEnforce && (outcome.Action == string(actionBlock) || outcome.Action == string(actionBan)) {
			verdict.Block = true
		}
	}
	if shadowBanned {
		verdict.Outcomes = append(verdict.Outcomes, bannedOutcome(ModeObserve))
	}
	return verdict
}

func bannedOutcome(mode Mode) Outcome {
	return Outcome{Mode: mode, Action: string(actionBlock), Rules: []string{reasonBanned}}
}

func (rs *RuleSet) match(req Request, enforcing bool, live, shadow *tally) {
	if live.done && shadow.done {
		return
	}
	f := &facts{
		target:  normalize(req.URI),
		client:  req.Client,
		proxied: req.Proxied,
		scheme:  strings.ToLower(req.Scheme),
		host:    NormalizeHost(req.Host),
		method:  strings.ToUpper(req.Method),
		header:  req.Header,
	}
	_, f.hostKnown = rs.knownHosts[f.host]
	f.hostOwn = rs.ownDomain != "" && (f.host == rs.ownDomain || strings.HasSuffix(f.host, "."+rs.ownDomain))

	// The mode decides which table a rule's result goes to.
	main := live
	if !enforcing {
		main = shadow
	}
	for i := range rs.rules {
		r := &rs.rules[i]
		t := main
		if r.observe {
			t = shadow
		}
		if t.done || !r.match(f) {
			continue
		}
		t.apply(r)
		if main.done {
			return // the request is settled, so later rules cannot matter
		}
	}
	if f.oversize && rs.oversizePoints > 0 {
		main.apply(&rule{id: ruleOversize, action: actionScore, points: rs.oversizePoints})
	}
}

// settle turns a tally into an outcome and updates its table.
func (e *Engine) settle(t *tally, key string, now time.Time, req Request, rs *RuleSet) (Outcome, bool) {
	outcome := Outcome{Mode: t.mode, Rules: t.rules, Points: t.points}
	switch {
	case t.terminal == actionBlock:
		outcome.Action, outcome.Points = string(actionBlock), 0
	case t.terminal == actionBan:
		outcome.Action, outcome.Points = string(actionBan), 0
		// A parallel request may have started the ban since the check above.
		// Counting it again would raise the next ban for one burst.
		if _, banned := t.table.banned(key, now); !banned {
			outcome.Ban = e.startBan(t, key, t.rules[len(t.rules)-1], now, req, rs)
		}
	case t.points > 0:
		outcome.Action = string(actionScore)
		if _, banned := t.table.banned(key, now); banned {
			return outcome, true
		}
		outcome.WindowScore = t.table.addPoints(key, t.points, now, rs.Window)
		if outcome.WindowScore >= rs.Threshold {
			outcome.Ban = e.startBan(t, key, strings.Join(t.rules, "+"), now, req, rs)
		}
	case t.logged:
		outcome.Action = string(actionLog)
	default:
		return Outcome{}, false
	}
	return outcome, true
}

func (e *Engine) startBan(t *tally, key, reason string, now time.Time, req Request, rs *RuleSet) *Ban {
	record := t.table.ban(key, req.Client.String(), reason, now, rs)
	if t.mode == ModeEnforce {
		e.changed(key, record)
	}
	return &Ban{
		Reason:   reason,
		Offence:  len(record.Offences),
		Duration: record.Until.Sub(now),
		Until:    record.Until,
		Firewall: t.mode == ModeEnforce && len(record.Offences) >= 2 && !req.Proxied && req.Client.Is4(),
	}
}

func (e *Engine) changed(key string, record *Record) {
	if e.OnChange == nil {
		return
	}
	if record != nil {
		record = record.clone()
	}
	e.OnChange(key, record)
}

// Unban lifts the ban on the source that holds addr and forgets its history.
// It reports whether there was anything to forget.
func (e *Engine) Unban(addr netip.Addr) (key string, found bool) {
	key = KeyFor(addr)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range []*table{e.enforced, e.observed} {
		_, hasWindow := t.windows[key]
		_, hasRecord := t.sources[key]
		found = found || hasWindow || hasRecord
		t.dropWindow(key)
		delete(t.sources, key)
	}
	e.changed(key, nil)
	return key, found
}

// Bans lists active bans, latest expiry first.
func (e *Engine) Bans(now time.Time) []ActiveBan {
	e.mu.Lock()
	bans := []ActiveBan{}
	for mode, t := range map[Mode]*table{ModeEnforce: e.enforced, ModeObserve: e.observed} {
		for key := range t.sources {
			if record, active := t.banned(key, now); active {
				bans = append(bans, ActiveBan{key, mode, record.Client, record.Reason, len(record.Offences), record.Until})
			}
		}
	}
	e.mu.Unlock()
	slices.SortFunc(bans, func(a, b ActiveBan) int {
		if order := b.Until.Compare(a.Until); order != 0 {
			return order
		}
		return strings.Compare(a.Key, b.Key)
	})
	return bans
}

// Tracked returns how many sources have points or a ban history.
func (e *Engine) Tracked() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := 0
	for _, t := range []*table{e.enforced, e.observed} {
		total += len(t.sources)
		for key := range t.windows {
			if _, counted := t.sources[key]; !counted {
				total++
			}
		}
	}
	return total
}

// Restore adds saved records. A source that already has a record in memory
// keeps it, because the memory is newer.
func (e *Engine) Restore(records map[string]*Record) (restored int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for key, record := range records {
		if _, exists := e.enforced.sources[key]; exists || len(record.Offences) == 0 || len(e.enforced.sources) >= maxSources {
			continue
		}
		e.enforced.sources[key] = record.clone()
		restored++
	}
	return restored
}

// Sweep forgets expired state.
func (e *Engine) Sweep(now time.Time) {
	rs := e.rules.Load()
	if rs.Mode == ModeOff {
		return // Disabled has no window or memory length to expire by.
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enforced.sweep(now, rs)
	e.observed.sweep(now, rs)
}

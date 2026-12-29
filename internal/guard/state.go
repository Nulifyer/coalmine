package guard

import (
	"container/list"
	"net/netip"
	"slices"
	"time"
)

// Limits on memory. Both are far above normal traffic; they exist so that a
// flood of addresses cannot exhaust memory.
const (
	maxWindows = 100_000
	maxSources = 100_000
)

// KeyFor returns the unit that is scored and banned: one IPv4 address, or an
// IPv6 /64, because one subscriber normally holds a whole /64.
func KeyFor(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// Record is a source's ban history. It is what survives a restart.
type Record struct {
	Offences []time.Time `json:"offences"`
	Until    time.Time   `json:"until"`
	Reason   string      `json:"reason"`
	Client   string      `json:"client"`
}

func (r *Record) clone() *Record {
	copied := *r
	copied.Offences = slices.Clone(r.Offences)
	return &copied
}

type hit struct {
	at     time.Time
	points int
}

type window struct {
	key  string
	hits []hit
}

// table is the state behind one kind of decision: enforced or observed.
type table struct {
	windows map[string]*list.Element // of *window
	order   *list.List               // most recently used first
	sources map[string]*Record
}

func newTable() *table {
	return &table{windows: map[string]*list.Element{}, order: list.New(), sources: map[string]*Record{}}
}

func (t *table) banned(key string, now time.Time) (*Record, bool) {
	record, ok := t.sources[key]
	if !ok || !record.Until.After(now) {
		return nil, false
	}
	return record, true
}

// addPoints adds to the key's sliding window and returns the window's total.
func (t *table) addPoints(key string, points int, now time.Time, length time.Duration) int {
	element, ok := t.windows[key]
	if !ok {
		element = t.order.PushFront(&window{key: key})
		t.windows[key] = element
		if len(t.windows) > maxWindows {
			t.dropWindow(t.order.Back().Value.(*window).key)
		}
	} else {
		t.order.MoveToFront(element)
	}
	w := element.Value.(*window)
	w.hits = append(w.hits, hit{now, points})
	w.hits = slices.DeleteFunc(w.hits, func(h hit) bool { return now.Sub(h.at) > length })
	total := 0
	for _, h := range w.hits {
		total += h.points
	}
	return total
}

func (t *table) dropWindow(key string) {
	if element, ok := t.windows[key]; ok {
		t.order.Remove(element)
		delete(t.windows, key)
	}
}

// ban starts a ban whose length depends on earlier offences within memory.
func (t *table) ban(key, client, reason string, now time.Time, rs *RuleSet) *Record {
	record, ok := t.sources[key]
	if !ok {
		if len(t.sources) >= maxSources {
			t.evictSource()
		}
		record = &Record{}
		t.sources[key] = record
	}
	record.Offences = slices.DeleteFunc(record.Offences, func(at time.Time) bool { return now.Sub(at) > rs.OffenceMemory })
	record.Offences = append(record.Offences, now)
	step := min(len(record.Offences), len(rs.BanLadder)) - 1
	record.Until = now.Add(rs.BanLadder[step])
	record.Reason, record.Client = reason, client
	t.dropWindow(key)
	return record
}

// evictSource drops the source whose ban ends first.
func (t *table) evictSource() {
	var oldest string
	var until time.Time
	for key, record := range t.sources {
		if oldest == "" || record.Until.Before(until) {
			oldest, until = key, record.Until
		}
	}
	delete(t.sources, oldest)
}

// sweep forgets expired windows, and sources with no ban and no offence left.
func (t *table) sweep(now time.Time, rs *RuleSet) {
	for key, element := range t.windows {
		hits := element.Value.(*window).hits
		if len(hits) == 0 || now.Sub(hits[len(hits)-1].at) > rs.Window {
			t.dropWindow(key)
		}
	}
	for key, record := range t.sources {
		last := record.Offences[len(record.Offences)-1]
		if !record.Until.After(now) && now.Sub(last) > rs.OffenceMemory {
			delete(t.sources, key)
		}
	}
}

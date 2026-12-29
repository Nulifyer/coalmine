// Command replay runs exported Traefik access-log lines through a rules file in
// time order, as if the guard had been enforcing, and reports what it would
// have done. It is a development tool and is not part of the image.
//
// Each input line is a JSON object with: ts (Unix milliseconds), peer,
// client_ip, cf_edge_ip, request_host, request_method, request_path,
// downstream_status, entrypoint, router, ua.
package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nulifyer/coalmine/internal/guard"
)

type entry struct {
	TS         int64  `json:"ts"`
	Peer       string `json:"peer"`
	ClientIP   string `json:"client_ip"`
	Edge       string `json:"cf_edge_ip"`
	Host       string `json:"request_host"`
	Method     string `json:"request_method"`
	Path       string `json:"request_path"`
	Status     string `json:"downstream_status"`
	Entrypoint string `json:"entrypoint"`
	Router     string `json:"router"`
	UA         string `json:"ua"`
}

type report struct {
	requests, exempt, blocked, bans int
	sources, banned                 map[string]bool
	reasons                         map[string]int
}

func newReport() *report {
	return &report{sources: map[string]bool{}, banned: map[string]bool{}, reasons: map[string]int{}}
}

func main() {
	rulesPath := flag.String("rules", "rules.yaml", "rules file")
	home := flag.String("home", "", "comma-separated addresses that allow_hostnames would resolve to")
	watch := flag.String("watch", "", "file of addresses that must never be blocked, one per line")
	appHosts := flag.String("app-hosts", "", "comma-separated hosts whose served clients must never be blocked")
	verbose := flag.Bool("bans", false, "print every ban")
	noExempt := flag.Bool("no-exempt", false, "ignore the allowlist, to see whether exempt clients match any rule")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: replay [flags] access-log.jsonl")
	}

	raw, err := os.ReadFile(*rulesPath)
	if err != nil {
		log.Fatal(err)
	}
	rules, err := guard.ParseRules(raw)
	if err != nil {
		log.Fatal(err)
	}
	rules.Mode = guard.ModeEnforce
	if *noExempt {
		rules.ClearAllowlist()
	}
	engine := guard.NewEngine(rules)
	if *home != "" && !*noExempt {
		var addrs []netip.Addr
		for _, text := range strings.Split(*home, ",") {
			addrs = append(addrs, netip.MustParseAddr(text))
		}
		engine.SetDynamicAllow(addrs)
	}

	entries := load(flag.Arg(0))
	if len(entries) == 0 {
		log.Fatal("no entries")
	}
	protected := protectedClients(entries, *watch, *appHosts)
	last := entries[len(entries)-1].TS
	week, all := newReport(), newReport()
	hits := map[string]int{}
	var slowest, total time.Duration
	mismatched := 0

	for _, e := range entries {
		peer, err := netip.ParseAddr(e.Peer)
		if err != nil {
			log.Fatalf("bad peer %q", e.Peer)
		}
		header := http.Header{"User-Agent": {e.UA}}
		if e.Edge != "" {
			header.Set("Cf-Connecting-Ip", e.ClientIP)
		}
		client, proxied := rules.ResolveClient(peer, header)
		if client.String() != e.ClientIP {
			mismatched++
		}
		scheme := "https"
		if strings.HasPrefix(e.Entrypoint, "webEx") {
			scheme = "http"
		}
		started := time.Now()
		verdict := engine.Decide(time.UnixMilli(e.TS), guard.Request{
			Client: client, Proxied: proxied, Scheme: scheme, Host: e.Host, Method: e.Method, URI: e.Path, Header: header,
		})
		took := time.Since(started)
		total += took
		slowest = max(slowest, took)

		ip := client.String()
		if _, ok := protected[ip]; ok && (verdict.Block || slices.ContainsFunc(verdict.Outcomes, func(o guard.Outcome) bool { return o.Ban != nil && o.Mode == guard.ModeEnforce })) {
			hits[fmt.Sprintf("%s (%s) %s %s", ip, protected[ip], e.Host, clip(e.Path))]++
		}
		for _, r := range []*report{all, week} {
			if r == week && e.TS < last-7*24*time.Hour.Milliseconds() {
				continue
			}
			r.add(verdict, ip, *verbose && r == all, e)
		}
	}

	fmt.Printf("lines %d, client address differs from the log on %d\n", len(entries), mismatched)
	fmt.Printf("decision time: mean %s, slowest %s\n", total/time.Duration(len(entries)), slowest)
	week.print("last 7 days")
	all.print("all")
	fmt.Printf("\nprotected clients: %d, blocked or banned: %d\n", len(protected), len(hits))
	for _, line := range slices.Sorted(maps.Keys(hits)) {
		fmt.Println("  ", hits[line], line)
	}
	if len(hits) > 0 {
		os.Exit(1)
	}
}

func (r *report) add(verdict guard.Verdict, ip string, verbose bool, e entry) {
	if verdict.Exempt {
		r.exempt++
		return
	}
	r.requests++
	r.sources[ip] = true
	if verdict.Block {
		r.blocked++
	}
	for _, outcome := range verdict.Outcomes {
		if outcome.Ban == nil || outcome.Mode != guard.ModeEnforce {
			continue
		}
		r.bans++
		r.banned[verdict.Key] = true
		r.reasons[outcome.Ban.Reason]++
		if verbose {
			fmt.Println(time.UnixMilli(e.TS).UTC().Format(time.DateTime), ip, outcome.Ban.Reason, outcome.Ban.Offence, e.Host, clip(e.Path))
		}
	}
}

func (r *report) print(name string) {
	fmt.Printf("\n%s: %d requests from %d sources (%d exempt)\n", name, r.requests, len(r.sources), r.exempt)
	fmt.Printf("  blocked %d (%.1f%%), %d bans on %d sources\n", r.blocked, 100*float64(r.blocked)/float64(max(r.requests, 1)), r.bans, len(r.banned))
	reasons := slices.SortedFunc(maps.Keys(r.reasons), func(a, b string) int { return cmp.Or(r.reasons[b]-r.reasons[a], strings.Compare(a, b)) })
	for _, reason := range reasons[:min(8, len(reasons))] {
		fmt.Printf("  %6d %s\n", r.reasons[reason], reason)
	}
}

// load reads, de-duplicates and sorts the export.
func load(path string) []entry {
	file, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()
	seen := map[entry]bool{}
	var entries []entry
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 4<<20)
	for scanner.Scan() {
		var e entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			log.Fatal(err)
		}
		if e.Peer == "" || seen[e] {
			continue
		}
		seen[e] = true
		entries = append(entries, e)
	}
	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(a.TS, b.TS) })
	return entries
}

// protectedClients lists clients that the guard must not touch, with a reason.
func protectedClients(entries []entry, watch, appHosts string) map[string]string {
	protected := map[string]string{}
	hosts := strings.Split(appHosts, ",")
	for _, e := range entries {
		served := strings.HasPrefix(e.Status, "2") || e.Status == "101" || e.Status == "304"
		if served && appHosts != "" && slices.Contains(hosts, e.Host) {
			protected[e.ClientIP] = "used an app"
		}
	}
	if watch != "" {
		raw, err := os.ReadFile(watch)
		if err != nil {
			log.Fatal(err)
		}
		for line := range strings.Lines(string(raw)) {
			if fields := strings.Fields(line); len(fields) > 0 {
				protected[fields[0]] = "watched"
			}
		}
	}
	return protected
}

func clip(s string) string { return s[:min(len(s), 80)] }

package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/nulifyer/coalmine/internal/guard"
)

const (
	rulesPoll     = 5 * time.Second
	allowRefresh  = 5 * time.Minute
	allowTimeout  = 10 * time.Second
	sweepInterval = time.Minute
)

// rulesFile keeps the engine on the newest valid version of the rules file.
type rulesFile struct {
	path    string
	engine  *guard.Engine
	logger  *slog.Logger
	metrics *metrics
	seen    []byte
	failed  string
}

// reload applies the file when its content changed. A bad file leaves the
// rules in use as they are. It reports whether new rules were applied.
func (f *rulesFile) reload() bool {
	data, err := os.ReadFile(f.path)
	if err != nil {
		f.reject(err.Error())
		return false
	}
	if f.seen != nil && f.failed == "" && bytes.Equal(data, f.seen) {
		return false
	}
	rules, err := guard.ParseRules(data)
	if err != nil {
		f.reject(err.Error())
		return false
	}
	f.engine.SetRules(rules)
	f.seen, f.failed = data, ""
	f.metrics.configOK.Set(1)
	f.logger.Info("config", "ok", true, "mode", rules.Mode, "rules", rules.RuleCount())
	return true
}

// reject logs each distinct error once, not on every poll.
func (f *rulesFile) reject(message string) {
	f.metrics.configOK.Set(0)
	if message == f.failed {
		return
	}
	f.failed = message
	f.logger.Error("config", "ok", false, "mode", f.engine.Rules().Mode, "error", message)
}

type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// allowlist resolves allow_hostnames, for home addresses that can change.
type allowlist struct {
	engine   *guard.Engine
	resolver resolver
	logger   *slog.Logger
	metrics  *metrics
	last     map[string][]netip.Addr
}

func newAllowlist(engine *guard.Engine, logger *slog.Logger, m *metrics) *allowlist {
	return &allowlist{engine: engine, resolver: net.DefaultResolver, logger: logger, metrics: m, last: map[string][]netip.Addr{}}
}

func (a *allowlist) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, allowTimeout)
	defer cancel()
	var all []netip.Addr
	for _, host := range a.engine.Rules().AllowHostnames {
		addrs, err := a.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addrs) == 0 {
			a.metrics.allowErrors.Inc()
			a.logger.Warn("allow_lookup_failed", "host", host, "error", errorText(err), "keeping", len(a.last[host]))
		} else {
			for i := range addrs {
				addrs[i] = addrs[i].Unmap()
			}
			slices.SortFunc(addrs, netip.Addr.Compare)
			if !slices.Equal(addrs, a.last[host]) {
				a.logger.Info("allow_updated", "host", host, "addresses", addrs)
			}
			a.last[host] = addrs
		}
		all = append(all, a.last[host]...)
	}
	a.engine.SetDynamicAllow(all)
}

func errorText(err error) string {
	if err == nil {
		return "no addresses"
	}
	return err.Error()
}

// maintain reloads rules, refreshes the allowlist and expires old state.
func maintain(ctx context.Context, rules *rulesFile, allow *allowlist) {
	poll, refresh, sweep := time.NewTicker(rulesPoll), time.NewTicker(allowRefresh), time.NewTicker(sweepInterval)
	defer poll.Stop()
	defer refresh.Stop()
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			if rules.reload() {
				allow.refresh(ctx)
			}
		case <-refresh.C:
			allow.refresh(ctx)
		case now := <-sweep.C:
			rules.engine.Sweep(now)
		}
	}
}

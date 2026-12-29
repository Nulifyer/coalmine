package main

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/nulifyer/coalmine/internal/guard"
)

const namespace = "coalmine"

type metrics struct {
	registry    *prometheus.Registry
	requests    *prometheus.CounterVec
	ruleMatches *prometheus.CounterVec
	bans        *prometheus.CounterVec
	duration    prometheus.Histogram
	configOK    prometheus.Gauge
	storeErrors *prometheus.CounterVec
	errors      *prometheus.CounterVec
	allowErrors prometheus.Counter
}

func newMetrics(engine *guard.Engine) *metrics {
	m := &metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "requests_total",
			Help: "Requests by the strongest decision. In observe mode the action is what the guard would have done.",
		}, []string{"action", "mode"}),
		ruleMatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "rule_matches_total",
			Help: "Rule matches, including rules in observe mode. The rule \"banned\" counts requests from banned sources.",
		}, []string{"rule", "mode"}),
		bans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "bans_total",
			Help: "Bans started, by reason and by how many offences the source has.",
		}, []string{"reason", "offence", "mode"}),
		duration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: namespace, Name: "decision_duration_seconds",
			Help:    "Time to decide one request.",
			Buckets: []float64{.00001, .000025, .00005, .0001, .00025, .0005, .001, .002, .005, .01, .05, .25, 1},
		}),
		configOK: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "config_ok",
			Help: "1 when the rules file on disk is the one in use, 0 when it was rejected.",
		}),
		storeErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "store_errors_total",
			Help: "Failed or dropped ban store operations. Decisions do not depend on the store.",
		}, []string{"operation"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "errors_total",
			Help: "Requests allowed because the guard could not evaluate them.",
		}, []string{"reason"}),
		allowErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace, Name: "allow_lookup_errors_total",
			Help: "Failed DNS lookups for allow_hostnames. The last good address stays in use.",
		}),
	}
	activeBans := func(mode guard.Mode) prometheus.GaugeFunc {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: namespace, Name: "active_bans", Help: "Bans in force now.",
			ConstLabels: prometheus.Labels{"mode": string(mode)},
		}, func() float64 {
			count := 0
			for _, ban := range engine.Bans(time.Now()) {
				if ban.Mode == mode {
					count++
				}
			}
			return float64(count)
		})
	}
	m.registry.MustRegister(
		m.requests, m.ruleMatches, m.bans, m.duration, m.configOK, m.storeErrors, m.errors, m.allowErrors,
		activeBans(guard.ModeEnforce), activeBans(guard.ModeObserve),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: namespace, Name: "tracked_keys", Help: "Sources with points or a ban history.",
		}, func() float64 { return float64(engine.Tracked()) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: namespace, Name: "enforcing", Help: "1 when the rules file sets mode: enforce.",
		}, func() float64 {
			if engine.Rules().Mode == guard.ModeEnforce {
				return 1
			}
			return 0
		}),
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	// Create the series now, so that a first error shows up as an increase.
	for _, operation := range []string{"load", "save", "delete", "dropped"} {
		m.storeErrors.WithLabelValues(operation)
	}
	for _, reason := range []string{errorNoClient, errorPanic} {
		m.errors.WithLabelValues(reason)
	}
	return m
}

func (m *metrics) record(verdict guard.Verdict, mode guard.Mode, took time.Duration) {
	m.duration.Observe(took.Seconds())
	action, strongest := "allow", mode
	if verdict.Exempt {
		action = "exempt"
	}
	if len(verdict.Outcomes) > 0 { // enforced outcomes come first
		action, strongest = verdict.Outcomes[0].Action, verdict.Outcomes[0].Mode
	}
	m.requests.WithLabelValues(action, string(strongest)).Inc()
	for _, outcome := range verdict.Outcomes {
		for _, rule := range outcome.Rules {
			m.ruleMatches.WithLabelValues(rule, string(outcome.Mode)).Inc()
		}
		if ban := outcome.Ban; ban != nil {
			m.bans.WithLabelValues(ban.Reason, strconv.Itoa(min(ban.Offence, 5)), string(outcome.Mode)).Inc()
		}
	}
}

func (m *metrics) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	return mux
}

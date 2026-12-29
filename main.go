// Command coalmine is a Traefik ForwardAuth service that blocks and bans
// clients by what they request.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/nulifyer/coalmine/internal/guard"
)

type settings struct {
	listenAddr  string
	metricsAddr string
	adminAddr   string
	rulesPath   string
	valkeyURL   string
	logLevel    string
}

func settingsFromEnv() settings {
	get := func(key, fallback string) string {
		if value := os.Getenv(key); value != "" {
			return value
		}
		return fallback
	}
	return settings{
		listenAddr:  get("LISTEN_ADDR", ":8080"),
		metricsAddr: get("METRICS_ADDR", ":9090"),
		adminAddr:   get("ADMIN_ADDR", "127.0.0.1:9091"),
		rulesPath:   get("RULES_FILE", "/etc/coalmine/rules.yaml"),
		valkeyURL:   get("VALKEY_URL", ""),
		logLevel:    get("LOG_LEVEL", "INFO"),
	}
}

func main() {
	cfg := settingsFromEnv()
	var err error
	if args := os.Args[1:]; len(args) > 0 && args[0] != "serve" {
		err = command(args, cfg, os.Stdout)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = serve(ctx, cfg)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, strings.TrimSpace(err.Error()))
		os.Exit(1)
	}
}

func serve(ctx context.Context, cfg settings) error {
	logger, err := newLogger(os.Stdout, cfg.logLevel)
	if err != nil {
		return err
	}
	if err := requireLoopback(cfg.adminAddr); err != nil {
		return err
	}

	engine := guard.NewEngine(guard.Disabled())
	m := newMetrics(engine)
	rules := &rulesFile{path: cfg.rulesPath, engine: engine, logger: logger, metrics: m}
	rules.reload()

	background, stop := context.WithCancel(context.Background())
	defer stop()
	var saved *store
	if cfg.valkeyURL != "" {
		client, err := newValkey(cfg.valkeyURL, logger)
		if err != nil {
			return err
		}
		defer client.Close()
		saved = newStore(client, engine, logger, m)
		engine.OnChange = saved.enqueue
		saved.load(background)
		go saved.run(background)
	} else {
		logger.Warn("store_disabled", "effect", "bans do not survive a restart")
	}

	allow := newAllowlist(engine, logger, m)
	allow.refresh(ctx)
	go maintain(background, rules, allow)

	check := &checker{engine: engine, logger: logger, metrics: m}
	err = serveAll(ctx, logger, map[string]http.Handler{
		cfg.listenAddr:  check.handler(),
		cfg.metricsAddr: m.handler(),
		cfg.adminAddr:   adminHandler(engine, logger),
	})
	stop()
	if saved != nil {
		<-saved.done
	}
	return err
}

// requireLoopback refuses an admin address that other machines could reach.
func requireLoopback(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("ADMIN_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("ADMIN_ADDR %q: want a loopback address such as 127.0.0.1:9091", address)
	}
	return nil
}

func newValkey(address string, logger *slog.Logger) (redis.UniversalClient, error) {
	options, err := redis.ParseURL(address)
	if err != nil {
		return nil, errors.New("VALKEY_URL is not a valid redis:// address") // the error can repeat a password
	}
	options.DialTimeout, options.ReadTimeout, options.WriteTimeout = storeTimeout, storeTimeout, storeTimeout
	redis.SetLogger(redisLogger{logger})
	return redis.NewClient(options), nil
}

// serveAll runs the servers until ctx ends or one of them fails.
func serveAll(ctx context.Context, logger *slog.Logger, handlers map[string]http.Handler) error {
	failed := make(chan error, len(handlers))
	var servers []*http.Server
	for address, handler := range handlers {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		server := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       2 * time.Minute, // longer than Traefik's 90 s, so it closes first
			MaxHeaderBytes:    1 << 20,
		}
		servers = append(servers, server)
		logger.Info("listening", "address", listener.Addr().String())
		go func() {
			if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}

	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		_ = server.Shutdown(shutdown)
	}
	return err
}

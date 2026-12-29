package main

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/nulifyer/coalmine/internal/guard"
)

// TestStoreRoundTrip needs a Valkey or Redis that it may write to:
//
//	TEST_VALKEY_URL=redis://127.0.0.1:6379/15 go test ./...
func TestStoreRoundTrip(t *testing.T) {
	address := os.Getenv("TEST_VALKEY_URL")
	if address == "" {
		t.Skip("TEST_VALKEY_URL is not set")
	}
	options, err := redis.ParseURL(address)
	if err != nil {
		t.Fatal(err)
	}
	client := redis.NewClient(options)
	defer client.Close()

	first := setup(t, "enforce")
	ctx, stop := context.WithCancel(t.Context())
	saved := newStore(client, first.engine, first.checker.logger, first.metrics)
	first.engine.OnChange = saved.enqueue
	saved.load(ctx)
	first.ask("203.0.113.1", "nulteck.com", "/.env")
	first.ask("203.0.113.2", "nulteck.com", "/.env")
	first.ask("2001:db8::1", "nulteck.com", "/.env")
	first.engine.Unban(netip.MustParseAddr("203.0.113.2"))
	stop()
	saved.run(ctx) // already stopped, so this only flushes
	if ttl := client.TTL(t.Context(), storePrefix+"203.0.113.1").Val(); ttl.Hours() < 719 || ttl.Hours() > 721 {
		t.Errorf("record lives for %s, want the 30-day offence memory", ttl)
	}
	client.Set(t.Context(), storePrefix+"damaged", "{", 0)
	defer client.Del(context.Background(), storePrefix+"damaged", storePrefix+"203.0.113.1", storePrefix+"2001:db8::/64")

	second := setup(t, "enforce")
	loader := newStore(client, second.engine, second.checker.logger, second.metrics)
	second.engine.OnChange = loader.enqueue
	second.engine.Unban(netip.MustParseAddr("2001:db8::1")) // forgiven while the store was unreachable
	if !loader.tryLoad(t.Context()) {
		t.Fatal("load failed")
	}
	if second.ask("203.0.113.1", "nulteck.com", "/").Code != http.StatusForbidden {
		t.Error("the ban did not survive a restart")
	}
	for _, ip := range []string{"203.0.113.2", "2001:db8::1"} {
		if second.ask(ip, "nulteck.com", "/").Code != http.StatusOK {
			t.Errorf("%s was unbanned but came back", ip)
		}
	}
	if bans := second.engine.Bans(time.Now()); len(bans) != 1 || bans[0].Mode != guard.ModeEnforce {
		t.Errorf("bans: %+v", bans)
	}
}

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/nulifyer/coalmine/internal/guard"
)

const (
	storePrefix  = "coalmine:source:"
	storeTimeout = 3 * time.Second
	storeQueue   = 4096
	loadRetry    = 30 * time.Second
)

// store keeps a copy of bans and offences in Valkey so that they survive a
// restart. The engine never reads it while deciding, and it may be offline or
// lose keys at any time.
type store struct {
	client  redis.UniversalClient
	engine  *guard.Engine
	logger  *slog.Logger
	metrics *metrics
	queue   chan storeChange
	done    chan struct{}

	mu       sync.Mutex
	loaded   bool
	forgiven map[string]struct{} // unbanned before the first load finished
}

type storeChange struct {
	key    string
	record *guard.Record
}

func newStore(client redis.UniversalClient, engine *guard.Engine, logger *slog.Logger, m *metrics) *store {
	return &store{
		client: client, engine: engine, logger: logger, metrics: m,
		queue: make(chan storeChange, storeQueue), done: make(chan struct{}),
		forgiven: map[string]struct{}{},
	}
}

// enqueue is the engine's OnChange callback, so it must not block.
func (s *store) enqueue(key string, record *guard.Record) {
	if record == nil {
		s.mu.Lock()
		if !s.loaded {
			s.forgiven[key] = struct{}{}
		}
		s.mu.Unlock()
	}
	select {
	case s.queue <- storeChange{key, record}:
	default:
		s.metrics.storeErrors.WithLabelValues("dropped").Inc()
	}
}

// run writes queued changes in order until ctx ends, then flushes the rest.
func (s *store) run(ctx context.Context) {
	defer close(s.done)
	for {
		select {
		case change := <-s.queue:
			s.write(change)
		case <-ctx.Done():
			deadline := time.Now().Add(storeTimeout)
			for time.Now().Before(deadline) {
				select {
				case change := <-s.queue:
					s.write(change)
				default:
					return
				}
			}
			return
		}
	}
}

func (s *store) write(change storeChange) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	operation, err := "delete", error(nil)
	if change.record == nil {
		err = s.client.Del(ctx, storePrefix+change.key).Err()
	} else {
		operation = "save"
		var raw []byte
		if raw, err = json.Marshal(change.record); err == nil {
			err = s.client.Set(ctx, storePrefix+change.key, raw, s.lifetime(change.record)).Err()
		}
	}
	if err != nil {
		s.metrics.storeErrors.WithLabelValues(operation).Inc()
		s.logger.Warn("store_error", "operation", operation, "error", err.Error())
	}
}

// lifetime is how long a record still matters: until the ban ends and the last
// offence is forgotten.
func (s *store) lifetime(record *guard.Record) time.Duration {
	last := record.Offences[len(record.Offences)-1]
	forgotten := last.Add(s.engine.Rules().OffenceMemory)
	if record.Until.After(forgotten) {
		forgotten = record.Until
	}
	return max(time.Until(forgotten), time.Minute)
}

// load restores saved records. The first attempt runs before the guard
// answers requests; if it fails, retries go on in the background.
func (s *store) load(ctx context.Context) {
	if s.tryLoad(ctx) {
		return
	}
	go func() {
		ticker := time.NewTicker(loadRetry)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if s.tryLoad(ctx) {
					return
				}
			}
		}
	}()
}

func (s *store) tryLoad(ctx context.Context) bool {
	records, err := s.read(ctx)
	if err != nil {
		s.metrics.storeErrors.WithLabelValues("load").Inc()
		s.logger.Warn("store_error", "operation", "load", "error", err.Error())
		return false
	}
	s.mu.Lock()
	for key := range s.forgiven {
		delete(records, key)
	}
	s.loaded, s.forgiven = true, nil
	s.mu.Unlock()
	s.logger.Info("store_loaded", "sources", s.engine.Restore(records))
	return true
}

func (s *store) read(ctx context.Context) (map[string]*guard.Record, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	records := map[string]*guard.Record{}
	scan := s.client.Scan(ctx, 0, storePrefix+"*", 500).Iterator()
	var keys []string
	flush := func() error {
		if len(keys) == 0 {
			return nil
		}
		values, err := s.client.MGet(ctx, keys...).Result()
		if err != nil {
			return err
		}
		for i, value := range values {
			text, ok := value.(string)
			record := new(guard.Record)
			if !ok || json.Unmarshal([]byte(text), record) != nil || len(record.Offences) == 0 {
				continue // expired, evicted or damaged
			}
			records[keys[i][len(storePrefix):]] = record
		}
		keys = keys[:0]
		return nil
	}
	for scan.Next(ctx) {
		if keys = append(keys, scan.Val()); len(keys) == 500 {
			if err := flush(); err != nil {
				return nil, err
			}
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	return records, flush()
}

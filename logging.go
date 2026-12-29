package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// newLogger writes one JSON object per line. The message is the event name.
func newLogger(output io.Writer, level string) (*slog.Logger, error) {
	var parsed slog.Level
	if err := parsed.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("LOG_LEVEL: %w", err)
	}
	return slog.New(slog.NewJSONHandler(output, &slog.HandlerOptions{
		Level: parsed,
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 {
				switch attr.Key {
				case slog.TimeKey:
					attr.Key = "timestamp"
				case slog.MessageKey:
					attr.Key = "event"
				}
			}
			return attr
		},
	})), nil
}

// redisLogger sends the client library's own messages to the service log.
type redisLogger struct{ logger *slog.Logger }

func (l redisLogger) Printf(_ context.Context, format string, args ...any) {
	l.logger.Warn("store_client", "message", fmt.Sprintf(format, args...))
}

// clean makes text from a request safe and short enough to log.
func clean(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(value, "\uFFFD"))
	if len(value) > limit {
		value = strings.ToValidUTF8(value[:limit], "")
	}
	return value
}

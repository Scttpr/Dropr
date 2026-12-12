package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"

	"github.com/scttpr/dropr/internal/config"
	"github.com/scttpr/dropr/internal/httpx"
)

func newFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", defaultConfig, "path to dropr.toml")
	return fs, cfg
}

// parse parses flags allowing them before or after positional arguments;
// after "--" every argument is positional.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		// fs.Parse consumes a "--" terminator: everything after it is
		// positional, even what starts with "-" (IDs are base64url).
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// newLogger returns the JSON logger. Records logged with a request context
// carry the request ID (audit 2026-11b L-9).
func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	return slog.New(httpx.ContextHandler(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: cfg.Level})))
}

// auditAdmin records an admin CLI action on stderr (the service journal when
// run under the service manager) in the server's JSON format (audit 2026-11
// L-9). It logs at WARN so a quieter log_level keeps it.
func auditAdmin(cfg *config.Config, stderr io.Writer, action string, attrs ...slog.Attr) {
	attrs = append([]slog.Attr{slog.String("action", action), slog.Int("uid", os.Getuid())}, attrs...)
	newLogger(cfg, stderr).LogAttrs(context.Background(), slog.LevelWarn, "admin action", attrs...)
}

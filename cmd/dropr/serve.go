package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/scttpr/dropr/internal/config"
	"github.com/scttpr/dropr/internal/db"
	"github.com/scttpr/dropr/internal/server"
	"github.com/scttpr/dropr/internal/store"
)

func cmdServe(args []string, stderr io.Writer) error {
	fs, cfgPath := newFlags("serve", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg, os.Stdout)
	slog.SetDefault(log)
	log.Info("starting dropr", "version", version, "mode", cfg.Mode)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return server.Run(ctx, cfg, log)
}

// openStore loads the config and opens the database for admin commands.
func openStore(ctx context.Context, cfgPath string) (*config.Config, *db.DB, *store.Store, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, nil, err
	}
	d, err := db.Open(ctx, server.DBPath(cfg))
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, d, store.New(d), nil
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/scttpr/dropr/internal/audit"
	"github.com/scttpr/dropr/internal/auth/session"
	"github.com/scttpr/dropr/internal/blob"
	"github.com/scttpr/dropr/internal/jobs"
	"github.com/scttpr/dropr/internal/server"
)

func cmdGC(args []string, stdout, stderr io.Writer) error {
	fs, cfgPath := newFlags("gc", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	ctx := context.Background()
	cfg, d, st, err := openStore(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	log := newLogger(cfg, stderr)
	sessions, err := session.NewManager(st, cfg.RefreshKey, session.Config{IdleTimeout: cfg.SessionIdle, AbsoluteTimeout: cfg.SessionLife}, log)
	if err != nil {
		return err
	}
	r := jobs.NewRunner(0, log)
	var removed int64
	r.Add(jobs.Task{Name: "expired-sessions", Run: func(ctx context.Context) (int64, error) {
		n, err := sessions.Cleanup(ctx)
		removed += n
		return n, err
	}})
	blobs, err := server.NewBlobStore(cfg)
	if err != nil {
		return err
	}
	refs, err := audit.RefsFor(cfg.RefreshKey)
	if err != nil {
		return err
	}
	var files int64
	for _, t := range jobs.FileTasks(st, blobs, nil, audit.PurgeLogger(log, refs)) {
		run := t.Run
		t.Run = func(ctx context.Context) (int64, error) {
			n, err := run(ctx)
			files += n
			return n, err
		}
		r.Add(t)
	}
	if err := r.RunOnce(ctx); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Removed %d expired session(s) and %d expired or abandoned item(s).\n", removed, files)
	return nil
}

// removeBlobs deletes the files of blobs whose rows are already gone.
func removeBlobs(blobs *blob.Store, ids []string) error {
	var errs []error
	for _, id := range ids {
		errs = append(errs, blobs.Remove(id))
	}
	return errors.Join(errs...)
}

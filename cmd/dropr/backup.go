package main

import (
	"context"
	"fmt"
	"io"
)

func cmdBackup(args []string, stdout, stderr io.Writer) error {
	fs, cfgPath := newFlags("backup", stderr)
	out := fs.String("out", "", "destination file (must not exist)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return usageError{"backup: --out is required"}
	}
	ctx := context.Background()
	_, d, _, err := openStore(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Backup(ctx, *out); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Database backed up to %s. Back up the blob directory too.\n", *out)
	return nil
}

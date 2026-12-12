package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"github.com/scttpr/dropr/internal/db"
)

func printVersion(w io.Writer) {
	_, _ = fmt.Fprintf(w, "dropr %s (%s, %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" || s.Key == "vcs.modified" {
				_, _ = fmt.Fprintf(w, "%s=%s\n", s.Key, s.Value)
			}
		}
	}
	_, _ = fmt.Fprintf(w, "schema version %d\n", db.LatestVersion())
}

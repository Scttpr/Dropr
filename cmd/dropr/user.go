package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/scttpr/dropr/internal/server"
	"github.com/scttpr/dropr/internal/store"
)

func cmdUser(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError{"user: missing subcommand (list, revoke, disable, enable, purge, migrate)"}
	}
	sub, args := args[0], args[1:]
	fs, cfgPath := newFlags("user "+sub, stderr)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	var fromIssuer, toIssuer, mapFile *string
	var dryRun *bool
	if sub == "migrate" {
		fromIssuer = fs.String("from-issuer", "", "issuer the accounts currently belong to (required)")
		toIssuer = fs.String("to-issuer", "", "new issuer (default: oidc.issuer from the config)")
		mapFile = fs.String("map", "", "CSV file of old_subject,new_subject lines (required)")
		dryRun = fs.Bool("dry-run", false, "validate the mapping without changing anything")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	ctx := context.Background()

	needUser := func() (string, error) {
		if len(pos) != 1 {
			return "", usageError{fmt.Sprintf("user %s: expected exactly one <user> argument", sub)}
		}
		return pos[0], nil
	}

	switch sub {
	case "list":
		if len(pos) != 0 {
			return usageError{"user list: no arguments expected"}
		}
		_, d, st, err := openStore(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		return listUsers(ctx, st, stdout)

	case "revoke":
		ref, err := needUser()
		if err != nil {
			return err
		}
		cfg, d, st, err := openStore(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		u, err := st.FindUser(ctx, ref)
		if err != nil {
			return userErr(ref, err)
		}
		// Their request links stop accepting files until they sign in
		// again with the role (audit I-3); their share links expire (audit
		// 2026-11b L-2).
		n, err := st.RevokeUser(ctx, u.ID, time.Now())
		if err != nil {
			return err
		}
		auditAdmin(cfg, stderr, "user revoke", slog.String("user", u.ID), slog.Int64("sessions", n))
		_, _ = fmt.Fprintf(stdout, "Ended %d session(s) of %s (%s) and expired their share links; their request links are paused until they sign in again.\n", n, u.ID, displayOf(u))
		return nil

	case "disable", "enable":
		// A local lockout that a login does not undo (audit 2026-11b L-3).
		ref, err := needUser()
		if err != nil {
			return err
		}
		cfg, d, st, err := openStore(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		u, err := st.FindUser(ctx, ref)
		if err != nil {
			return userErr(ref, err)
		}
		if sub == "enable" {
			was, err := st.EnableUser(ctx, u.ID)
			if err != nil {
				return userErr(ref, err)
			}
			auditAdmin(cfg, stderr, "user enable", slog.String("user", u.ID), slog.Bool("was_disabled", was))
			if !was {
				_, _ = fmt.Fprintf(stdout, "%s (%s) is not disabled.\n", u.ID, displayOf(u))
				return nil
			}
			_, _ = fmt.Fprintf(stdout, "Enabled %s (%s); they can sign in again. Share links expired by the disable stay expired.\n", u.ID, displayOf(u))
			return nil
		}
		n, was, err := st.DisableUser(ctx, u.ID, time.Now())
		if err != nil {
			return userErr(ref, err)
		}
		auditAdmin(cfg, stderr, "user disable", slog.String("user", u.ID), slog.Int64("sessions", n), slog.Bool("was_disabled", was))
		if was {
			_, _ = fmt.Fprintf(stdout, "%s (%s) was already disabled; ended %d session(s).\n", u.ID, displayOf(u), n)
			return nil
		}
		_, _ = fmt.Fprintf(stdout, "Disabled %s (%s): ended %d session(s) and expired their share links; their request links are closed until `dropr user enable`.\n", u.ID, displayOf(u), n)
		return nil

	case "purge":
		ref, err := needUser()
		if err != nil {
			return err
		}
		cfg, d, st, err := openStore(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		blobs, err := server.NewBlobStore(cfg)
		if err != nil {
			return err
		}
		u, err := st.FindUser(ctx, ref)
		if err != nil {
			return userErr(ref, err)
		}
		warn := fmt.Sprintf("This permanently deletes %s (%s) and ALL their files and links.", u.ID, displayOf(u))
		if !*yes && !confirm(stdin, stdout, warn) {
			return errors.New("aborted")
		}
		ids, err := st.DeleteUser(ctx, u.ID)
		if err != nil {
			return err
		}
		auditAdmin(cfg, stderr, "user purge", slog.String("user", u.ID), slog.Int("files", len(ids)))
		if err := removeBlobs(blobs, ids); err != nil {
			return fmt.Errorf("purged %s, but some files remain (run `dropr gc`): %w", u.ID, err)
		}
		_, _ = fmt.Fprintf(stdout, "Purged %s and deleted %d file(s).\n", u.ID, len(ids))
		return nil

	case "migrate":
		if len(pos) != 0 {
			return usageError{"user migrate: unexpected arguments"}
		}
		if *fromIssuer == "" || *mapFile == "" {
			return usageError{"user migrate: --from-issuer and --map are required"}
		}
		cfg, d, st, err := openStore(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		to := *toIssuer
		if to == "" {
			to = cfg.OIDC.Issuer
		}
		if to == *fromIssuer {
			return usageError{"user migrate: old and new issuer are identical"}
		}
		f, err := os.Open(*mapFile) //nolint:gosec // admin-supplied path
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		mappings, err := readMapping(f)
		if err != nil {
			return err
		}
		if *dryRun {
			for _, m := range mappings {
				if _, err := st.UserByIdentity(ctx, *fromIssuer, m.OldSubject); err != nil {
					return userErr(m.OldSubject, err)
				}
			}
			_, _ = fmt.Fprintf(stdout, "Dry run: %d mapping(s) valid for %s -> %s.\n", len(mappings), *fromIssuer, to)
			return nil
		}
		if !*yes && !confirm(stdin, stdout, fmt.Sprintf("Relink %d account(s) from %s to %s? Their sessions end.", len(mappings), *fromIssuer, to)) {
			return errors.New("aborted")
		}
		// Resolve the user IDs first so the audit lines name the accounts;
		// MigrateIdentities re-checks every mapping in its transaction.
		uids := make([]string, len(mappings))
		for i, m := range mappings {
			if u, err := st.UserByIdentity(ctx, *fromIssuer, m.OldSubject); err == nil {
				uids[i] = u.ID
			}
		}
		n, err := st.MigrateIdentities(ctx, *fromIssuer, to, mappings)
		if err != nil {
			return err
		}
		for i, m := range mappings {
			auditAdmin(cfg, stderr, "user migrate", slog.String("user", uids[i]),
				slog.String("old_issuer", *fromIssuer), slog.String("old_subject", m.OldSubject),
				slog.String("new_issuer", to), slog.String("new_subject", m.NewSubject))
		}
		_, _ = fmt.Fprintf(stdout, "Relinked %d account(s).\n", n)
		return nil

	default:
		return usageError{fmt.Sprintf("user: unknown subcommand %q", sub)}
	}
}

func listUsers(ctx context.Context, st *store.Store, stdout io.Writer) error {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tNAME\tSUBJECT\tCREATED\tDISABLED\tSESSIONS\tISSUER")
	for i := range users {
		u := &users[i]
		disabled := "-"
		if u.DisabledAt != nil {
			disabled = u.DisabledAt.Format(time.DateOnly)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", u.ID, sanitize(u.DisplayName), sanitize(u.Subject),
			u.CreatedAt.Format(time.DateOnly), disabled, u.Sessions, sanitize(u.Issuer))
	}
	return tw.Flush()
}

// sanitize strips control characters from provider-supplied strings before
// they reach the admin's terminal.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func displayOf(u *store.User) string {
	if u.DisplayName != "" {
		return sanitize(u.DisplayName)
	}
	return sanitize(u.Subject)
}

func userErr(ref string, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no user matches %q", sanitize(ref))
	}
	return err
}

func confirm(stdin io.Reader, stdout io.Writer, msg string) bool {
	_, _ = fmt.Fprintf(stdout, "%s\nType \"yes\" to continue: ", msg)
	line, _ := bufio.NewReader(stdin).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

// readMapping parses "old_subject,new_subject" lines. Blank lines and lines
// starting with # are ignored, as is a header line "old_subject,new_subject".
func readMapping(r io.Reader) ([]store.IdentityMapping, error) {
	cr := csv.NewReader(r)
	cr.Comment = '#'
	cr.FieldsPerRecord = 2
	cr.TrimLeadingSpace = true
	var out []store.IdentityMapping
	seenOld, seenNew := map[string]bool{}, map[string]bool{}
	for line := 1; ; line++ {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("map: %w", err)
		}
		oldSub, newSub := strings.TrimSpace(rec[0]), strings.TrimSpace(rec[1])
		if len(out) == 0 && oldSub == "old_subject" && newSub == "new_subject" {
			continue
		}
		if oldSub == "" || newSub == "" {
			return nil, fmt.Errorf("map: record %d has an empty subject", line)
		}
		if seenOld[oldSub] || seenNew[newSub] {
			return nil, fmt.Errorf("map: record %d repeats a subject", line)
		}
		seenOld[oldSub], seenNew[newSub] = true, true
		out = append(out, store.IdentityMapping{OldSubject: oldSub, NewSubject: newSub})
	}
	if len(out) == 0 {
		return nil, errors.New("map: no mappings")
	}
	return out, nil
}

// Command dropr is the Dropr server and admin CLI.
//
//	dropr serve   --config dropr.toml
//	dropr user list|revoke|disable|enable|purge|migrate ...
//	dropr gc      --config dropr.toml
//	dropr backup  --config dropr.toml --out FILE
//	dropr healthcheck [--config dropr.toml | --url URL]
//	dropr version
//
// Admin access is shell access to the host; there is no admin web UI.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

const defaultConfig = "/etc/dropr/dropr.toml"

// command is a CLI subcommand with a uniform signature.
type command func(args []string, stdin io.Reader, stdout, stderr io.Writer) error

// commands maps top-level subcommands to their implementation. "version" and
// "help" are handled separately in run because they take no --config flag.
var commands = map[string]command{
	"serve": func(args []string, _ io.Reader, _, stderr io.Writer) error { return cmdServe(args, stderr) },
	"user":  cmdUser,
	"gc":    func(args []string, _ io.Reader, stdout, stderr io.Writer) error { return cmdGC(args, stdout, stderr) },
	"backup": func(args []string, _ io.Reader, stdout, stderr io.Writer) error {
		return cmdBackup(args, stdout, stderr)
	},
	"healthcheck": func(args []string, _ io.Reader, stdout, stderr io.Writer) error {
		return cmdHealthcheck(args, stdout, stderr)
	},
	"log-ref": func(args []string, _ io.Reader, stdout, stderr io.Writer) error {
		return cmdLogRef(args, stdout, stderr)
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage: dropr <command> [flags]

Commands:
  serve                     run the server
  user list                 list accounts
  user revoke <user>        end all sessions of a user and expire their share links
  user disable <user>       lock a user out until enabled (also ends sessions, expires share links)
  user enable <user>        lift a disable (expired share links stay expired)
  user purge <user>         delete a user and all their data
  user migrate              relink accounts after changing identity provider
  gc                        run the cleanup jobs once
  backup --out FILE         write a consistent online backup of the database
  healthcheck [--url URL]   probe GET /healthz of the local server (exit 0 if healthy)
  log-ref <arg>...          print the log reference of a link ID, link URL or client address
  version                   print version information

<user> is a user ID or a subject that matches exactly one account.
log-ref takes link IDs (the part after /s/ or /r/), link URLs or IP
addresses. Prefer the bare ID: a full share link holds its key after "#",
which your shell history would keep (log-ref ignores and never prints it).
IDs may start with "-": put them after "--" (dropr log-ref -- -AbC...).
Every command except version accepts --config (default `+defaultConfig+`).
`)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "version", "--version", "-version":
		printVersion(stdout)
	case "help", "-h", "--help":
		usage(stdout)
	default:
		cmd, ok := commands[args[0]]
		if !ok {
			_, _ = fmt.Fprintf(stderr, "dropr: unknown command %q\n\n", args[0])
			usage(stderr)
			return 2
		}
		err = cmd(args[1:], stdin, stdout, stderr)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ue usageError
		if errors.As(err, &ue) {
			_, _ = fmt.Fprintf(stderr, "dropr: %v\n", err)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "dropr: %v\n", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

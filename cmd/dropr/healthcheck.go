package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/scttpr/dropr/internal/config"
)

// healthTimeout bounds `dropr healthcheck`.
const healthTimeout = 3 * time.Second

// cmdHealthcheck probes GET /healthz of the local server, for supervisors
// and containers without a shell or curl. With --url it
// probes that URL; otherwise it derives the address from the config's
// listen and tls settings, including Unix sockets. Exit status 0 = healthy.
func cmdHealthcheck(args []string, stdout, stderr io.Writer) error {
	fs, cfgPath := newFlags("healthcheck", stderr)
	rawURL := fs.String("url", "", "probe this URL instead of the configured listener")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	target, client := *rawURL, &http.Client{Timeout: healthTimeout}
	if target == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		target, client = healthTarget(cfg)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return usageError{fmt.Sprintf("healthcheck: %v", err)}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("unhealthy: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: status %d", resp.StatusCode)
	}
	_, _ = fmt.Fprintln(stdout, "ok")
	return nil
}

// healthTarget returns the /healthz URL and client for the configured
// listener. In ACME mode the probe speaks TLS to the local port with the
// public host name as SNI (autocert only answers for it) and does not verify
// the certificate: it checks liveness, not identity.
func healthTarget(cfg *config.Config) (string, *http.Client) {
	tr := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Timeout: healthTimeout, Transport: tr}
	if path, ok := strings.CutPrefix(cfg.Listen, "unix:"); ok {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}
		return "http://localhost/healthz", client
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		host, port = "", cfg.Listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, port)
	if cfg.TLS == config.TLSACME {
		tr.TLSClientConfig = &tls.Config{
			ServerName: cfg.Public.Hostname(),
			MinVersion: tls.VersionTLS12,
			// Liveness probe of our own listener: accept its autocert
			// certificate without chain verification.
			VerifyConnection: func(tls.ConnectionState) error { return nil },
		}
		return "https://" + addr + "/healthz", client
	}
	return "http://" + addr + "/healthz", client
}

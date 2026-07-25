// picos3 is a tiny single-bucket S3-compatible object store.
// Run one instance per store; configure with flags or PICOS3_* env vars.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tailscale/tscert"
	"golang.org/x/crypto/acme/autocert"

	"github.com/jclement/picos3/internal/server"
	"github.com/jclement/picos3/internal/store"
)

var version = "dev" // set via -ldflags at release time

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envBool(name string) bool {
	v := strings.ToLower(os.Getenv(name))
	return v == "1" || v == "true" || v == "yes"
}

// parseSize accepts plain bytes or human sizes like "512MB", "10GiB", "1.5TB".
func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	units := []struct {
		suffix string
		mult   float64
	}{
		{"TIB", 1 << 40}, {"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10},
		{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1},
	}
	for _, u := range units {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
			if err != nil {
				return 0, fmt.Errorf("invalid size %q", s)
			}
			if f < 0 || math.IsNaN(f) || math.IsInf(f, 0) || f*u.mult > math.MaxInt64 {
				return 0, fmt.Errorf("invalid size %q", s)
			}
			return int64(f * u.mult), nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n, nil
}

// parseDuration is time.ParseDuration plus a whole-unit "d" (days) suffix,
// so retention windows read naturally: "30d", "12h", "0".
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	if num, ok := strings.CutSuffix(s, "d"); ok && !strings.ContainsAny(num, "hms") {
		f, err := strconv.ParseFloat(num, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		if f < 0 || math.IsNaN(f) || math.IsInf(f, 0) || f*float64(24*time.Hour) > float64(math.MaxInt64) {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(f * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err == nil && d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, err
}

func validBucketName(name string) bool {
	if len(name) < 3 || len(name) > 63 || strings.Contains(name, "..") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for i, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.'
		if !ok || ((i == 0 || i == len(name)-1) && (r == '-' || r == '.')) {
			return false
		}
	}
	return true
}

// tsCertCache wraps tscert.GetCertificate (which asks the local tailscaled
// for the node's LetsEncrypt cert over its LocalAPI socket) with a small
// in-memory cache, so S3 clients opening many connections don't do a
// LocalAPI round-trip per TLS handshake. tailscaled owns issuance/renewal.
type tsCertCache struct {
	mu    sync.Mutex
	certs map[string]*tls.Certificate
}

func (c *tsCertCache) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hello.ServerName
	c.mu.Lock()
	cached := c.certs[name]
	c.mu.Unlock()
	if cached != nil && cached.Leaf != nil && time.Now().Before(cached.Leaf.NotAfter.Add(-2*time.Hour)) {
		return cached, nil
	}
	cert, err := tscert.GetCertificate(hello)
	if err != nil {
		if cached != nil { // serve a still-valid cached cert over a transient LocalAPI error
			return cached, nil
		}
		return nil, err
	}
	c.mu.Lock()
	c.certs[name] = cert
	c.mu.Unlock()
	return cert, nil
}

func main() {
	var (
		listen      = flag.String("listen", envOr("PICOS3_LISTEN", ":9000"), "listen address (env PICOS3_LISTEN)")
		dataDir     = flag.String("data", envOr("PICOS3_DATA", "./data"), "storage directory (env PICOS3_DATA)")
		bucket      = flag.String("bucket", envOr("PICOS3_BUCKET", "picos3"), "bucket name served by this instance (env PICOS3_BUCKET)")
		accessKey   = flag.String("access-key", envOr("PICOS3_ACCESS_KEY", ""), "S3 access key ID (env PICOS3_ACCESS_KEY)")
		secretKey   = flag.String("secret-key", envOr("PICOS3_SECRET_KEY", ""), "S3 secret access key (env PICOS3_SECRET_KEY; prefer the env var)")
		roAccessKey = flag.String("ro-access-key", envOr("PICOS3_RO_ACCESS_KEY", ""), "optional second access key limited to GET/HEAD (env PICOS3_RO_ACCESS_KEY)")
		roSecretKey = flag.String("ro-secret-key", envOr("PICOS3_RO_SECRET_KEY", ""), "secret for the read-only access key (env PICOS3_RO_SECRET_KEY)")
		region      = flag.String("region", envOr("PICOS3_REGION", "us-east-1"), "region reported to clients; any region is accepted for signing (env PICOS3_REGION)")
		appendOnly  = flag.Bool("append-only", envBool("PICOS3_APPEND_ONLY"), "disallow overwriting or deleting existing objects (env PICOS3_APPEND_ONLY)")
		maxSizeStr  = flag.String("max-size", envOr("PICOS3_MAX_SIZE", "0"), "maximum total store size, e.g. 50GB; 0 = unlimited (env PICOS3_MAX_SIZE)")
		tlsCert     = flag.String("tls-cert", envOr("PICOS3_TLS_CERT", ""), "TLS certificate file; serves HTTPS when set with --tls-key (env PICOS3_TLS_CERT)")
		tlsKey      = flag.String("tls-key", envOr("PICOS3_TLS_KEY", ""), "TLS private key file (env PICOS3_TLS_KEY)")
		acmeHost    = flag.String("acme-host", envOr("PICOS3_ACME_HOST", ""), "public hostname for automatic Let's Encrypt certificates; implies listening on :443 with an :80 challenge listener (env PICOS3_ACME_HOST)")
		acmeEmail   = flag.String("acme-email", envOr("PICOS3_ACME_EMAIL", ""), "contact email for Let's Encrypt registration (env PICOS3_ACME_EMAIL)")
		tsTLS       = flag.Bool("tailscale-tls", envBool("PICOS3_TAILSCALE_TLS"), "fetch TLS certs for this node's ts.net name from the local tailscaled; implies listening on :443 (env PICOS3_TAILSCALE_TLS)")
		tsSocket    = flag.String("tailscale-socket", envOr("PICOS3_TAILSCALE_SOCKET", ""), "path to the tailscaled LocalAPI socket, if not the platform default (env PICOS3_TAILSCALE_SOCKET)")
		retainStr   = flag.String("retain", envOr("PICOS3_RETAIN", "0"), "soft-delete retention window, e.g. 30d or 72h; deletes/overwrites keep the old version in trash/ for this long. 0 = hard deletes (env PICOS3_RETAIN)")
		scrubStr    = flag.String("scrub-interval", envOr("PICOS3_SCRUB_INTERVAL", "0"), "re-verify object checksums on this interval, e.g. 24h; 0 = off (env PICOS3_SCRUB_INTERVAL)")
		mpTTLStr    = flag.String("multipart-ttl", envOr("PICOS3_MULTIPART_TTL", "7d"), "abort multipart uploads idle longer than this; 0 = never (env PICOS3_MULTIPART_TTL)")
		stats       = flag.Bool("stats", envBool("PICOS3_STATS"), "serve a public (unauthenticated) stats page at /stats (env PICOS3_STATS)")
		metricsFlag = flag.Bool("metrics", envBool("PICOS3_METRICS"), "serve public (unauthenticated) Prometheus metrics at /metrics (env PICOS3_METRICS)")
		logLevel    = flag.String("log-level", envOr("PICOS3_LOG_LEVEL", "info"), "log level: debug, info, warn, error (env PICOS3_LOG_LEVEL)")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	// Render usage GNU-style: the flag package accepts -name and --name
	// interchangeably; we advertise the long form.
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: picos3 [options]\n\nOptions:\n")
		flag.VisitAll(func(f *flag.Flag) {
			name, usage := flag.UnquoteUsage(f)
			line := "  --" + f.Name
			if name != "" {
				line += " " + name
			}
			fmt.Fprintf(flag.CommandLine.Output(), "%s\n    \t%s", line, usage)
			if f.DefValue != "" && f.DefValue != "false" {
				fmt.Fprintf(flag.CommandLine.Output(), " (default %s)", f.DefValue)
			}
			fmt.Fprintln(flag.CommandLine.Output())
		})
	}
	flag.Parse()

	if *showVersion {
		fmt.Println("picos3", version)
		return
	}
	if *accessKey == "" || *secretKey == "" {
		fmt.Fprintln(os.Stderr, "picos3: --access-key and --secret-key (or PICOS3_ACCESS_KEY / PICOS3_SECRET_KEY) are required")
		os.Exit(2)
	}
	if (*roAccessKey == "") != (*roSecretKey == "") {
		fmt.Fprintln(os.Stderr, "picos3: --ro-access-key and --ro-secret-key must be set together")
		os.Exit(2)
	}
	if *roAccessKey != "" && *roAccessKey == *accessKey {
		fmt.Fprintln(os.Stderr, "picos3: --ro-access-key must differ from --access-key")
		os.Exit(2)
	}
	if !validBucketName(*bucket) {
		fmt.Fprintln(os.Stderr, "picos3: --bucket must be a valid 3-63 character S3 bucket name")
		os.Exit(2)
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fmt.Fprintln(os.Stderr, "picos3: --tls-cert and --tls-key must be set together")
		os.Exit(2)
	}
	tlsModes := 0
	if *tlsCert != "" {
		tlsModes++
	}
	if *acmeHost != "" {
		tlsModes++
	}
	if *tsTLS {
		tlsModes++
	}
	if tlsModes > 1 {
		fmt.Fprintln(os.Stderr, "picos3: configure only one of certificate files, ACME, or Tailscale TLS")
		os.Exit(2)
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintln(os.Stderr, "picos3: --log-level must be debug, info, warn, or error")
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	maxSize, err := parseSize(*maxSizeStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3:", err)
		os.Exit(2)
	}
	retain, err := parseDuration(*retainStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3: --retain:", err)
		os.Exit(2)
	}
	scrubInterval, err := parseDuration(*scrubStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3: --scrub-interval:", err)
		os.Exit(2)
	}
	mpTTL, err := parseDuration(*mpTTLStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3: --multipart-ttl:", err)
		os.Exit(2)
	}

	st, err := store.Open(*dataDir, store.Options{
		AppendOnly: *appendOnly,
		MaxSize:    maxSize,
		Retain:     retain,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3: opening store:", err)
		os.Exit(1)
	}

	srv := server.New(server.Config{
		AccessKey:   *accessKey,
		SecretKey:   *secretKey,
		ROAccessKey: *roAccessKey,
		ROSecretKey: *roSecretKey,
		Bucket:      *bucket,
		Region:      *region,
		Stats:       *stats,
		Metrics:     *metricsFlag,
		Version:     version,
	}, st, log)

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		log.Info("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		httpSrv.Shutdown(ctx)
	}()

	// Hourly housekeeping: expired trash and abandoned multipart uploads.
	go func() {
		for {
			if n, err := st.PurgeExpiredTrash(); err != nil {
				log.Warn("trash purge failed", "err", err)
			} else if n > 0 {
				log.Info("purged expired trash", "versions", n)
			}
			if n, err := st.CleanupUploads(mpTTL); err != nil {
				log.Warn("multipart cleanup failed", "err", err)
			} else if n > 0 {
				log.Info("aborted stale multipart uploads", "count", n)
			}
			time.Sleep(time.Hour)
		}
	}()

	if scrubInterval > 0 {
		go func() {
			for {
				time.Sleep(scrubInterval)
				res, err := st.Scrub()
				if err != nil {
					log.Error("scrub failed", "err", err)
					continue
				}
				if len(res.Corrupt) > 0 {
					for _, k := range res.Corrupt {
						log.Error("scrub: object corrupt", "key", k)
					}
				}
				log.Info("scrub complete", "objects", res.Objects, "skipped", res.Skipped, "corrupt", len(res.Corrupt))
			}
		}()
	}

	log.Info("picos3 starting",
		"version", version, "listen", *listen, "data", *dataDir, "bucket", *bucket,
		"appendOnly", *appendOnly, "maxSize", maxSize, "used", st.Used(), "trash", st.TrashUsed(),
		"retain", retain.String(), "tls", *tlsCert != "" || *acmeHost != "" || *tsTLS)

	switch {
	case *tsTLS:
		if *tsSocket != "" {
			tscert.TailscaledSocket = *tsSocket
		}
		if *listen == ":9000" { // untouched default: TLS implies the standard port
			httpSrv.Addr = ":443"
		}
		httpSrv.TLSConfig = &tls.Config{
			GetCertificate: (&tsCertCache{certs: map[string]*tls.Certificate{}}).getCertificate,
			MinVersion:     tls.VersionTLS12,
		}
		if ts, terr := tscert.GetStatus(context.Background()); terr != nil {
			log.Warn("tailscaled not reachable yet; certs will be fetched on first connection", "err", terr)
		} else if len(ts.CertDomains) > 0 {
			log.Info("tailscale TLS enabled", "host", ts.CertDomains[0], "listen", httpSrv.Addr)
		} else {
			log.Warn("tailscale TLS enabled but tailnet reports no cert domains — enable MagicDNS + HTTPS certificates in the admin console")
		}
		err = httpSrv.ListenAndServeTLS("", "")
	case *acmeHost != "":
		m := &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			// Allow both the bare host and virtual-host-style bucket.host.
			HostPolicy: autocert.HostWhitelist(*acmeHost, *bucket+"."+*acmeHost),
			Cache:      autocert.DirCache(filepath.Join(*dataDir, "acme")),
			Email:      *acmeEmail,
		}
		if *listen == ":9000" { // untouched default: ACME implies the standard TLS port
			httpSrv.Addr = ":443"
		}
		httpSrv.TLSConfig = m.TLSConfig()
		go func() {
			// HTTP-01 challenges plus a redirect for anything else on :80.
			if err := http.ListenAndServe(":80", m.HTTPHandler(nil)); err != nil {
				log.Warn("acme http listener failed (tls-alpn-01 on :443 still works)", "err", err)
			}
		}()
		log.Info("automatic TLS enabled", "host", *acmeHost, "listen", httpSrv.Addr)
		err = httpSrv.ListenAndServeTLS("", "")
	case *tlsCert != "" || *tlsKey != "":
		err = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
	default:
		err = httpSrv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "picos3:", err)
		os.Exit(1)
	}
}

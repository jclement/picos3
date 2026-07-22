// picos3 is a tiny single-bucket S3-compatible object store.
// Run one instance per store; configure with flags or PICOS3_* env vars.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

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
			return int64(f * u.mult), nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n, nil
}

func main() {
	var (
		listen      = flag.String("listen", envOr("PICOS3_LISTEN", ":9000"), "listen address (env PICOS3_LISTEN)")
		dataDir     = flag.String("data", envOr("PICOS3_DATA", "./data"), "storage directory (env PICOS3_DATA)")
		bucket      = flag.String("bucket", envOr("PICOS3_BUCKET", "picos3"), "bucket name served by this instance (env PICOS3_BUCKET)")
		accessKey   = flag.String("access-key", envOr("PICOS3_ACCESS_KEY", ""), "S3 access key ID (env PICOS3_ACCESS_KEY)")
		secretKey   = flag.String("secret-key", envOr("PICOS3_SECRET_KEY", ""), "S3 secret access key (env PICOS3_SECRET_KEY; prefer the env var)")
		region      = flag.String("region", envOr("PICOS3_REGION", "us-east-1"), "region reported to clients; any region is accepted for signing (env PICOS3_REGION)")
		appendOnly  = flag.Bool("append-only", envBool("PICOS3_APPEND_ONLY"), "disallow overwriting or deleting existing objects (env PICOS3_APPEND_ONLY)")
		maxSizeStr  = flag.String("max-size", envOr("PICOS3_MAX_SIZE", "0"), "maximum total store size, e.g. 50GB; 0 = unlimited (env PICOS3_MAX_SIZE)")
		tlsCert     = flag.String("tls-cert", envOr("PICOS3_TLS_CERT", ""), "TLS certificate file; serves HTTPS when set with -tls-key (env PICOS3_TLS_CERT)")
		tlsKey      = flag.String("tls-key", envOr("PICOS3_TLS_KEY", ""), "TLS private key file (env PICOS3_TLS_KEY)")
		logLevel    = flag.String("log-level", envOr("PICOS3_LOG_LEVEL", "info"), "log level: debug, info, warn, error (env PICOS3_LOG_LEVEL)")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("picos3", version)
		return
	}
	if *accessKey == "" || *secretKey == "" {
		fmt.Fprintln(os.Stderr, "picos3: -access-key and -secret-key (or PICOS3_ACCESS_KEY / PICOS3_SECRET_KEY) are required")
		os.Exit(2)
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		level = slog.LevelInfo
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	maxSize, err := parseSize(*maxSizeStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3:", err)
		os.Exit(2)
	}

	st, err := store.Open(*dataDir, *appendOnly, maxSize)
	if err != nil {
		fmt.Fprintln(os.Stderr, "picos3: opening store:", err)
		os.Exit(1)
	}

	srv := server.New(server.Config{
		AccessKey: *accessKey,
		SecretKey: *secretKey,
		Bucket:    *bucket,
		Region:    *region,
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

	log.Info("picos3 starting",
		"version", version, "listen", *listen, "data", *dataDir, "bucket", *bucket,
		"appendOnly", *appendOnly, "maxSize", maxSize, "used", st.Used(),
		"tls", *tlsCert != "")

	if *tlsCert != "" || *tlsKey != "" {
		err = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = httpSrv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "picos3:", err)
		os.Exit(1)
	}
}

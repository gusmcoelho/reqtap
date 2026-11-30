package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gusmcoelho/reqtap/internal/admin"
	"github.com/gusmcoelho/reqtap/internal/proxy"
	"github.com/gusmcoelho/reqtap/internal/store"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "reqtap: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("reqtap", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		listenAddr = fs.String("listen", ":8080", "proxy listen address")
		targetRaw  = fs.String("target", "", "upstream target base URL (http or https)")
		adminAddr  = fs.String("admin", "127.0.0.1:9090", "admin HTTP API listen address")
		maxEntries = fs.Int("max-entries", 500, "maximum requests kept in ring buffer")
		maxBody    = fs.Int64("max-body", 1<<20, "maximum body bytes captured per side")
		timeout    = fs.Duration("timeout", 30*time.Second, "upstream request timeout")
		redactRaw  = fs.String("redact", "", "comma-separated extra headers to redact")
		rawMode    = fs.Bool("raw", false, "disable header redaction in stored entries")
		jsonLog    = fs.Bool("json", false, "emit access logs as NDJSON")
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	targetURL, err := parseTargetURL(*targetRaw)
	if err != nil {
		return err
	}
	if *maxEntries < 1 {
		return errors.New("--max-entries must be at least 1")
	}
	if *maxBody < 0 {
		return errors.New("--max-body cannot be negative")
	}

	var extraRedact []string
	if strings.TrimSpace(*redactRaw) != "" {
		for _, part := range strings.Split(*redactRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				extraRedact = append(extraRedact, p)
			}
		}
	}

	ring := store.NewRingStore(*maxEntries)
	proxyHandler := proxy.NewHandler(proxy.Config{
		Target:        targetURL,
		MaxBody:       *maxBody,
		Timeout:       *timeout,
		RedactHeaders: extraRedact,
		Raw:           *rawMode,
		JSONLog:       *jsonLog,
		LogOut:        stdout,
	}, ring)
	adminServer := admin.NewServer(ring, targetURL, *timeout)

	proxyLn, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %s: %w", *listenAddr, err)
	}
	adminLn, err := net.Listen("tcp", *adminAddr)
	if err != nil {
		_ = proxyLn.Close()
		return fmt.Errorf("listen admin %s: %w", *adminAddr, err)
	}

	pSrv := &http.Server{
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	aSrv := &http.Server{
		Handler:           adminServer,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() {
		if err := pSrv.Serve(proxyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy server: %w", err)
		}
	}()
	go func() {
		if err := aSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	fmt.Fprintf(stderr, "reqtap listening on %s -> %s (admin %s)\n",
		proxyLn.Addr().String(), targetURL.String(), adminLn.Addr().String())

	select {
	case <-ctx.Done():
	case srvErr := <-errCh:
		return srvErr
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = pSrv.Shutdown(shutCtx)
	_ = aSrv.Shutdown(shutCtx)
	return nil
}

func parseTargetURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("--target is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid --target URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("--target must be a valid http or https URL with a host")
	}
	return u, nil
}

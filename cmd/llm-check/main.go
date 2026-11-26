package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/apibang/apibang-llm-check/pkg/detector"
	"github.com/apibang/apibang-llm-check/pkg/httpapi"
	"github.com/apibang/apibang-llm-check/web"
)

func main() {
	fakeIPDefault := false
	if value := os.Getenv("LLM_CHECK_ALLOW_FAKE_IP"); value != "" {
		var err error
		fakeIPDefault, err = strconv.ParseBool(value)
		if err != nil {
			log.Fatal("LLM_CHECK_ALLOW_FAKE_IP must be true or false")
		}
	}
	addr := flag.String("listen", "127.0.0.1:8080", "listen address")
	private := flag.Bool("allow-private", false, "allow HTTP and private upstream addresses (trusted deployments only)")
	fakeIP := flag.Bool("allow-fake-ip", fakeIPDefault, "allow hostname DNS Fake-IP answers for a trusted local proxy (198.18.0.0/15)")
	concurrent := flag.Int("concurrency", 2, "maximum concurrent checks")
	budget := flag.Int("max-requests", 80, "maximum upstream requests per check")
	timeout := flag.Duration("timeout", 9*time.Minute, "maximum time per check")
	flag.Parse()
	token := os.Getenv("LLM_CHECK_TOKEN")
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatal("invalid listen address")
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && len(token) < 24 {
		log.Fatal("non-loopback listeners require LLM_CHECK_TOKEN with at least 24 characters")
	}
	if *concurrent < 1 || *concurrent > 64 || *budget < 1 || *budget > 1000 || *timeout <= 0 || *timeout > 30*time.Minute {
		log.Fatal("invalid concurrency, request budget or timeout")
	}
	d := detector.New(detector.Config{AllowPrivate: *private, AllowFakeIP: *fakeIP, MaxRequests: *budget, Timeout: *timeout})
	defer d.Close()
	mux := http.NewServeMux()
	mux.Handle("/api/", httpapi.New(d, httpapi.Config{Token: token, MaxConcurrent: *concurrent, Timeout: *timeout}))
	mux.Handle("/", web.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})
	entry := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" {
			requestHost, _, e := net.SplitHostPort(r.Host)
			if e != nil {
				requestHost = r.Host
			}
			requestIP := net.ParseIP(requestHost)
			if requestHost != "localhost" && (requestIP == nil || !requestIP.IsLoopback()) {
				http.Error(w, "untrusted host", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	server := &http.Server{Addr: *addr, Handler: entry, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: *timeout + 10*time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("cannot listen on %s: %v; stop the existing service or choose another port with -listen", server.Addr, err)
	}
	defer listener.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
	}()
	log.Printf("llm-check %s listening on %s", detector.Version, listener.Addr())
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("HTTP server failed: %v", err)
	}
}

package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetPrefix("[orca-relay] ")

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	st, err := openStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("state: %v", err)
	}
	verifier := newTokenVerifier(cfg.JWKSURL, cfg.AuthIssuer, cfg.AuthAudience)
	if err := verifier.Warm(); err != nil {
		log.Printf("jwks warm failed (will retry on demand): %v", err)
		go func() {
			for {
				time.Sleep(10 * time.Second)
				if err := verifier.Warm(); err == nil {
					log.Printf("jwks available")
					return
				}
			}
		}()
	}

	r := newRelay(cfg, st, verifier)
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			st.cleanup(nowMs())
		}
	}()

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           r.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("listening on %s (public %s, role %s, cell %s)", cfg.ListenAddr, cfg.PublicURL, cfg.Role, cfg.CellID)

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()

	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("http: %v", err)
	}
}

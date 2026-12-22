// Command soar is the Mini-SOAR API server: config, sqlite store, playbook
// engine and the HTTP surface (Go port of app/main.py).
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

	"github.com/BaihakiTanjung/mini-soar/internal/actions"
	"github.com/BaihakiTanjung/mini-soar/internal/config"
	"github.com/BaihakiTanjung/mini-soar/internal/httpapi"
	"github.com/BaihakiTanjung/mini-soar/internal/playbook"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

func main() {
	cfg := config.Load()

	st, err := store.Open(cfg.SQLitePath())
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	eng := &playbook.Engine{
		Store:   st,
		Actions: actions.New(cfg.VirusTotalAPIKey, cfg.AbuseIPDBAPIKey),
	}
	if err := eng.LoadDir(cfg.PlaybookDir); err != nil {
		log.Fatalf("playbooks: %v", err)
	}
	if len(eng.Playbooks) == 0 {
		log.Printf("warning: no playbooks in %s; every alert will stay \"new\"", cfg.PlaybookDir)
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           httpapi.New(st, eng, cfg.AuthUser, cfg.AuthPassword),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("soar listening on %s (db=%s, playbooks=%s, auth=%t)",
			cfg.Addr, cfg.SQLitePath(), cfg.PlaybookDir, cfg.AuthPassword != "")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	log.Print("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

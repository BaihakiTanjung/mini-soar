// Command soar is the Mini-SOAR API server. This card only wires config + the
// sqlite store; the HTTP handlers, auth middleware and playbook engine land in
// the following cards (see kanban GO-PORT 2/5..5/5).
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/BaihakiTanjung/mini-soar/internal/config"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

func main() {
	cfg := config.Load()

	st, err := store.Open(cfg.SQLitePath())
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	mux := http.NewServeMux()
	// ponytail: /healthz only for now; the rest of the routes arrive with the
	// handlers card. Nothing else is exposed, so no auth middleware is needed
	// at this stage.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("soar listening on %s (db=%s, playbooks=%s)", cfg.Addr, cfg.SQLitePath(), cfg.PlaybookDir)
	log.Fatal(srv.ListenAndServe())
}

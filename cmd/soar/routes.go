package main

import (
	"net/http"

	"github.com/BaihakiTanjung/mini-soar/internal/config"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// routes is the scaffold mux. Handlers land in the HTTP card.
// ponytail: only /healthz exists now; auth middleware and the rest of the
// endpoints arrive with the handlers card. Add them here, not in main.
func routes(_ config.Config, _ *store.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
	return mux
}

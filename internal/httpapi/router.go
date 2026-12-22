package httpapi

import (
	"net/http"

	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// New returns the full API handler: the six routes plus the Basic-auth
// middleware. Go 1.22 method+pattern routing gives Starlette's 404/405 status
// codes; the extra registrations below replace the stdlib's plain-text default
// bodies with FastAPI's {"detail":"..."} shape.
func New(st *store.Store, eng Engine, authUser, authPass string) http.Handler {
	s := &Server{Store: st, Eng: eng}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /alert", s.alert)
	mux.HandleFunc("GET /cases", s.listCases)
	mux.HandleFunc("GET /cases/{id}", s.getCase)
	mux.HandleFunc("GET /approvals", s.listApprovals)
	mux.HandleFunc("POST /approvals/{id}/decide", s.decide)
	// Method-agnostic copies of the same paths catch wrong-method requests, and
	// "/" catches unknown paths: ServeMux's stdlib defaults are plain text
	// ("404 page not found"), FastAPI's are {"detail":...}. The specific method
	// patterns above win, so these only fire on a method/path mismatch.
	skip := methodNotAllowed
	mux.HandleFunc("/alert", skip)
	mux.HandleFunc("/cases", skip)
	mux.HandleFunc("/cases/{id}", skip)
	mux.HandleFunc("/approvals", skip)
	mux.HandleFunc("/approvals/{id}/decide", skip)
	mux.HandleFunc("/healthz", skip)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeDetail(w, http.StatusNotFound, "Not Found")
	})
	return auth(authUser, authPass, mux)
}

func methodNotAllowed(w http.ResponseWriter, _ *http.Request) {
	writeDetail(w, http.StatusMethodNotAllowed, "Method Not Allowed")
}

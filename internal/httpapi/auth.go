package httpapi

import (
	"crypto/subtle"
	"net/http"
)

// auth is the HTTP Basic middleware (app/main.py::basic_auth). Empty password
// disables auth entirely; /healthz is always open.
func auth(user, pass string, next http.Handler) http.Handler {
	if pass == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if u, p, ok := r.BasicAuth(); ok && equal(u, user) && equal(p, pass) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="soar"`)
		writeDetail(w, http.StatusUnauthorized, "unauthorized")
	})
}

// equal is ConstantTimeCompare over the bytes; a length mismatch short-circuits
// inside ConstantTimeCompare, so pad the comparison via its own length check the
// way crypto does (no early return on the secret itself).
func equal(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

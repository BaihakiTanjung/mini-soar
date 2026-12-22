package httpapi

import (
	"net/http"
	"path"
	"strings"

	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// route is one (method, path) pair of the FastAPI app, in decorator order.
type route struct {
	method  string
	path    string
	handler func(*Server, http.ResponseWriter, *http.Request)
}

// The six routes from app/main.py.
var routes = []route{
	{"GET", "/healthz", (*Server).healthz},
	{"POST", "/alert", (*Server).alert},
	{"GET", "/cases", (*Server).listCases},
	{"GET", "/cases/{id}", (*Server).getCase},
	{"GET", "/approvals", (*Server).listApprovals},
	{"POST", "/approvals/{id}/decide", (*Server).decide},
}

// New returns the full API handler: the six routes on a ServeMux, Basic auth
// outside it, and starlette() in between for the routing behaviour ServeMux
// cannot reproduce.
func New(st *store.Store, eng Engine, authUser, authPass string) http.Handler {
	s := &Server{Store: st, Eng: eng}
	mux := http.NewServeMux()
	for _, rt := range routes {
		mux.HandleFunc(rt.method+" "+rt.path, func(w http.ResponseWriter, r *http.Request) { rt.handler(s, w, r) })
	}
	return auth(authUser, authPass, starlette(s, mux))
}

// starlette is the pass Starlette's Router runs before any handler: match the
// routes against the RAW path, 405 if only the method is wrong, 307 if a
// trailing slash is the only difference, else 404. It sits in front of the mux
// so ServeMux's path cleaning (301 text/html on "//cases") and its HEAD-for-GET
// fallback never reach a client.
//
// ponytail: ServeMux cannot be the only dispatcher — it 301s on any unclean
// path (dot segments included, which are legal path params here) and answers
// HEAD from a GET pattern. Clean paths still go through the mux; a matched but
// unclean path is dispatched straight to its handler. Drop the direct branch
// only if ServeMux ever stops cleaning.
func starlette(s *Server, mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.Path
		if rt, ok := matchRoute(r.Method, raw); ok {
			if path.Clean(raw) == raw {
				mux.ServeHTTP(w, r)
			} else {
				serveDirect(s, rt, raw)(w, r)
			}
			return
		}
		if rt, ok := matchRoute("", raw); ok {
			// Path exists, method does not — HEAD included: FastAPI's GET
			// routes answer HEAD with 405, not with the GET response.
			w.Header().Set("Allow", rt.method)
			writeDetail(w, http.StatusMethodNotAllowed, "Method Not Allowed")
			return
		}
		// Only a trailing slash redirects. Starlette also retries path+"/" for
		// paths it did not match, but every route here is slash-less, so that
		// retry can never find one.
		if raw != "/" && strings.HasSuffix(raw, "/") {
			if trimmed := strings.TrimRight(raw, "/"); trimmed != "" {
				if _, ok := matchRoute("", trimmed); ok {
					loc := "http://" + r.Host + trimmed
					if r.URL.RawQuery != "" {
						loc += "?" + r.URL.RawQuery
					}
					w.Header().Set("Location", loc)
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
			}
		}
		writeDetail(w, http.StatusNotFound, "Not Found")
	})
}

// serveDirect calls a route handler with {param} values taken from the raw
// path, bypassing the mux's cleaning.
func serveDirect(s *Server, rt route, raw string) http.HandlerFunc {
	params := pathParams(rt.path, raw)
	return func(w http.ResponseWriter, r *http.Request) {
		for k, v := range params {
			r.SetPathValue(k, v)
		}
		rt.handler(s, w, r)
	}
}

// matchRoute finds a route whose method equals method ("" matches any) and
// whose template matches path.
func matchRoute(method, raw string) (route, bool) {
	for _, rt := range routes {
		if (method == "" || rt.method == method) && matchPath(rt.path, raw) {
			return rt, true
		}
	}
	return route{}, false
}

// matchPath matches a Starlette path template segment by segment: literals must
// be equal, {param} takes exactly one non-empty segment (its convertor regex is
// [^/]+, so an id of "." or ".." still matches and reaches the handler).
func matchPath(tmpl, raw string) bool {
	ts, ps := splitSegs(tmpl), splitSegs(raw)
	if len(ts) != len(ps) {
		return false
	}
	for i, t := range ts {
		if strings.HasPrefix(t, "{") {
			if ps[i] == "" {
				return false
			}
			continue
		}
		if t != ps[i] {
			return false
		}
	}
	return true
}

// pathParams returns the {param} values a matched template took from raw.
func pathParams(tmpl, raw string) map[string]string {
	out := map[string]string{}
	ts, ps := splitSegs(tmpl), splitSegs(raw)
	for i, t := range ts {
		if strings.HasPrefix(t, "{") {
			out[strings.Trim(t, "{}")] = ps[i]
		}
	}
	return out
}

func splitSegs(p string) []string { return strings.Split(strings.TrimPrefix(p, "/"), "/") }

package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/BaihakiTanjung/mini-soar/internal/actions"
	"github.com/BaihakiTanjung/mini-soar/internal/playbook"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// parity holds the bodies captured from the live Python service.
type parity map[string]string

func parityFixture(t *testing.T) parity {
	t.Helper()
	raw, err := os.ReadFile("testdata/parity.json")
	if err != nil {
		t.Fatalf("read parity fixture: %v", err)
	}
	var p parity
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("decode parity fixture: %v", err)
	}
	return p
}

// stubEngine is a playbook engine over a temp store with network-free actions,
// so tests exercise the real HTTP layer + real playbook walking.
func stubEngine(t *testing.T) (*playbook.Engine, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	e := &playbook.Engine{
		Store: st,
		Actions: map[string]actions.Action{
			// 198.51.100.7 is malicious -> block_ip branch parks for approval.
			"enrich_ip": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"malicious": p["ip"] == "198.51.100.7", "vt_score": 1}, nil
			},
			"block_ip": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"blocked": true, "ip": p["ip"], "note": "simulated"}, nil
			},
			"disable_user": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"disabled": true, "user": p["user"], "note": "simulated"}, nil
			},
			"close_case": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"closed": true, "reason": p["reason"]}, nil
			},
		},
	}
	if err := e.LoadDir("../../playbooks"); err != nil {
		t.Fatalf("load playbooks: %v", err)
	}
	return e, st
}

func server(t *testing.T, user, pass string) (http.Handler, *store.Store) {
	t.Helper()
	eng, st := stubEngine(t)
	return New(st, eng, user, pass), st
}

func do(h http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func basic(user, pass string) map[string]string {
	hdr := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + hdr}
}

func TestAuthRequired(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "admin", "s3cret")

	w := do(h, "GET", "/cases", "", nil)
	if w.Code != 401 || w.Body.String() != p["unauthorized"] {
		t.Fatalf("no creds: %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("WWW-Authenticate"); got != `Basic realm="soar"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}

	for _, tc := range []struct{ user, pass string }{{"admin", "nope"}, {"x", "s3cret"}, {"admin", ""}} {
		if w := do(h, "GET", "/cases", "", basic(tc.user, tc.pass)); w.Code != 401 {
			t.Fatalf("%q/%q should be 401, got %d", tc.user, tc.pass, w.Code)
		}
	}

	if w := do(h, "GET", "/cases", "", basic("admin", "s3cret")); w.Code != 200 {
		t.Fatalf("correct creds: %d %q", w.Code, w.Body.String())
	}

	// /healthz is open even with auth enabled.
	if w := do(h, "GET", "/healthz", "", nil); w.Code != 200 || w.Body.String() != p["healthz"] {
		t.Fatalf("healthz: %d %q", w.Code, w.Body.String())
	}
}

func TestAuthDisabledWhenPasswordEmpty(t *testing.T) {
	h, _ := server(t, "admin", "")
	if w := do(h, "GET", "/cases", "", nil); w.Code != 200 || w.Body.String() != "[]" {
		t.Fatalf("auth off: %d %q", w.Code, w.Body.String())
	}
}

func TestCaseOutParity(t *testing.T) {
	p := parityFixture(t)
	h, st := server(t, "", "")

	// Rows written exactly as SQLAlchemy wrote them (spaced JSON), so the handler
	// must re-compact and keep the Python key order.
	alert := `{"source": "sentinel", "severity": "critical", "type": "suspicious_login", "src_ip": "203.0.113.9", "user": "bob", "raw": {"x": 1}}`
	acts := `[{"action": "enrich_ip", "params": {"ip": "203.0.113.9"}, "result": {"malicious": true, "vt_score": 7, "details": {"vt_malicious": 7}}}, {"action": "block_ip", "params": {"ip": "203.0.113.9"}, "result": {"blocked": true, "ip": "203.0.113.9", "note": "simulated"}}]`
	rows := []struct {
		id, source, sev, typ, status, created, enr, acts string
	}{
		{"11111111-1111-4111-8111-111111111111", "sentinel", "critical", "suspicious_login", "closed",
			"2026-12-22 15:40:23", `{"malicious": true}`, acts},
		{"22222222-2222-4222-8222-222222222222", "edr", "low", "port_scan", "new",
			"2026-12-21 09:00:00", `{}`, `[]`},
	}
	for _, r := range rows {
		var srcIP, user any
		var aj json.RawMessage = json.RawMessage(alert)
		if r.id[:1] == "2" {
			aj = json.RawMessage(`{}`)
		} else {
			srcIP, user = "203.0.113.9", "bob"
		}
		if _, err := st.DB().Exec(`INSERT INTO cases (id, source, severity, type, src_ip, user,
			status, alert_json, enrichment, actions_taken, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			r.id, r.source, r.sev, r.typ, srcIP, user, r.status, string(aj), r.enr, r.acts, r.created); err != nil {
			t.Fatalf("insert case: %v", err)
		}
	}
	if _, err := st.DB().Exec(`INSERT INTO approvals (case_id, action, params, status, resume_at, created_at)
		VALUES (?,?,?,?,?,?)`, "11111111-1111-4111-8111-111111111111", "disable_user",
		`{"user": "bob"}`, "pending", "disable_user_step", "2026-12-22 15:41:07"); err != nil {
		t.Fatalf("insert approval: %v", err)
	}

	checks := []struct{ name, path, want string }{
		{"cases", "/cases", p["cases"]},
		{"case", "/cases/11111111-1111-4111-8111-111111111111", p["case"]},
	}
	for _, c := range checks {
		w := do(h, "GET", c.path, "", nil)
		if w.Code != 200 {
			t.Fatalf("%s: status %d", c.name, w.Code)
		}
		if w.Body.String() != c.want {
			t.Fatalf("%s byte mismatch:\n got %s\nwant %s", c.name, w.Body.String(), c.want)
		}
	}

	// /approvals: the Python handler returned raw ORM objects, so its key order
	// comes from the SQLAlchemy instance __dict__ and is not stable between
	// runs (observed both params-first and case_id-first). Compare JSON, not
	// bytes: same keys, same values.
	w := do(h, "GET", "/approvals", "", nil)
	if w.Code != 200 {
		t.Fatalf("approvals: status %d", w.Code)
	}
	var got, want []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode approvals: %v", err)
	}
	if err := json.Unmarshal([]byte(p["approvals"]), &want); err != nil {
		t.Fatalf("decode parity approvals: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("approvals JSON mismatch:\n got %v\nwant %v", got, want)
	}
}

func TestCaseNotFound(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "", "")
	w := do(h, "GET", "/cases/nope", "", nil)
	if w.Code != 404 || w.Body.String() != p["notfound"] {
		t.Fatalf("404 case: %d %q", w.Code, w.Body.String())
	}
}

func TestAlertValidationParity(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "", "")
	for _, tc := range []struct{ name, body, want string }{
		{"missing", `{}`, p["alert422_missing"]},
		{"stringtype", `{"source":"x","severity":"high","type":"t","src_ip":5}`, p["alert422_stringtype"]},
		{"dicttype", `{"source":"x","severity":"high","type":"t","raw":[1]}`, p["alert422_dicttype"]},
	} {
		w := do(h, "POST", "/alert", tc.body, nil)
		if w.Code != 422 || w.Body.String() != tc.want {
			t.Fatalf("%s: %d %q want %q", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
}

// TestAlertApproveClosedFlow walks the shipped playbook end to end over HTTP:
// malicious ip -> enrich -> gate parks -> approve -> resume -> closed.
func TestAlertApproveClosedFlow(t *testing.T) {
	p := parityFixture(t)
	h, st := server(t, "admin", "s3cret")
	creds := basic("admin", "s3cret")

	w := do(h, "POST", "/alert", `{"source":"edr","severity":"critical","type":"suspicious_login",
		"src_ip":"198.51.100.7","user":"bob"}`, creds)
	if w.Code != 200 {
		t.Fatalf("alert: %d %q", w.Code, w.Body.String())
	}
	var body struct {
		CaseID string `json:"case_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode alert: %v", err)
	}
	if !strings.HasPrefix(w.Body.String(), `{"case_id":"`) || !strings.HasSuffix(w.Body.String(), `"}`) {
		t.Fatalf("alert body shape: %s", w.Body.String())
	}
	if body.Status != "awaiting_approval" {
		t.Fatalf("status = %q, want awaiting_approval", body.Status)
	}

	w = do(h, "GET", "/approvals", "", creds)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"action":"disable_user"`) {
		t.Fatalf("approvals: %d %q", w.Code, w.Body.String())
	}
	aps, err := st.ListPendingApprovals()
	if err != nil || len(aps) != 1 {
		t.Fatalf("pending approvals: %v %+v", err, aps)
	}
	id := aps[0].ID

	path := "/approvals/" + strconv.FormatInt(id, 10) + "/decide"
	if w := do(h, "POST", path, `{"approve":true}`, creds); w.Code != 200 || w.Body.String() != `{"status":"approved"}` {
		t.Fatalf("approve: %d %q", w.Code, w.Body.String())
	}

	w = do(h, "GET", "/cases/"+body.CaseID, "", creds)
	if w.Code != 200 {
		t.Fatalf("get case: %d", w.Code)
	}
	var c struct {
		Status       string           `json:"status"`
		ActionsTaken []map[string]any `json:"actions_taken"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatalf("decode case: %v", err)
	}
	if c.Status != "closed" {
		t.Fatalf("case status = %q, want closed (body %s)", c.Status, w.Body.String())
	}
	var names []string
	for _, a := range c.ActionsTaken {
		names = append(names, a["action"].(string))
	}
	want := []string{"enrich_ip", "block_ip", "disable_user", "close_case"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("actions = %v, want %v", names, want)
	}

	// Replay decision -> 400, exactly the Python detail string.
	if w := do(h, "POST", path, `{"approve":true}`, creds); w.Code != 400 || w.Body.String() != p["decide_replay"] {
		t.Fatalf("replay: %d %q", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/approvals/9999/decide", `{"approve":true}`, creds); w.Code != 404 || w.Body.String() != p["decide_missing"] {
		t.Fatalf("missing approval: %d %q", w.Code, w.Body.String())
	}
}

func TestDecideRejectCloses(t *testing.T) {
	h, st := server(t, "", "")
	w := do(h, "POST", "/alert", `{"source":"edr","severity":"critical","type":"suspicious_login",
		"src_ip":"198.51.100.7","user":"bob"}`, nil)
	var body struct {
		CaseID string `json:"case_id"`
	}
	json.Unmarshal(w.Body.Bytes(), &body)
	aps, _ := st.ListPendingApprovals()
	if len(aps) != 1 {
		t.Fatalf("want 1 pending approval, got %d", len(aps))
	}
	w = do(h, "POST", "/approvals/"+strconv.FormatInt(aps[0].ID, 10)+"/decide", `{"approve":false}`, nil)
	if w.Code != 200 || w.Body.String() != `{"status":"rejected"}` {
		t.Fatalf("reject: %d %q", w.Code, w.Body.String())
	}
	c, err := st.GetCase(body.CaseID)
	if err != nil || c.Status != "closed" {
		t.Fatalf("case after reject: %v %+v", err, c)
	}
}

func TestDecidePathParamValidation(t *testing.T) {
	h, _ := server(t, "", "")
	w := do(h, "POST", "/approvals/abc/decide", `{"approve":true}`, nil)
	if w.Code != 422 || !strings.Contains(w.Body.String(), `"int_parsing"`) {
		t.Fatalf("non-int id: %d %q", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/approvals/1/decide", `{"approve":"nope"}`, nil); w.Code != 422 {
		t.Fatalf("bad bool: %d %q", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/approvals/1/decide", `{}`, nil); w.Code != 422 ||
		!strings.Contains(w.Body.String(), `"missing"`) {
		t.Fatalf("missing approve: %d %q", w.Code, w.Body.String())
	}
}

// TestAlertNoMatchStaysNew covers the non-matching path: nothing parks, the
// body status echoes the case status.
func TestAlertNoMatchStaysNew(t *testing.T) {
	h, _ := server(t, "", "")
	w := do(h, "POST", "/alert", `{"source":"edr","severity":"low","type":"port_scan"}`, nil)
	if w.Code != 200 || !strings.HasSuffix(w.Body.String(), `"status":"new"}`) {
		t.Fatalf("no-match alert: %d %q", w.Code, w.Body.String())
	}
}

// TestContentTypeGating covers the round-1 real bug: FastAPI only parses a JSON
// body for application/json (or */*+json), so anything else is handed to
// pydantic as raw bytes and 422s — it must never reach the store.
func TestContentTypeGating(t *testing.T) {
	p := parityFixture(t)
	h, st := server(t, "", "")
	body := `{"source":"ct","severity":"low","type":"ct_probe"}`
	for _, tc := range []struct{ name, ct, want string }{
		{"text/plain", "text/plain", p["alert_ct_text_plain"]},
		{"form", "application/x-www-form-urlencoded", p["alert_ct_form"]},
	} {
		w := do(h, "POST", "/alert", body, map[string]string{"Content-Type": tc.ct})
		if w.Code != 422 || w.Body.String() != tc.want {
			t.Fatalf("%s: %d %q want %q", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
	cases, err := st.ListCases()
	if err != nil || len(cases) != 0 {
		t.Fatalf("rejected requests must not be stored: %v %d cases", err, len(cases))
	}
}

// TestJSONInvalidParity pins the json_invalid loc offset and ctx.error wording to
// CPython's json.loads (FastAPI puts e.pos in loc and e.msg in ctx.error).
func TestJSONInvalidParity(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "", "")
	for _, tc := range []struct{ key, body string }{
		{"alert_json_invalid_6", `{"a": }`},
		{"alert_json_invalid_0", "not json"},
		{"alert_json_invalid_3", "   "},
		{"alert_json_invalid_7", `{"a":1,}`},
		{"alert_json_invalid_ctrl", "{\"a\":\"x\ny\"}"},
		{"alert_json_invalid_escape", `{"a":"\q"}`},
		{"alert_json_invalid_extra", `{"a":1}{"b":2}`},
	} {
		w := do(h, "POST", "/alert", tc.body, map[string]string{"Content-Type": "application/json"})
		if w.Code != 422 || w.Body.String() != p[tc.key] {
			t.Fatalf("%s: %d %q want %q", tc.key, w.Code, w.Body.String(), p[tc.key])
		}
	}
}

// TestDecideAggregatesPathAndBody covers FastAPI's single validation pass: a bad
// path param and a bad body come back in one detail list, path error first.
func TestDecideAggregatesPathAndBody(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "", "")
	for _, tc := range []struct{ key, body, want string }{
		{"decide_agg_missing", `{}`, p["decide_agg_missing"]},
		{"decide_agg_bool", `{"approve":"nope"}`, p["decide_agg_bool"]},
	} {
		w := do(h, "POST", "/approvals/abc/decide", tc.body, map[string]string{"Content-Type": "application/json"})
		if w.Code != 422 || w.Body.String() != tc.want {
			t.Fatalf("%s: %d %q want %q", tc.key, w.Code, w.Body.String(), tc.want)
		}
	}
	// A JSON decode failure aborts the dependency pass, so the path error is not
	// reported alongside it (verified against the live service).
	w := do(h, "POST", "/approvals/abc/decide", "notjson", map[string]string{"Content-Type": "application/json"})
	if w.Code != 422 || !strings.Contains(w.Body.String(), `"json_invalid"`) ||
		strings.Contains(w.Body.String(), `"int_parsing"`) {
		t.Fatalf("bad json body: %d %q", w.Code, w.Body.String())
	}
}

// TestMethodNotAllowedAllow covers the Allow header (Python sets it) and HEAD,
// which FastAPI answers with 405 rather than serving the GET response.
func TestMethodNotAllowedAllow(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "", "")
	for _, tc := range []struct{ method, path, allow string }{
		{"GET", "/alert", "POST"},
		{"POST", "/cases", "GET"},
		{"POST", "/healthz", "GET"},
		{"HEAD", "/healthz", "GET"},
		{"HEAD", "/cases", "GET"},
		{"HEAD", "/cases/nope", "GET"},
		{"OPTIONS", "/cases", "GET"},
	} {
		w := do(h, tc.method, tc.path, "", nil)
		if w.Code != 405 || w.Body.String() != p["method_not_allowed"] {
			t.Fatalf("%s %s: %d %q", tc.method, tc.path, w.Code, w.Body.String())
		}
		if got := w.Header().Get("Allow"); got != tc.allow {
			t.Fatalf("%s %s: Allow = %q, want %q", tc.method, tc.path, got, tc.allow)
		}
	}
}

// TestPathRouting covers Starlette's trailing-slash redirect and its refusal to
// clean paths: the Go default 301 with a text/html body is not acceptable, and
// dot segments are legal {id} values here.
func TestPathRouting(t *testing.T) {
	p := parityFixture(t)
	h, _ := server(t, "", "")
	req := httptest.NewRequest("GET", "/cases/?a=1", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 307 || w.Body.String() != "" {
		t.Fatalf("trailing slash: %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Location"); got != "http://example.com/cases?a=1" {
		t.Fatalf("Location = %q", got)
	}
	for _, path := range []string{"//cases", "//", "/healthz/../cases", "/healthz/./", "/cases//x"} {
		w := do(h, "GET", path, "", nil)
		if w.Code != 404 || w.Body.String() != p["unknown_route"] {
			t.Fatalf("%s: %d %q", path, w.Code, w.Body.String())
		}
	}
	if w := do(h, "GET", "/cases/.", "", nil); w.Code != 404 || w.Body.String() != p["notfound"] {
		t.Fatalf("/cases/. should be a lookup miss, not a redirect: %d %q", w.Code, w.Body.String())
	}
}

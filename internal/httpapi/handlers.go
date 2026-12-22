package httpapi

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BaihakiTanjung/mini-soar/internal/normalize"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// Engine is the subset of *playbook.Engine the HTTP layer needs.
type Engine interface {
	Start(alert map[string]any, caseID string) (bool, error)
	Decide(approvalID int64, approve bool) (bool, error)
}

// Server holds the handler dependencies.
type Server struct {
	Store *store.Store
	Eng   Engine
}

// caseOut mirrors app/schemas.py::CaseOut: same keys, same order. Stored JSON
// columns are passed through as RawMessage so their key order survives (a map
// round-trip would sort them and lose parity).
type caseOut struct {
	ID           string          `json:"id"`
	Source       string          `json:"source"`
	Severity     string          `json:"severity"`
	Type         string          `json:"type"`
	SrcIP        *string         `json:"src_ip"`
	User         *string         `json:"user"`
	Status       string          `json:"status"`
	Enrichment   json.RawMessage `json:"enrichment"`
	ActionsTaken json.RawMessage `json:"actions_taken"`
}

// approvalOut is GET /approvals. The Python handler returned raw ORM objects
// (no response_model), so the key order is the SQLAlchemy instance __dict__:
// params, id, resume_at, status, case_id, action, created_at. Same order here.
type approvalOut struct {
	Params    json.RawMessage `json:"params"`
	ID        int64           `json:"id"`
	ResumeAt  *string         `json:"resume_at"`
	Status    string          `json:"status"`
	CaseID    string          `json:"case_id"`
	Action    string          `json:"action"`
	CreatedAt *string         `json:"created_at"`
}

func toCaseOut(c store.Case) caseOut {
	return caseOut{
		ID: c.ID, Source: c.Source, Severity: c.Severity, Type: c.Type,
		SrcIP: c.SrcIP, User: c.User, Status: c.Status,
		Enrichment:   orDefault(compact(c.Enrichment), "{}"),
		ActionsTaken: orDefault(compact(c.ActionsTaken), "[]"),
	}
}

func toApprovalOut(a store.Approval) approvalOut {
	return approvalOut{
		ID: a.ID, CaseID: a.CaseID, Action: a.Action,
		Params: orDefault(compact(a.Params), "{}"),
		Status: a.Status, ResumeAt: a.ResumeAt, CreatedAt: isoTime(a.CreatedAt),
	}
}

func orDefault(raw json.RawMessage, def string) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(def)
	}
	return raw
}

// isoTime formats like Python's datetime.isoformat(): "2026-12-22T15:26:02",
// with microseconds only when they are non-zero.
func isoTime(t *time.Time) *string {
	if t == nil {
		return nil
	}
	layout := "2006-01-02T15:04:05"
	if t.Nanosecond()/1000 != 0 {
		layout = "2006-01-02T15:04:05.000000"
	}
	s := t.Format(layout)
	return &s
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// alert is POST /alert (app/main.py::receive_alert).
func (s *Server) alert(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeDetail(w, http.StatusBadRequest, "bad request")
		return
	}
	decoded, verrs, fatal := decodeJSON(body, r)
	if !fatal && len(verrs) == 0 {
		verrs = validateAlert(decoded)
	}
	if len(verrs) > 0 {
		writeValidation(w, verrs)
		return
	}
	m := decoded.(map[string]any)
	norm := normalize.Normalize(alertFrom(m))
	normJSON, err := json.Marshal(norm)
	if err != nil {
		writeDetail(w, http.StatusInternalServerError, "internal error")
		return
	}

	caseID := newUUID()
	if err := s.Store.InsertCase(store.Case{
		ID:           caseID,
		Source:       str(norm, "source"),
		Severity:     str(norm, "severity"),
		Type:         str(norm, "type"),
		SrcIP:        optStr(norm["src_ip"]),
		User:         optStr(norm["user"]),
		Status:       "new",
		AlertJSON:    normJSON,
		Enrichment:   json.RawMessage("{}"),
		ActionsTaken: json.RawMessage("[]"),
	}); err != nil {
		writeDetail(w, http.StatusInternalServerError, "internal error")
		return
	}

	if _, err := s.Eng.Start(norm, caseID); err != nil {
		log.Printf("alert %s: engine: %v", caseID, err)
	}
	c, err := s.Store.GetCase(caseID)
	if err != nil {
		writeDetail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		CaseID string `json:"case_id"`
		Status string `json:"status"`
	}{caseID, c.Status})
}

func (s *Server) listCases(w http.ResponseWriter, _ *http.Request) {
	cases, err := s.Store.ListCases()
	if err != nil {
		writeDetail(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]caseOut, 0, len(cases))
	for _, c := range cases {
		out = append(out, toCaseOut(c))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getCase(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.GetCase(r.PathValue("id"))
	if err != nil {
		writeDetail(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, toCaseOut(c))
}

func (s *Server) listApprovals(w http.ResponseWriter, _ *http.Request) {
	aps, err := s.Store.ListPendingApprovals()
	if err != nil {
		writeDetail(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]approvalOut, 0, len(aps))
	for _, a := range aps {
		out = append(out, toApprovalOut(a))
	}
	writeJSON(w, http.StatusOK, out)
}

// decide is POST /approvals/{id}/decide (app/main.py::decide).
func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		writeDetail(w, http.StatusBadRequest, "bad request")
		return
	}
	// FastAPI parses the body before validating dependencies, and a JSON decode
	// failure is raised on its own; everything else (path + body schema) is
	// collected into one list, path error first.
	decoded, verrs, fatal := decodeJSON(body, r)
	var approve bool
	if !fatal {
		// Path and body errors come back together, path first.
		bodyErrs := []pydErr(nil)
		if len(verrs) == 0 {
			approve, bodyErrs = validateDecision(decoded)
		}
		if _, perr := parseApprovalID(r.PathValue("id")); perr != nil {
			verrs = append([]pydErr{*perr}, verrs...)
		}
		verrs = append(verrs, bodyErrs...)
	}
	if len(verrs) > 0 {
		writeValidation(w, verrs)
		return
	}
	id, _ := parseApprovalID(r.PathValue("id"))

	found, err := s.Eng.Decide(id, approve)
	if err != nil {
		log.Printf("decide %d: %v", id, err)
		writeDetail(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !found {
		// Decide reports found=false for a missing OR already-decided row; the
		// Python handler distinguished 404 from 400.
		if _, gerr := s.Store.GetApproval(id); gerr != nil {
			writeDetail(w, http.StatusNotFound, "approval not found")
			return
		}
		writeDetail(w, http.StatusBadRequest, "already decided")
		return
	}
	status := "rejected"
	if approve {
		status = "approved"
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status})
}

// validateDecision checks ApprovalDecision{approve: bool}, including pydantic's
// lax string/number coercion.
func validateDecision(body any) (bool, []pydErr) {
	if body == nil {
		return false, []pydErr{{Type: "missing", Loc: []any{"body"}, Msg: "Field required", Input: nil}}
	}
	m, ok := body.(map[string]any)
	if !ok {
		return false, []pydErr{{Type: "model_attributes_type", Loc: []any{"body"},
			Msg: "Input should be a valid dictionary or object to extract fields from", Input: body}}
	}
	v, ok := m["approve"]
	if !ok {
		return false, []pydErr{missing("approve", m)}
	}
	b, kind := laxBool(v)
	if kind != "" {
		msg := "Input should be a valid boolean"
		if kind == "bool_parsing" {
			msg = "Input should be a valid boolean, unable to interpret input"
		}
		return false, []pydErr{{Type: kind, Loc: []any{"body", "approve"}, Msg: msg, Input: v}}
	}
	return b, nil
}

// validateAlert returns the pydantic error list for AlertIn (app/schemas.py),
// in field declaration order.
func validateAlert(body any) []pydErr {
	if body == nil {
		return []pydErr{{Type: "missing", Loc: []any{"body"}, Msg: "Field required", Input: nil}}
	}
	m, isMap := body.(map[string]any)
	if !isMap {
		return []pydErr{{Type: "model_attributes_type", Loc: []any{"body"},
			Msg: "Input should be a valid dictionary or object to extract fields from", Input: body}}
	}
	var errs []pydErr
	for _, f := range []string{"source", "severity", "type"} {
		v, ok := m[f]
		if !ok {
			errs = append(errs, missing(f, m))
			continue
		}
		if _, ok := v.(string); !ok {
			errs = append(errs, stringType(f, v))
		}
	}
	for _, f := range []string{"src_ip", "user"} {
		if v, ok := m[f]; ok && v != nil {
			if _, ok := v.(string); !ok {
				errs = append(errs, stringType(f, v))
			}
		}
	}
	if v, ok := m["raw"]; ok && v != nil {
		if _, ok := v.(map[string]any); !ok {
			errs = append(errs, pydErr{Type: "dict_type", Loc: []any{"body", "raw"},
				Msg: "Input should be a valid dictionary", Input: v})
		}
	}
	return errs
}

func alertFrom(m map[string]any) normalize.Alert {
	a := normalize.Alert{Source: str(m, "source"), Severity: str(m, "severity"), Type: str(m, "type")}
	if v, ok := m["src_ip"].(string); ok {
		a.SrcIP = &v
	}
	if v, ok := m["user"].(string); ok {
		a.User = &v
	}
	if v, ok := m["raw"].(map[string]any); ok {
		a.Raw = v
	}
	return a
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func optStr(v any) *string {
	if s, ok := v.(string); ok {
		return &s
	}
	return nil
}

// decodeJSON mirrors starlette's parsing: a decode failure is one json_invalid
// error at loc ["body",1], not a generic 422.
// decodeJSON mirrors starlette's body parsing. fatal is true when json.loads
// raised: FastAPI raises that validation error on its own, before any field or
// path validation happens. Everything else (no body, wrong content type, a
// non-dict payload) is a normal pydantic error that gets aggregated.
func decodeJSON(body []byte, r *http.Request) (v any, verrs []pydErr, fatal bool) {
	if len(body) == 0 {
		return nil, []pydErr{{Type: "missing", Loc: []any{"body"}, Msg: "Field required", Input: nil}}, false
	}
	if !jsonContentType(r.Header.Get("Content-Type")) {
		// FastAPI only parses a JSON body for application/json or */*+json;
		// otherwise the raw bytes are handed to pydantic, which rejects them.
		return string(body), []pydErr{{Type: "model_attributes_type", Loc: []any{"body"},
			Msg: "Input should be a valid dictionary or object to extract fields from", Input: string(body)}}, false
	}
	v, jerr := pyDecode(body)
	if jerr != nil {
		return nil, []pydErr{{Type: "json_invalid", Loc: []any{"body", jerr.pos},
			Msg: "JSON decode error", Input: map[string]any{}, Ctx: map[string]any{"error": jerr.msg}}}, true
	}
	return v, nil, false
}

// jsonContentType is FastAPI's gate: maintype "application" and subtype "json"
// or "…+json", lower-cased, parameters stripped. A missing header passes (the
// service parses the body as JSON), any other type does not.
func jsonContentType(ct string) bool {
	if ct == "" {
		return true
	}
	ct = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	main, sub, ok := strings.Cut(ct, "/")
	return ok && main == "application" && (sub == "json" || strings.HasSuffix(sub, "+json"))
}

func missing(field string, body any) pydErr {
	return pydErr{Type: "missing", Loc: []any{"body", field}, Msg: "Field required", Input: body}
}

func stringType(field string, v any) pydErr {
	return pydErr{Type: "string_type", Loc: []any{"body", field},
		Msg: "Input should be a valid string", Input: v}
}

// laxBool is pydantic v2's bool parsing: "yes"/"1"/"on" are true, "no"/"0"
// false, and the numerics 0/1 are accepted.
func laxBool(v any) (bool, string) {
	switch t := v.(type) {
	case bool:
		return t, ""
	case float64:
		if t == 0 || t == 1 {
			return t == 1, ""
		}
	case string:
		switch strings.ToLower(t) {
		case "0", "off", "f", "false", "n", "no":
			return false, ""
		case "1", "on", "t", "true", "y", "yes":
			return true, ""
		}
	}
	if v == nil {
		return false, "bool_type"
	}
	return false, "bool_parsing"
}

// parseApprovalID validates the {id} segment like FastAPI's int path param.
func parseApprovalID(raw string) (int64, *pydErr) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, &pydErr{Type: "int_parsing", Loc: []any{"path", "approval_id"},
			Msg:   "Input should be a valid integer, unable to parse string as an integer",
			Input: raw}
	}
	return id, nil
}

// readBody caps the request body so a hostile client cannot exhaust memory (the
// Python service had no cap; 8 MiB is far above any real alert).
func readBody(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, 8<<20))
}

package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
)

// errBody is FastAPI/Starlette's error envelope: {"detail": ...}.
type errBody struct {
	Detail any `json:"detail"`
}

// pydErr is one entry of a pydantic validation error list, field-for-field.
// Loc mixes strings and ints (["body",1] for a JSON parse error), hence []any.
// URL is pydantic's per-type doc link (the app pins pydantic 2.6.4); FastAPI's
// own body-parse errors (json_invalid, missing body) carry no url at all.
type pydErr struct {
	Type  string         `json:"type"`
	Loc   []any          `json:"loc"`
	Msg   string         `json:"msg"`
	Input any            `json:"input"`
	Ctx   map[string]any `json:"ctx,omitempty"`
	URL   string         `json:"url,omitempty"`
}

func (e pydErr) withURL() pydErr {
	if e.Type == "json_invalid" {
		return e
	}
	e.URL = "https://errors.pydantic.dev/2.6/v/" + e.Type
	return e
}

// writeJSON writes v with FastAPI's content type and NO trailing newline —
// json.NewEncoder would append one and break byte parity.
func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"detail":"internal error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// writeDetail is HTTPException: {"detail":"<msg>"}.
func writeDetail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errBody{Detail: msg})
}

// writeValidation is the 422 shape: {"detail":[{type,loc,msg,input,url}, ...]}.
func writeValidation(w http.ResponseWriter, errs []pydErr) {
	for i := range errs {
		errs[i] = errs[i].withURL()
	}
	writeJSON(w, http.StatusUnprocessableEntity, errBody{Detail: errs})
}

// compact re-serializes a stored JSON column without whitespace. Key order is
// preserved from the source text (SQLAlchemy wrote the Python insertion order),
// which json.Unmarshal into a map would destroy.
func compact(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return raw
	}
	return buf.Bytes()
}

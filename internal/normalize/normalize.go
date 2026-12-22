// Package normalize turns an inbound alert into the field map the playbook
// engine matches and renders against. It mirrors app/normalizer.py: severity
// and type are lowercased, src_ip/user stay optional, raw is carried through.
package normalize

import "strings"

// Alert is the inbound alert body (app/schemas.py::AlertIn).
type Alert struct {
	Source   string         `json:"source"`
	Severity string         `json:"severity"`
	Type     string         `json:"type"`
	SrcIP    *string        `json:"src_ip"`
	User     *string        `json:"user"`
	Raw      map[string]any `json:"raw"`
}

// Normalize returns the map that is stored as case.alert_json and handed to the
// engine. Absent src_ip/user are nil (JSON null), matching the Python output.
func Normalize(a Alert) map[string]any {
	raw := a.Raw
	if raw == nil {
		raw = map[string]any{}
	}
	out := map[string]any{
		"source":   a.Source,
		"severity": strings.ToLower(a.Severity),
		"type":     strings.ToLower(a.Type),
		"src_ip":   nil,
		"user":     nil,
		"raw":      raw,
	}
	if a.SrcIP != nil {
		out["src_ip"] = *a.SrcIP
	}
	if a.User != nil {
		out["user"] = *a.User
	}
	return out
}

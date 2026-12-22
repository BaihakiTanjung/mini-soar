package normalize

import "testing"

func TestNormalize(t *testing.T) {
	ip, user := "1.2.3.4", "Alice"
	got := Normalize(Alert{
		Source:   "SIEM",
		Severity: "CRITICAL",
		Type:     "suspicious_Login",
		SrcIP:    &ip,
		User:     &user,
	})
	if got["source"] != "SIEM" {
		t.Errorf("source = %v", got["source"])
	}
	if got["severity"] != "critical" || got["type"] != "suspicious_login" {
		t.Errorf("severity/type not lowercased: %v %v", got["severity"], got["type"])
	}
	if got["src_ip"] != "1.2.3.4" || got["user"] != "Alice" {
		t.Errorf("src_ip/user = %v %v", got["src_ip"], got["user"])
	}
	if raw, ok := got["raw"].(map[string]any); !ok || len(raw) != 0 {
		t.Errorf("raw = %#v want empty map", got["raw"])
	}

	// Absent src_ip/user stay nil (JSON null), so trigger matching on them fails
	// rather than matching "null".
	got = Normalize(Alert{Source: "s", Severity: "low", Type: "port_scan"})
	if got["src_ip"] != nil || got["user"] != nil {
		t.Errorf("absent fields = %v %v want nil", got["src_ip"], got["user"])
	}
}

package actions

import "testing"

func TestRegistryShape(t *testing.T) {
	reg := New("", "") // empty keys -> no network calls
	for _, name := range []string{"enrich_ip", "block_ip", "disable_user", "close_case"} {
		if _, ok := reg[name]; !ok {
			t.Fatalf("missing action %q", name)
		}
	}

	res, err := reg["enrich_ip"](map[string]any{"ip": ""})
	if err != nil {
		t.Fatalf("enrich_ip: %v", err)
	}
	if res["malicious"] != false || res["error"] != "no ip" {
		t.Errorf("enrich_ip(no ip) = %v", res)
	}

	res, _ = reg["block_ip"](map[string]any{"ip": "1.2.3.4"})
	if res["blocked"] != true || res["ip"] != "1.2.3.4" {
		t.Errorf("block_ip = %v", res)
	}

	res, _ = reg["disable_user"](map[string]any{"user": "bob"})
	if res["disabled"] != true || res["user"] != "bob" {
		t.Errorf("disable_user = %v", res)
	}

	res, _ = reg["close_case"](map[string]any{"reason": "done"})
	if res["closed"] != true || res["reason"] != "done" {
		t.Errorf("close_case = %v", res)
	}
}

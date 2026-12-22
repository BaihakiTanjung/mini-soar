package playbook

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BaihakiTanjung/mini-soar/internal/actions"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// newEngine builds an engine over a temp sqlite db with stubbed actions, so no
// test touches the network.
func newEngine(t *testing.T, playbooks ...*Playbook) *Engine {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	e := &Engine{
		Store:     st,
		Playbooks: playbooks,
		Actions: map[string]actions.Action{
			"enrich_ip": func(p map[string]any) (map[string]any, error) {
				malicious := p["ip"] == "198.51.100.7"
				return map[string]any{"malicious": malicious, "vt_score": 99}, nil
			},
			"block_ip": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"blocked": true, "ip": p["ip"]}, nil
			},
			"disable_user": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"disabled": true, "user": p["user"]}, nil
			},
			"close_case": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"closed": true, "reason": p["reason"]}, nil
			},
			"boom": func(p map[string]any) (map[string]any, error) {
				return nil, errAction
			},
			// soft_fail reports failure in the result map with a nil Go error,
			// exactly like enrich_ip does for an empty ip (app/actions/enrich.py).
			"soft_fail": func(p map[string]any) (map[string]any, error) {
				return map[string]any{"error": "no ip"}, nil
			},
		},
	}
	return e
}

type actionErr struct{}

func (actionErr) Error() string { return "action blew up" }

var errAction = actionErr{}

// seededCase inserts a case row and returns its id.
func seededCase(t *testing.T, e *Engine, alert map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}
	id := "case-1"
	if err := e.Store.InsertCase(store.Case{
		ID:           id,
		Source:       "test",
		Severity:     "critical",
		Type:         "suspicious_login",
		Status:       "new",
		AlertJSON:    raw,
		Enrichment:   json.RawMessage("{}"),
		ActionsTaken: json.RawMessage("[]"),
	}); err != nil {
		t.Fatalf("insert case: %v", err)
	}
	return id
}

func shippedPlaybook(t *testing.T) *Playbook {
	t.Helper()
	e := &Engine{Actions: map[string]actions.Action{}}
	if err := e.LoadDir("../../playbooks"); err != nil {
		t.Fatalf("load playbooks: %v", err)
	}
	if len(e.Playbooks) == 0 {
		t.Fatal("no playbooks loaded from ../../playbooks")
	}
	return e.Playbooks[0]
}

func actionsOf(t *testing.T, e *Engine, id string) []map[string]any {
	t.Helper()
	c, err := e.Store.GetCase(id)
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(c.ActionsTaken, &entries); err != nil {
		t.Fatalf("decode actions_taken: %v", err)
	}
	return entries
}

func names(entries []map[string]any) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e["action"].(string))
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// (a) trigger match positive and negative.
func TestTriggerMatch(t *testing.T) {
	pb := shippedPlaybook(t)
	cases := []struct {
		name  string
		alert map[string]any
		want  bool
	}{
		{"positive critical", map[string]any{"type": "suspicious_login", "severity": "critical"}, true},
		{"positive high", map[string]any{"type": "suspicious_login", "severity": "high"}, true},
		{"negative severity", map[string]any{"type": "suspicious_login", "severity": "low"}, false},
		{"negative type", map[string]any{"type": "port_scan", "severity": "critical"}, false},
		{"missing field", map[string]any{"type": "suspicious_login"}, false},
	}
	for _, tc := range cases {
		if got := MatchTrigger(tc.alert, pb.Trigger); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

// (b) approval parks, resume_at is the step id, status awaiting_approval.
func TestApprovalParks(t *testing.T) {
	pb := shippedPlaybook(t)
	e := newEngine(t, pb)
	alert := map[string]any{"type": "suspicious_login", "severity": "critical",
		"src_ip": "198.51.100.7", "user": "carol"}
	id := seededCase(t, e, alert)

	matched, err := e.Start(alert, id)
	if err != nil || !matched {
		t.Fatalf("start: matched=%v err=%v", matched, err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "awaiting_approval" {
		t.Fatalf("status = %q want awaiting_approval", c.Status)
	}
	pend, err := e.Store.ListPendingApprovals()
	if err != nil || len(pend) != 1 {
		t.Fatalf("pending approvals = %d err=%v", len(pend), err)
	}
	if pend[0].Action != "disable_user" {
		t.Errorf("action = %q want disable_user", pend[0].Action)
	}
	if pend[0].ResumeAt == nil || *pend[0].ResumeAt != "disable_user_step" {
		t.Errorf("resume_at = %v want disable_user_step", pend[0].ResumeAt)
	}
	// The parked step must not have run yet.
	if got := names(actionsOf(t, e, id)); !equalStrings(got, []string{"enrich_ip", "block_ip"}) {
		t.Errorf("actions before approval = %v", got)
	}
}

// (c) resume runs the post-approval steps and closes the case; the unchosen
// on_false branch (close_fp) must NOT run.
func TestResumeClosesAfterApproval(t *testing.T) {
	pb := shippedPlaybook(t)
	e := newEngine(t, pb)
	alert := map[string]any{"type": "suspicious_login", "severity": "critical",
		"src_ip": "198.51.100.7", "user": "carol"}
	id := seededCase(t, e, alert)

	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	pend, _ := e.Store.ListPendingApprovals()
	found, err := e.Decide(pend[0].ID, true)
	if err != nil || !found {
		t.Fatalf("decide: found=%v err=%v", found, err)
	}

	c, _ := e.Store.GetCase(id)
	if c.Status != "closed" {
		t.Fatalf("status = %q want closed", c.Status)
	}
	got := names(actionsOf(t, e, id))
	want := []string{"enrich_ip", "block_ip", "disable_user", "close_case"}
	if !equalStrings(got, want) {
		t.Fatalf("actions = %v want %v", got, want)
	}
	entries := actionsOf(t, e, id)
	if entries[len(entries)-1]["params"].(map[string]any)["reason"] != "Malicious IP blocked, user disabled" {
		t.Errorf("close reason = %v", entries[len(entries)-1]["params"])
	}
	if pend2, _ := e.Store.ListPendingApprovals(); len(pend2) != 0 {
		t.Errorf("pending approvals left = %d", len(pend2))
	}
}

// Benign alert takes the on_false branch: no approval, case closed.
func TestFalseBranchClosesWithoutApproval(t *testing.T) {
	pb := shippedPlaybook(t)
	e := newEngine(t, pb)
	alert := map[string]any{"type": "suspicious_login", "severity": "critical",
		"src_ip": "203.0.113.9", "user": "bob"}
	id := seededCase(t, e, alert)

	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "closed" {
		t.Fatalf("status = %q want closed", c.Status)
	}
	if got := names(actionsOf(t, e, id)); !equalStrings(got, []string{"enrich_ip", "close_case"}) {
		t.Errorf("actions = %v want [enrich_ip close_case]", got)
	}
	if pend, _ := e.Store.ListPendingApprovals(); len(pend) != 0 {
		t.Errorf("pending approvals = %d want 0", len(pend))
	}
}

// (d) a malicious condition string cannot execute code: it errors, and the step
// runs nothing at all.
func TestMaliciousConditionCannotExecute(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "pwned")
	rce := `__import__('os').system('touch ` + marker + `')`

	// Direct parser check: no payload is valid grammar.
	payloads := []string{
		rce,
		`{{user}} == "bob"`,
		`{{source}}.system("x")`,
		`os.system("x")`,
		`{{x}} > 1 && rm -rf /`,
		`(1)`,
	}
	for _, payload := range payloads {
		ctx := map[string]any{"user": rce, "source": "test", "x": 2}
		if _, err := Eval(payload, ctx); err == nil && payload != `{{user}} == "bob"` {
			t.Errorf("Eval(%q) accepted, want error", payload)
		}
	}

	// End to end: a playbook whose condition is the RCE payload must not run the
	// action steps behind it, and must not create the marker file.
	pb := &Playbook{
		Name:    "evil",
		Trigger: map[string]any{"type": "evil"},
		Steps: []Step{
			{ID: "gate", Condition: rce},
			{ID: "boom", Action: "block_ip", Params: map[string]any{"ip": "{{src_ip}}"}},
		},
	}
	e := newEngine(t, pb)
	alert := map[string]any{"type": "evil", "src_ip": "1.2.3.4"}
	id := seededCase(t, e, alert)
	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("condition executed code: marker %s exists", marker)
	}
	if got := names(actionsOf(t, e, id)); len(got) != 0 {
		t.Errorf("actions after malformed condition = %v want none", got)
	}
}

// (e) a failing action sets the case to "failed" and records the error.
func TestFailedActionSetsFailed(t *testing.T) {
	pb := &Playbook{
		Name:    "boom",
		Trigger: map[string]any{"type": "boom"},
		Steps: []Step{
			{ID: "f", Action: "boom"},
			{ID: "after", Action: "close_case", Params: map[string]any{"reason": "must not run"}},
		},
	}
	e := newEngine(t, pb)
	alert := map[string]any{"type": "boom"}
	id := seededCase(t, e, alert)
	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "failed" {
		t.Fatalf("status = %q want failed", c.Status)
	}
	entries := actionsOf(t, e, id)
	if len(entries) != 1 {
		t.Fatalf("actions = %v want only the failing step", entries)
	}
	if _, ok := entries[0]["result"].(map[string]any)["error"]; !ok {
		t.Errorf("result = %v want an error key", entries[0]["result"])
	}
}

// An action that reports failure in its result map ({"error": ...}, nil error)
// must fail the case too — the Python engine tests `"error" in result`. This is
// the shipped reachable path: src_ip null -> enrich_ip -> {"error": "no ip"}.
func TestResultErrorKeySetsFailed(t *testing.T) {
	pb := &Playbook{
		Name:    "soft",
		Trigger: map[string]any{"type": "soft"},
		Steps: []Step{
			{ID: "f", Action: "soft_fail"},
			{ID: "after", Action: "close_case", Params: map[string]any{"reason": "must not run"}},
		},
	}
	e := newEngine(t, pb)
	alert := map[string]any{"type": "soft"}
	id := seededCase(t, e, alert)
	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "failed" {
		t.Fatalf("status = %q want failed (never silently closed)", c.Status)
	}
	if got := names(actionsOf(t, e, id)); !equalStrings(got, []string{"soft_fail"}) {
		t.Fatalf("actions = %v want only the failing step", got)
	}
}

// Same defect on the approval path: an approved action returning
// {"error": ...} with a nil Go error fails the case and must not resume.
func TestDecideResultErrorKeySetsFailed(t *testing.T) {
	pb := &Playbook{
		Name:    "soft_gate",
		Trigger: map[string]any{"type": "soft_gate"},
		Steps: []Step{
			{ID: "g", Action: "soft_fail", RequiresApproval: true},
			{ID: "after", Action: "close_case", Params: map[string]any{"reason": "must not run"}},
		},
	}
	e := newEngine(t, pb)
	alert := map[string]any{"type": "soft_gate"}
	id := seededCase(t, e, alert)
	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	pend, _ := e.Store.ListPendingApprovals()
	if len(pend) != 1 {
		t.Fatalf("pending = %d want 1", len(pend))
	}
	if _, err := e.Decide(pend[0].ID, true); err != nil {
		t.Fatalf("decide: %v", err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "failed" {
		t.Fatalf("status = %q want failed", c.Status)
	}
	if got := names(actionsOf(t, e, id)); !equalStrings(got, []string{"soft_fail"}) {
		t.Fatalf("actions = %v want no resume after the failed gate", got)
	}
}

// A second approval gate later in the chain parks again instead of running.
func TestSecondGateParksAgain(t *testing.T) {
	pb := &Playbook{
		Name:    "double_gate",
		Trigger: map[string]any{"type": "double_gate"},
		Steps: []Step{
			{ID: "e", Action: "enrich_ip", Params: map[string]any{"ip": "{{src_ip}}"}},
			{ID: "g1", Action: "disable_user", Params: map[string]any{"user": "{{user}}"}, RequiresApproval: true},
			{ID: "g2", Action: "block_ip", Params: map[string]any{"ip": "{{src_ip}}"}, RequiresApproval: true},
			{ID: "n", Action: "close_case", Params: map[string]any{"reason": "done"}},
		},
	}
	e := newEngine(t, pb)
	alert := map[string]any{"type": "double_gate", "src_ip": "198.51.100.7", "user": "erin"}
	id := seededCase(t, e, alert)

	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	first, _ := e.Store.ListPendingApprovals()
	if len(first) != 1 {
		t.Fatalf("first gate pending = %d", len(first))
	}
	if _, err := e.Decide(first[0].ID, true); err != nil {
		t.Fatalf("decide first: %v", err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "awaiting_approval" {
		t.Fatalf("status after first approve = %q want awaiting_approval", c.Status)
	}
	second, _ := e.Store.ListPendingApprovals()
	if len(second) != 1 || second[0].Action != "block_ip" {
		t.Fatalf("second gate = %+v", second)
	}
	if _, err := e.Decide(second[0].ID, true); err != nil {
		t.Fatalf("decide second: %v", err)
	}
	c, _ = e.Store.GetCase(id)
	if c.Status != "closed" {
		t.Fatalf("status after second approve = %q want closed", c.Status)
	}
	if got := names(actionsOf(t, e, id)); !equalStrings(got, []string{"enrich_ip", "disable_user", "block_ip", "close_case"}) {
		t.Errorf("actions = %v", got)
	}
}

func TestRejectClosesWithoutResume(t *testing.T) {
	pb := shippedPlaybook(t)
	e := newEngine(t, pb)
	alert := map[string]any{"type": "suspicious_login", "severity": "critical",
		"src_ip": "198.51.100.7", "user": "dave"}
	id := seededCase(t, e, alert)
	if _, err := e.Start(alert, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	pend, _ := e.Store.ListPendingApprovals()
	if _, err := e.Decide(pend[0].ID, false); err != nil {
		t.Fatalf("decide: %v", err)
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "closed" {
		t.Fatalf("status = %q want closed", c.Status)
	}
	if got := names(actionsOf(t, e, id)); !equalStrings(got, []string{"enrich_ip", "block_ip", "disable_user"}) {
		t.Errorf("actions = %v", got)
	}
}

// No playbook match leaves the case untouched (status "new").
func TestNoMatchLeavesCaseNew(t *testing.T) {
	pb := shippedPlaybook(t)
	e := newEngine(t, pb)
	alert := map[string]any{"type": "port_scan", "severity": "low"}
	id := seededCase(t, e, alert)
	matched, err := e.Start(alert, id)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if matched {
		t.Fatal("matched a playbook, want none")
	}
	c, _ := e.Store.GetCase(id)
	if c.Status != "new" {
		t.Errorf("status = %q want new", c.Status)
	}
}

func TestConditionOperators(t *testing.T) {
	ctx := map[string]any{
		"user":  "bob",
		"score": int64(70),
		"ok":    true,
		"enrich_ip": map[string]any{
			"malicious": true,
		},
	}
	cases := []struct {
		cond string
		want bool
	}{
		{`{{user}} == "bob"`, true},
		{`{{user}} != "bob"`, false},
		{`{{user}} == 'alice'`, false},
		{`{{score}} >= 50`, true},
		{`{{score}} > 70`, false},
		{`{{score}} <= 70`, true},
		{`{{score}} < 70`, false},
		{`{{enrich_ip.malicious}} == true`, true},
		{`{{ok}} == True`, true},
		{`{{user}} == "bob" && {{score}} >= 50`, true},
		{`{{user}} == "bob" && {{score}} < 50`, false},
		{`{{user}} == "alice" || {{score}} >= 50`, true},
		{`{{missing}} == "x"`, false},
		{`{{user}}`, false}, // non-boolean, must be an error path
	}
	for _, tc := range cases {
		got, err := Eval(tc.cond, ctx)
		if tc.cond == `{{user}}` {
			if err == nil {
				t.Errorf("%q: want error for non-boolean result", tc.cond)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.cond, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%q = %v want %v", tc.cond, got, tc.want)
		}
	}
}

func TestYAMLParserSubset(t *testing.T) {
	src := `
name: demo
trigger:
  type: x
  severity: [high, critical]
steps:
  - id: a
    action: close_case
    params:
      reason: "quoted: with colon"
    require_approval: true
`
	doc, err := ParseYAML(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pb, err := decodePlaybook(doc.(map[string]any))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if pb.Name != "demo" {
		t.Errorf("name = %q", pb.Name)
	}
	if len(pb.Steps) != 1 || !pb.Steps[0].RequiresApproval {
		t.Fatalf("steps = %+v", pb.Steps)
	}
	if pb.Steps[0].Params["reason"] != "quoted: with colon" {
		t.Errorf("params = %+v", pb.Steps[0].Params)
	}
	sev, ok := pb.Trigger["severity"].([]any)
	if !ok || len(sev) != 2 {
		t.Errorf("severity = %#v", pb.Trigger["severity"])
	}
}

// TestActionsTakenKeyOrder pins the actions_taken entry shape and key order to
// what the Python engine wrote ({"action","params","result"}, plus "approved"
// on a decision). Re-marshalling stored entries through map[string]any used to
// sort them and break byte parity on the case object.
func TestActionsTakenKeyOrder(t *testing.T) {
	e := newEngine(t, shippedPlaybook(t))
	id := seededCase(t, e, map[string]any{"source": "edr", "severity": "critical",
		"type": "suspicious_login", "src_ip": "198.51.100.7", "user": "bob"})
	if _, err := e.Start(map[string]any{"source": "edr", "severity": "critical",
		"type": "suspicious_login", "src_ip": "198.51.100.7", "user": "bob"}, id); err != nil {
		t.Fatalf("start: %v", err)
	}
	aps, err := e.Store.ListPendingApprovals()
	if err != nil || len(aps) != 1 {
		t.Fatalf("pending approvals: %v %+v", err, aps)
	}
	if _, err := e.Decide(aps[0].ID, true); err != nil {
		t.Fatalf("decide: %v", err)
	}
	c, err := e.Store.GetCase(id)
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	got := string(c.ActionsTaken)
	// Result maps come from action stubs and stay sorted; only the entry keys
	// and their order are what the Python engine's shape pins down.
	for _, want := range []string{
		`[{"action":"enrich_ip","params":{"ip":"198.51.100.7"},"result":{`,
		`{"action":"disable_user","params":{"user":"bob"},"result":{`,
		`,"approved":true}`,
		`{"action":"close_case","params":{"reason":`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in actions_taken:\n got %s", want, got)
		}
	}
}

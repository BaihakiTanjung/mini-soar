// Package playbook is the Go port of app/playbook_engine.py: load the YAML
// playbooks, match a normalised alert against a playbook trigger, and walk the
// step list — parking on steps that require human approval and resuming after
// them. The condition language is a tiny hand-written parser (condition.go), not
// an evaluator: the Python engine's eval() was an RCE (t_83b68eb6).
package playbook

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BaihakiTanjung/mini-soar/internal/actions"
	"github.com/BaihakiTanjung/mini-soar/internal/store"
)

// Playbook is one loaded playbook file.
type Playbook struct {
	Name    string         `json:"name"`
	Trigger map[string]any `json:"trigger"`
	Steps   []Step         `json:"steps"`
	File    string         `json:"-"`
}

// Step is one playbook step. RequiresApproval accepts both spellings
// (`require_approval` in the shipped Python YAML, `requires_approval` in the
// port spec) so existing documents keep working untouched.
type Step struct {
	ID               string
	Action           string
	Condition        string
	Params           map[string]any
	RequiresApproval bool
	OnTrue           string
	OnFalse          string
}

// Engine executes playbooks against the store.
type Engine struct {
	Store     *store.Store
	Actions   map[string]actions.Action
	Playbooks []*Playbook
}

// LoadDir reads every *.yaml in dir, sorted by filename so matching order is
// deterministic (Python's glob order).
func (e *Engine) LoadDir(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		doc, err := ParseYAML(string(raw))
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		m, ok := doc.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: playbook is not a mapping", f)
		}
		pb, err := decodePlaybook(m)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		pb.File = f
		e.Playbooks = append(e.Playbooks, pb)
	}
	return nil
}

func decodePlaybook(m map[string]any) (*Playbook, error) {
	pb := &Playbook{Name: asString(m["name"])}
	if tr, ok := m["trigger"].(map[string]any); ok {
		pb.Trigger = tr
	}
	steps, ok := m["steps"].([]any)
	if !ok {
		return nil, fmt.Errorf("playbook has no steps list")
	}
	for _, raw := range steps {
		sm, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("step is not a mapping")
		}
		params, _ := sm["params"].(map[string]any)
		pb.Steps = append(pb.Steps, Step{
			ID:               asString(sm["id"]),
			Action:           asString(sm["action"]),
			Condition:        asString(sm["condition"]),
			Params:           params,
			RequiresApproval: asBool(sm["requires_approval"]) || asBool(sm["require_approval"]),
			OnTrue:           asString(sm["on_true"]),
			OnFalse:          asString(sm["on_false"]),
		})
	}
	return pb, nil
}

// MatchTrigger reports whether every key in trigger equals the alert field.
// A trigger value may be a list, in which case the alert field must be one of
// them — that is how the shipped playbook expresses severity: [high, critical].
func MatchTrigger(alert, trigger map[string]any) bool {
	for key, want := range trigger {
		got := alert[key]
		if list, ok := want.([]any); ok {
			matched := false
			for _, item := range list {
				if equal(got, item) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
			continue
		}
		if !equal(got, want) {
			return false
		}
	}
	return true
}

// Find returns the first playbook whose trigger matches.
func (e *Engine) Find(alert map[string]any) *Playbook {
	for _, pb := range e.Playbooks {
		if MatchTrigger(alert, pb.Trigger) {
			return pb
		}
	}
	return nil
}

// Start runs the matching playbook from the top. The returned bool is false when
// no playbook matched (the case stays "new", like the Python handler).
func (e *Engine) Start(alert map[string]any, caseID string) (bool, error) {
	pb := e.Find(alert)
	if pb == nil {
		return false, nil
	}
	return true, e.Execute(pb, alert, caseID, 0)
}

// Resume continues the playbook after the step whose id is resumeAt. It resumes
// inside the FULL step list, never a slice, so branch labels still resolve
// (t_ea10d21d: slicing dropped every branch after the gate).
func (e *Engine) Resume(alert map[string]any, caseID, resumeAt string) (bool, error) {
	pb := e.Find(alert)
	if pb == nil {
		return false, nil
	}
	start := len(pb.Steps)
	for i, s := range pb.Steps {
		if s.ID == resumeAt {
			start = i + 1
			break
		}
	}
	return true, e.Execute(pb, alert, caseID, start)
}

// Decide records a human decision on a parked step and, on approval, resumes the
// playbook after it. Mirrors app/main.py::decide. Returns found=false when the
// approval no longer exists or is not pending (handler maps to 400/404).
//
// The approved action is NOT re-run here: it was parked before execution, so the
// decision is what runs it. On rejection the case closes with an approved:false
// entry; nothing is executed.
func (e *Engine) Decide(approvalID int64, approve bool) (found bool, err error) {
	ap, err := e.Store.GetApproval(approvalID)
	if err != nil {
		return false, nil
	}
	ok, err := e.Store.DecideApproval(approvalID, approve)
	if err != nil || !ok {
		return false, err
	}
	c, err := e.Store.GetCase(ap.CaseID)
	if err != nil {
		return true, err
	}
	entries := decodeActions(c.ActionsTaken)
	params := map[string]any{}
	if len(ap.Params) > 0 {
		_ = json.Unmarshal(ap.Params, &params)
	}

	entry := actionEntry{Action: ap.Action, Params: params, Approved: &approve}
	failed := false
	if approve {
		result, resultErr := e.exec(ap.Action, params)
		entry.Result = result
		failed = resultErr != nil || errored(result)
	}
	entries = append(entries, mustRaw(entry))
	if err := e.persist(ap.CaseID, entries); err != nil {
		return true, err
	}
	// A failed action is "failed", never silently "closed". On success the
	// resume path owns the final status (Execute closes the case).
	if failed {
		return true, e.Store.UpdateCaseStatus(ap.CaseID, "failed")
	}
	if !approve {
		return true, e.Store.UpdateCaseStatus(ap.CaseID, "closed")
	}

	var alert map[string]any
	if len(c.AlertJSON) > 0 {
		_ = json.Unmarshal(c.AlertJSON, &alert)
	}
	resumeAt := ""
	if ap.ResumeAt != nil {
		resumeAt = *ap.ResumeAt
	}
	resumed, err := e.Resume(alert, ap.CaseID, resumeAt)
	if err != nil {
		return true, err
	}
	if !resumed {
		// No playbook to resume: don't strand the case.
		return true, e.Store.UpdateCaseStatus(ap.CaseID, "closed")
	}
	return true, nil
}

// Execute walks steps from start index. Steps are appended to case.actions_taken
// as {action, params, result}; a result carrying "error" sets status "failed".
func (e *Engine) Execute(pb *Playbook, alert map[string]any, caseID string, start int) error {
	c, err := e.Store.GetCase(caseID)
	if err != nil {
		return err
	}
	entries := decodeActions(c.ActionsTaken)

	ctx := map[string]any{"case_id": caseID}
	for k, v := range alert {
		ctx[k] = v
	}

	labels := make(map[string]int, len(pb.Steps))
	targets := make(map[string]bool)
	for i, s := range pb.Steps {
		labels[s.ID] = i
		for _, label := range []string{s.OnTrue, s.OnFalse} {
			if label != "" {
				targets[label] = true
			}
		}
	}

	if err := e.Store.UpdateCaseStatus(caseID, "running"); err != nil {
		return err
	}

	allowed := start
	for i := start; i < len(pb.Steps); {
		step := pb.Steps[i]
		// A branch label is only executed when we jumped to it. Walking past it
		// on the way down the list must not run the unchosen branch.
		if targets[step.ID] && i != allowed {
			i++
			continue
		}
		jumped := false
		parked, failed, err := e.runStep(step, ctx, caseID, &entries)
		if err != nil {
			return err
		}
		if err := e.persist(caseID, entries); err != nil {
			return err
		}
		if failed {
			return e.Store.UpdateCaseStatus(caseID, "failed")
		}
		if parked {
			return e.Store.UpdateCaseStatus(caseID, "awaiting_approval")
		}
		if next, ok := ctx["_next_label"]; ok {
			delete(ctx, "_next_label")
			if idx, ok := labels[asString(next)]; ok && asString(next) != "" {
				i, allowed, jumped = idx, idx, true
			}
		}
		if !jumped {
			i++
		}
	}
	return e.Store.UpdateCaseStatus(caseID, "closed")
}

// runStep executes one step. parked=true means an approval row was inserted;
// failed=true means the action returned an error.
func (e *Engine) runStep(step Step, ctx map[string]any, caseID string, entries *[]json.RawMessage) (parked, failed bool, err error) {
	if step.Condition != "" {
		ok, cerr := Eval(step.Condition, ctx)
		if cerr != nil {
			// Fail closed: a condition we cannot parse means the branch is
			// indeterminate, so the step and the rest of the playbook do not run
			// (the Python engine's eval RCE was t_83b68eb6).
			log.Printf("playbook: step %q condition %q: %v", step.ID, step.Condition, cerr)
			return false, true, nil
		}
		label := step.OnFalse
		if ok {
			label = step.OnTrue
		}
		if label != "" {
			ctx["_next_label"] = label
		}
		return false, false, nil
	}
	if step.Action == "" {
		return false, false, nil
	}

	params, ok := render(step.Params, ctx).(map[string]any)
	if !ok {
		params = map[string]any{}
	}

	if step.RequiresApproval {
		raw, err := json.Marshal(params)
		if err != nil {
			return false, false, err
		}
		resumeAt := step.ID
		if _, err := e.Store.InsertApproval(store.Approval{
			CaseID:   caseID,
			Action:   step.Action,
			Params:   raw,
			Status:   "pending",
			ResumeAt: &resumeAt,
		}); err != nil {
			return false, false, err
		}
		return true, false, nil
	}

	result, resultErr := e.exec(step.Action, params)
	ctx[step.ID] = result
	*entries = append(*entries, mustRaw(actionEntry{Action: step.Action, Params: params, Result: result}))
	if resultErr != nil || errored(result) {
		return false, true, nil
	}
	return false, false, nil
}

// errored reports whether an action result carries an "error" key. The Python
// engine tests `"error" in result` (app/playbook_engine.py:89), so an action that
// signals failure in the map while returning a nil Go error — enrich_ip with no
// src_ip does exactly that — must still fail the step.
func errored(r map[string]any) bool {
	_, ok := r["error"]
	return ok
}

// exec runs an action. An unknown action is an error result, not a panic.
func (e *Engine) exec(name string, params map[string]any) (map[string]any, error) {
	fn, ok := e.Actions[name]
	if !ok {
		return map[string]any{"error": "unknown action " + name}, fmt.Errorf("unknown action %s", name)
	}
	res, err := fn(params)
	if err != nil {
		return map[string]any{"error": err.Error()}, err
	}
	return res, nil
}

func (e *Engine) persist(caseID string, entries []json.RawMessage) error {
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	// json.Marshal of a nil slice writes "null"; Python wrote "[]".
	if entries == nil {
		raw = []byte("[]")
	}
	return e.Store.SetActionsTaken(caseID, raw)
}

// decodeActions keeps each entry as its stored bytes: re-marshalling through
// map[string]any would sort keys and break byte parity with the rows the Python
// engine wrote.
func decodeActions(raw json.RawMessage) []json.RawMessage {
	var out []json.RawMessage
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// actionEntry is one actions_taken element, in the field order the Python engine
// emitted (result only on approval, approved only on a decision).
type actionEntry struct {
	Action   string         `json:"action"`
	Params   map[string]any `json:"params"`
	Result   map[string]any `json:"result,omitempty"`
	Approved *bool          `json:"approved,omitempty"`
}

func mustRaw(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("null")
	}
	return raw
}

// render substitutes {{path}} references from ctx, recursively through maps and
// lists (app/playbook_engine.py::render). A missing path renders as "".
func render(v any, ctx map[string]any) any {
	switch t := v.(type) {
	case string:
		return renderString(t, ctx)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = render(val, ctx)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = render(val, ctx)
		}
		return out
	}
	return v
}

func renderString(s string, ctx map[string]any) string {
	if !strings.Contains(s, "{{") {
		return s
	}
	var b strings.Builder
	for {
		open := strings.Index(s, "{{")
		if open < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := strings.Index(s[open+2:], "}}")
		if end < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:open])
		if ref := resolve(ctx, strings.TrimSpace(s[open+2:open+2+end])); ref != nil {
			b.WriteString(fmt.Sprint(ref))
		}
		s = s[open+2+end+2:]
	}
}

func asString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

func asBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

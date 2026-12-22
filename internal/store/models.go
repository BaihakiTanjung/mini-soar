package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Case mirrors app/models.py::Case (table "cases"). JSON tags match the fields
// FastAPI's CaseOut returned, so the HTTP layer can marshal these directly.
type Case struct {
	ID           string          `json:"id"`
	Source       string          `json:"source"`
	Severity     string          `json:"severity"`
	Type         string          `json:"type"`
	SrcIP        *string         `json:"src_ip"`
	User         *string         `json:"user"`
	Status       string          `json:"status"`
	AlertJSON    json.RawMessage `json:"alert_json"`
	Enrichment   json.RawMessage `json:"enrichment"`
	ActionsTaken json.RawMessage `json:"actions_taken"`
	CreatedAt    *time.Time      `json:"created_at"`
	UpdatedAt    *time.Time      `json:"updated_at"`
}

// Approval mirrors app/models.py::Approval (table "approvals").
type Approval struct {
	ID        int64           `json:"id"`
	CaseID    string          `json:"case_id"`
	Action    string          `json:"action"`
	Params    json.RawMessage `json:"params"`
	Status    string          `json:"status"`
	ResumeAt  *string         `json:"resume_at"`
	CreatedAt *time.Time      `json:"created_at"`
}

const caseCols = `id, source, severity, type, src_ip, user, status,
	alert_json, enrichment, actions_taken, created_at, updated_at`

// scanCase reads one case row. Created_at/updated_at are scanned as `any`
// because the modernc driver may hand back either text or time.Time depending
// on the declared column type — both are accepted.
func scanCase(sc interface{ Scan(...any) error }) (Case, error) {
	var c Case
	var srcIP, user sql.NullString
	var alert, enr, acts sql.NullString
	var created, updated any
	err := sc.Scan(&c.ID, &c.Source, &c.Severity, &c.Type, &srcIP, &user, &c.Status,
		&alert, &enr, &acts, &created, &updated)
	if err != nil {
		return c, err
	}
	if srcIP.Valid {
		c.SrcIP = &srcIP.String
	}
	if user.Valid {
		c.User = &user.String
	}
	c.AlertJSON = rawOr(alert, "null")
	c.Enrichment = rawOr(enr, "{}")
	c.ActionsTaken = rawOr(acts, "[]")
	c.CreatedAt = toTime(created)
	c.UpdatedAt = toTime(updated)
	return c, nil
}

func rawOr(v sql.NullString, def string) json.RawMessage {
	if !v.Valid || v.String == "" {
		return json.RawMessage(def)
	}
	return json.RawMessage(v.String)
}

// toTime accepts what sqlite gives us for a DATETIME column and normalizes it.
func toTime(v any) *time.Time {
	switch t := v.(type) {
	case nil:
		return nil
	case time.Time:
		return &t
	case string:
		if t == "" {
			return nil
		}
		for _, layout := range []string{
			"2006-01-02 15:04:05.999999",
			"2006-01-02 15:04:05",
			time.RFC3339Nano,
		} {
			if p, err := time.Parse(layout, t); err == nil {
				return &p
			}
		}
	case []byte:
		return toTime(string(t))
	}
	return nil
}

// InsertCase writes a new case. status defaults to "new" at the call site.
func (s *Store) InsertCase(c Case) error {
	_, err := s.db.Exec(`INSERT INTO cases (id, source, severity, type, src_ip, user,
		status, alert_json, enrichment, actions_taken) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Source, c.Severity, c.Type, c.SrcIP, c.User, c.Status,
		string(c.AlertJSON), string(c.Enrichment), string(c.ActionsTaken))
	return err
}

// GetCase returns sql.ErrNoRows when the id is unknown (handler maps to 404).
func (s *Store) GetCase(id string) (Case, error) {
	return scanCase(s.db.QueryRow(`SELECT `+caseCols+` FROM cases WHERE id = ?`, id))
}

// ListCases returns newest first, matching order_by(Case.created_at.desc()).
func (s *Store) ListCases() ([]Case, error) {
	rows, err := s.db.Query(`SELECT ` + caseCols + ` FROM cases ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Case
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateCaseStatus sets status and bumps updated_at (SQLAlchemy onupdate=now()).
func (s *Store) UpdateCaseStatus(id, status string) error {
	_, err := s.db.Exec(`UPDATE cases SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, status, id)
	return err
}

// SetActionsTaken persists the action log as JSON.
func (s *Store) SetActionsTaken(id string, actions json.RawMessage) error {
	_, err := s.db.Exec(`UPDATE cases SET actions_taken = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, string(actions), id)
	return err
}

const approvalCols = `id, case_id, action, params, status, resume_at, created_at`

func scanApproval(sc interface{ Scan(...any) error }) (Approval, error) {
	var a Approval
	var caseID, action, params, status, resumeAt sql.NullString
	var created any
	err := sc.Scan(&a.ID, &caseID, &action, &params, &status, &resumeAt, &created)
	if err != nil {
		return a, err
	}
	a.CaseID = caseID.String
	a.Action = action.String
	a.Params = rawOr(params, "{}")
	a.Status = status.String
	if resumeAt.Valid {
		a.ResumeAt = &resumeAt.String
	}
	a.CreatedAt = toTime(created)
	return a, nil
}

func (s *Store) GetApproval(id int64) (Approval, error) {
	return scanApproval(s.db.QueryRow(`SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
}

// ListPendingApprovals mirrors GET /approvals (status == "pending").
func (s *Store) ListPendingApprovals() ([]Approval, error) {
	rows, err := s.db.Query(`SELECT ` + approvalCols + ` FROM approvals WHERE status = 'pending'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// InsertApproval parks a step awaiting a human decision; returns the new id.
func (s *Store) InsertApproval(a Approval) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO approvals (case_id, action, params, status, resume_at)
		VALUES (?,?,?,?,?)`, a.CaseID, a.Action, string(a.Params), a.Status, a.ResumeAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DecideApproval flips pending -> approved|rejected atomically. Returns false
// when the row is no longer pending (handler maps to 400 "already decided").
func (s *Store) DecideApproval(id int64, approve bool) (bool, error) {
	status := "rejected"
	if approve {
		status = "approved"
	}
	res, err := s.db.Exec(`UPDATE approvals SET status = ? WHERE id = ? AND status = 'pending'`, status, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected: %w", err)
	}
	return n == 1, nil
}

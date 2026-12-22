package store

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// sqlalchemyDDL is the exact SQL SQLAlchemy emitted for app/models.py, captured
// from the live Python-created database. The Go schema must be able to coexist
// with it: opening a db created this way must not error and old rows must load.
const sqlalchemyDDL = `
CREATE TABLE cases (
	id VARCHAR NOT NULL,
	source VARCHAR,
	severity VARCHAR,
	type VARCHAR,
	src_ip VARCHAR,
	user VARCHAR,
	status VARCHAR,
	alert_json JSON,
	enrichment JSON,
	actions_taken JSON,
	created_at DATETIME DEFAULT (CURRENT_TIMESTAMP),
	updated_at DATETIME,
	PRIMARY KEY (id)
);
CREATE INDEX ix_cases_type ON cases (type);
CREATE INDEX ix_cases_source ON cases (source);
CREATE TABLE approvals (
	id INTEGER NOT NULL,
	case_id VARCHAR,
	action VARCHAR,
	params JSON,
	status VARCHAR,
	resume_at VARCHAR,
	created_at DATETIME DEFAULT (CURRENT_TIMESTAMP),
	PRIMARY KEY (id),
	FOREIGN KEY(case_id) REFERENCES cases (id)
);
CREATE INDEX ix_approvals_case_id ON approvals (case_id);
`

func TestSchemaCompatibleWithExistingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "soar.db")

	// 1. Build a database exactly the way the Python service left it.
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(sqlalchemyDDL); err != nil {
		t.Fatal(err)
	}
	_, err = old.Exec(`INSERT INTO cases (id, source, severity, type, src_ip, user,
		status, alert_json, enrichment, actions_taken, created_at, updated_at)
		VALUES ('old-id','test','critical','suspicious_login','203.0.113.44','frank',
		'failed','{"type":"suspicious_login"}','{}','[{"action":"enrich_ip"}]',
		'2026-12-22 12:40:33','2026-12-22 12:40:33')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = old.Exec(`INSERT INTO approvals (case_id, action, params, status, resume_at, created_at)
		VALUES ('old-id','block_ip','{"ip":"203.0.113.44"}','pending','block','2026-12-22 12:40:34')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Opening it with the Go store must not break the old schema or rows.
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open on existing db: %v", err)
	}
	defer st.Close()

	c, err := st.GetCase("old-id")
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	if c.Status != "failed" || c.SrcIP == nil || *c.SrcIP != "203.0.113.44" {
		t.Fatalf("old row not loaded intact: %+v", c)
	}
	if c.CreatedAt == nil || c.CreatedAt.UTC().Format("2006-01-02 15:04:05") != "2026-12-22 12:40:33" {
		t.Fatalf("created_at not parsed: %+v", c.CreatedAt)
	}
	if string(c.ActionsTaken) != `[{"action":"enrich_ip"}]` {
		t.Fatalf("actions_taken lost: %s", c.ActionsTaken)
	}

	aps, err := st.ListPendingApprovals()
	if err != nil || len(aps) != 1 {
		t.Fatalf("approvals: %v %v", aps, err)
	}
	if aps[0].ResumeAt == nil || *aps[0].ResumeAt != "block" {
		t.Fatalf("resume_at lost: %+v", aps[0])
	}

	// 3. New rows can be written alongside the old ones.
	nc := Case{ID: "new-id", Source: "test", Severity: "low", Type: "port_scan",
		Status: "new", AlertJSON: json.RawMessage(`{}`),
		Enrichment: json.RawMessage(`{}`), ActionsTaken: json.RawMessage(`[]`)}
	if err := st.InsertCase(nc); err != nil {
		t.Fatalf("InsertCase: %v", err)
	}
	got, err := st.GetCase("new-id")
	if err != nil || got.Status != "new" {
		t.Fatalf("new row: %+v %v", got, err)
	}
	if got.CreatedAt == nil {
		t.Fatalf("created_at default not applied")
	}
}

// TestLiveDBCopy is skipped unless SOAR_COMPAT_DB points at a copy of a real
// /data/soar.db. CI has no PVC; the operator runs it before cutover.
func TestLiveDBCopy(t *testing.T) {
	src := os.Getenv("SOAR_COMPAT_DB")
	if src == "" {
		t.Skip("SOAR_COMPAT_DB unset")
	}
	path := filepath.Join(t.TempDir(), "soar.db")
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open live copy: %v", err)
	}
	defer st.Close()
	cases, err := st.ListCases()
	if err != nil {
		t.Fatalf("ListCases: %v", err)
	}
	t.Logf("loaded %d cases from %s", len(cases), src)
}

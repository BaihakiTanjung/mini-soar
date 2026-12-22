// Package store is the SQLite persistence layer. Column names and types are
// byte-for-byte those SQLAlchemy emitted for app/models.py, because the live
// PVC /data/soar.db was created by the Python service and must keep loading.
package store

import (
	"database/sql"

	_ "modernc.org/sqlite" // pure-Go driver; build with CGO_ENABLED=0
)

// schema is idempotent (CREATE TABLE IF NOT EXISTS). SQLAlchemy's original DDL
// had no IF NOT EXISTS clauses, but the resulting shape is identical — column
// names/types, the two cases indexes, ix_approvals_case_id and the
// DEFAULT (CURRENT_TIMESTAMP) on created_at.
const schema = `
CREATE TABLE IF NOT EXISTS cases (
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
CREATE INDEX IF NOT EXISTS ix_cases_source ON cases (source);
CREATE INDEX IF NOT EXISTS ix_cases_type ON cases (type);
CREATE TABLE IF NOT EXISTS approvals (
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
CREATE INDEX IF NOT EXISTS ix_approvals_case_id ON approvals (case_id);
`

// Store wraps the sqlite handle.
type Store struct{ db *sql.DB }

// Open opens the sqlite file and applies the schema. Safe on an existing
// Python-created database (IF NOT EXISTS everywhere).
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for callers that need custom queries (playbook engine).
func (s *Store) DB() *sql.DB { return s.db }

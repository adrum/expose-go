package inspector

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the SQLite-backed log buffer. It uses the same modernc.org/sqlite
// driver as internal/sqlstore so the whole binary still cross-compiles
// without CGO. The schema is intentionally narrow — every column maps
// directly to an Entry field.
type Store struct {
	db *sql.DB
}

// Open creates (or opens) a Store at path. Use ":memory:" for an ephemeral
// in-process buffer (useful in tests); production callers typically pass
// a temp-file path so a debugging session can survive a quick restart.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("inspector: empty store path")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("inspector: open %q: %w", path, err)
	}
	_, _ = db.Exec("PRAGMA journal_mode=WAL")
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func migrate(db *sql.DB) error {
	const schema = `
	CREATE TABLE IF NOT EXISTS request_logs (
		id                  INTEGER PRIMARY KEY AUTOINCREMENT,
		request_id          TEXT    NOT NULL,
		subdomain           TEXT    NOT NULL DEFAULT '',
		method              TEXT    NOT NULL DEFAULT '',
		uri                 TEXT    NOT NULL DEFAULT '',
		host                TEXT    NOT NULL DEFAULT '',
		started_at_unix_ms  INTEGER NOT NULL,
		duration_ms         INTEGER NOT NULL DEFAULT 0,
		raw_request         BLOB,
		status_code         INTEGER NOT NULL DEFAULT 0,
		raw_response        BLOB,
		truncated           INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_request_logs_started_at
		ON request_logs(started_at_unix_ms DESC);`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("inspector: migrate: %w", err)
	}
	return nil
}

// Insert writes one Entry and prunes the oldest entries past MaxEntries.
// The id of the new row is set on a fresh column independent of the
// caller-supplied RequestID, which is allowed to repeat (e.g. across
// reconnects).
func (s *Store) Insert(ctx context.Context, e Entry) (int64, error) {
	startedMs := e.StartedAt.UnixMilli()
	if e.StartedAt.IsZero() {
		startedMs = time.Now().UnixMilli()
	}
	truncated := 0
	if e.Truncated {
		truncated = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO request_logs (
			request_id, subdomain, method, uri, host,
			started_at_unix_ms, duration_ms,
			raw_request, status_code, raw_response, truncated
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.RequestID, e.Subdomain, e.Method, e.URI, e.Host,
		startedMs, e.Duration.Milliseconds(),
		e.Request, e.StatusCode, e.Response, truncated,
	)
	if err != nil {
		return 0, fmt.Errorf("inspector: insert: %w", err)
	}
	id, _ := res.LastInsertId()

	// Prune oldest beyond the ring-buffer cap.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM request_logs WHERE id NOT IN (
			SELECT id FROM request_logs ORDER BY id DESC LIMIT ?
		)`, MaxEntries); err != nil {
		return 0, fmt.Errorf("inspector: prune: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// List returns the most recent entries first, up to limit (0 = MaxEntries).
// Entries returned by List do not include Request/Response bytes so the
// listing endpoint stays small even when bodies are large — use Get(id) to
// fetch one entry with full bytes.
func (s *Store) List(ctx context.Context, limit int) ([]ListEntry, error) {
	if limit <= 0 || limit > MaxEntries {
		limit = MaxEntries
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, request_id, subdomain, method, uri, host,
		        started_at_unix_ms, duration_ms, status_code, truncated
		   FROM request_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListEntry
	for rows.Next() {
		var le ListEntry
		var started, duration int64
		var truncated int
		if err := rows.Scan(&le.ID, &le.RequestID, &le.Subdomain, &le.Method, &le.URI, &le.Host,
			&started, &duration, &le.StatusCode, &truncated); err != nil {
			return nil, err
		}
		le.StartedAt = time.UnixMilli(started)
		le.Duration = time.Duration(duration) * time.Millisecond
		le.Truncated = truncated != 0
		out = append(out, le)
	}
	return out, rows.Err()
}

// Get returns one full entry (including bodies) by row id, or sql.ErrNoRows.
func (s *Store) Get(ctx context.Context, id int64) (FullEntry, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, request_id, subdomain, method, uri, host,
		        started_at_unix_ms, duration_ms,
		        raw_request, status_code, raw_response, truncated
		   FROM request_logs WHERE id = ?`, id)
	var fe FullEntry
	var started, duration int64
	var truncated int
	if err := row.Scan(&fe.ID, &fe.RequestID, &fe.Subdomain, &fe.Method, &fe.URI, &fe.Host,
		&started, &duration, &fe.Request, &fe.StatusCode, &fe.Response, &truncated); err != nil {
		return FullEntry{}, err
	}
	fe.StartedAt = time.UnixMilli(started)
	fe.Duration = time.Duration(duration) * time.Millisecond
	fe.Truncated = truncated != 0
	return fe, nil
}

// Clear deletes all entries.
func (s *Store) Clear(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM request_logs`)
	return err
}

// Search filters entries by the request's criteria. Empty SearchRequest
// returns the most recent entries (same as List).
func (s *Store) Search(ctx context.Context, req SearchRequest) ([]ListEntry, error) {
	limit := req.Limit
	if limit <= 0 || limit > MaxEntries {
		limit = MaxEntries
	}

	query := `SELECT id, request_id, subdomain, method, uri, host,
	                 started_at_unix_ms, duration_ms, status_code, truncated
	            FROM request_logs WHERE 1=1`
	var args []any
	if req.Method != "" {
		query += ` AND method = ?`
		args = append(args, req.Method)
	}
	if req.URIContains != "" {
		query += ` AND uri LIKE ?`
		args = append(args, "%"+req.URIContains+"%")
	}
	if req.StatusMin > 0 {
		query += ` AND status_code >= ?`
		args = append(args, req.StatusMin)
	}
	if req.StatusMax > 0 {
		query += ` AND status_code <= ?`
		args = append(args, req.StatusMax)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListEntry
	for rows.Next() {
		var le ListEntry
		var started, duration int64
		var truncated int
		if err := rows.Scan(&le.ID, &le.RequestID, &le.Subdomain, &le.Method, &le.URI, &le.Host,
			&started, &duration, &le.StatusCode, &truncated); err != nil {
			return nil, err
		}
		le.StartedAt = time.UnixMilli(started)
		le.Duration = time.Duration(duration) * time.Millisecond
		le.Truncated = truncated != 0
		out = append(out, le)
	}
	return out, rows.Err()
}

// ListEntry is the row shape returned by List — same fields as Entry but
// with the row id and without the body bytes.
type ListEntry struct {
	ID         int64         `json:"id"`
	RequestID  string        `json:"request_id"`
	Subdomain  string        `json:"subdomain"`
	Method     string        `json:"method"`
	URI        string        `json:"uri"`
	Host       string        `json:"host"`
	StartedAt  time.Time     `json:"started_at"`
	Duration   time.Duration `json:"duration"`
	StatusCode int           `json:"status_code"`
	Truncated  bool          `json:"truncated,omitempty"`
}

// FullEntry is ListEntry plus the captured wire bytes.
type FullEntry struct {
	ListEntry
	Request  []byte `json:"request,omitempty"`
	Response []byte `json:"response,omitempty"`
}

package threatreview

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"veraxcore/internal/threatrun"
)

// Store holds the P6 queue and its results in a dedicated SQLite database.
type Store struct {
	db             *sql.DB
	sourceDatabase string
	claims         sync.RWMutex
}

// OpenStoreForSource validates a read-only P5 source and limits submissions and
// worker claims to that source. Status and Cancel still use the shared history.
func OpenStoreForSource(ctx context.Context, path, sourceDatabase string) (*Store, error) {
	source, err := threatrun.OpenReadOnlyStore(ctx, sourceDatabase)
	if err != nil {
		return nil, err
	}
	if err := source.Close(); err != nil {
		return nil, err
	}
	sourceDatabase, err = filepath.Abs(sourceDatabase)
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		return nil, err
	}
	store.sourceDatabase = sourceDatabase
	return store, nil
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	path, err := reviewDatabasePath(path)
	if err != nil {
		return nil, err
	}

	// Inspect existing files read-only before allowing any writable connection.
	// This also rejects an alias of the P5 database as the queue database.
	mode := "rwc"
	switch _, err := os.Stat(path); {
	case err == nil:
		initialized, err := inspectExisting(ctx, path)
		if err != nil {
			return nil, fmt.Errorf("open P6 review database: %w", err)
		}
		if initialized {
			mode = "rw"
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, fmt.Errorf("create P6 review database directory: %w", err)
		}
	default:
		return nil, fmt.Errorf("open P6 review database: %w", err)
	}
	db, err := openSQLite(path, mode)
	if err != nil {
		return nil, err
	}
	if mode == "rwc" {
		if err := initialize(ctx, db); err != nil {
			db.Close()
			return nil, fmt.Errorf("initialize P6 review database: %w", err)
		}
	}
	return &Store{db: db}, nil
}

// OpenReadOnlyStore opens an existing P6 database for history and status reads.
func OpenReadOnlyStore(ctx context.Context, path string) (*Store, error) {
	path, err := reviewDatabasePath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("P6 review database does not exist: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("open P6 review database: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("P6 review database must be a regular file")
	}
	db, err := openSQLite(path, "ro")
	if err != nil {
		return nil, fmt.Errorf("open P6 review database read-only: %w", err)
	}
	if err := verifyReadOnlyStore(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("open P6 review database read-only: %w", err)
	}
	return &Store{db: db}, nil
}

func verifyReadOnlyStore(ctx context.Context, db *sql.DB) error {
	initialized, err := inspect(ctx, db)
	if err != nil {
		return err
	}
	if !initialized {
		return fmt.Errorf("database is not an initialized P6 review database")
	}
	rows, err := db.QueryContext(ctx, `SELECT `+taskColumns+` FROM p6_reviews LIMIT 0`)
	if err != nil {
		return fmt.Errorf("invalid P6 review schema: %w", err)
	}
	return rows.Close()
}

func reviewDatabasePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("P6 review database path is required")
	}
	return filepath.Abs(path)
}

func openSQLite(path, mode string) (*sql.DB, error) {
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	query := url.Values{"mode": {mode}, "_pragma": {"busy_timeout(5000)"}}
	if mode == "rwc" {
		query.Set("_txlock", "immediate")
	}
	uri := url.URL{Scheme: "file", Path: uriPath, RawQuery: query.Encode()}
	return sql.Open("sqlite", uri.String())
}

func inspectExisting(ctx context.Context, path string) (bool, error) {
	db, err := openSQLite(path, "ro")
	if err != nil {
		return false, err
	}
	defer db.Close()
	initialized, err := inspect(ctx, db)
	// A hot journal may prevent even read-only inspection. Recognize our
	// database from the header so the writable connection can recover it.
	if err != nil && ctx.Err() == nil && hasReviewHeader(path) {
		return true, nil
	}
	return initialized, err
}

func hasReviewHeader(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	// The SQLite database header stores application_id at bytes 68–71.
	var header [72]byte
	_, err = io.ReadFull(file, header[:])
	return err == nil && string(header[:16]) == "SQLite format 3\x00" &&
		binary.BigEndian.Uint32(header[68:72]) == p6ApplicationID
}

const p6ApplicationID = 0x56523600

func inspect(ctx context.Context, reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (bool, error) {
	var applicationID, objects int
	err := reader.QueryRowContext(ctx, `SELECT application_id, (SELECT count(*) FROM sqlite_schema)
		FROM pragma_application_id`).Scan(&applicationID, &objects)
	if err != nil {
		return false, err
	}
	if applicationID == p6ApplicationID {
		return true, nil
	}
	if applicationID != 0 || objects != 0 {
		return false, fmt.Errorf("database is not a P6 review database")
	}
	return false, nil
}

func initialize(ctx context.Context, db *sql.DB) error {
	// BEGIN IMMEDIATE makes the check and schema creation safe when two
	// processes open a new queue at the same time.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	initialized, err := inspect(ctx, tx)
	if err != nil {
		return err
	}
	if !initialized {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", p6ApplicationID)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (store *Store) Close() error { return store.db.Close() }

// PauseClaims lets the HTTP service acknowledge a durable submission before
// its worker can claim it. The returned function resumes claims; a running
// review can continue while claims are paused.
func (store *Store) PauseClaims() func() {
	store.claims.RLock()
	return store.claims.RUnlock
}

const taskColumns = `task_id, source_task_id, source_database, status, queued_at,
	started_at, finished_at, worker_pid, result_json, error`

func (store *Store) enqueue(ctx context.Context, sourceDatabase, sourceTaskID string) (Task, error) {
	task, err := scanTask(store.db.QueryRowContext(ctx, `INSERT INTO p6_reviews
		(task_id, source_task_id, source_database, status, queued_at) VALUES (?, ?, ?, 'queued', ?)
		RETURNING `+taskColumns, "p6-"+strings.ToLower(rand.Text()), sourceTaskID, sourceDatabase, stamp()))
	if err != nil {
		return Task{}, fmt.Errorf("submit P6 review: %w", err)
	}
	return task, nil
}

func (store *Store) Status(ctx context.Context, id string) (Task, error) {
	task, err := scanTask(store.db.QueryRowContext(ctx, `SELECT `+taskColumns+` FROM p6_reviews WHERE task_id = ?`, id))
	if err != nil {
		return Task{}, fmt.Errorf("read P6 review %q: %w", id, err)
	}
	return task, nil
}

// CancelConflictError reports that a review had already completed or failed.
type CancelConflictError struct {
	Status Status
}

func (err *CancelConflictError) Error() string { return fmt.Sprintf("task is already %s", err.Status) }

// Cancel transitions a queued or running task to canceled as soon as SQLite
// commits. Repeating cancellation of an already canceled task is idempotent.
func (store *Store) Cancel(ctx context.Context, id string) (Task, error) {
	task, err := scanTask(store.db.QueryRowContext(ctx, `UPDATE p6_reviews
		SET status = 'canceled', finished_at = max(?, coalesce(started_at, queued_at))
		WHERE task_id = ? AND status IN ('queued', 'running') RETURNING `+taskColumns, stamp(), id))
	if errors.Is(err, sql.ErrNoRows) {
		task, err = store.Status(ctx, id)
		if err == nil && task.Status != Canceled {
			err = &CancelConflictError{Status: task.Status}
		}
	}
	if err != nil {
		return Task{}, fmt.Errorf("cancel P6 review %q: %w", id, err)
	}
	return task, nil
}

func (store *Store) claim(ctx context.Context) (*Task, error) {
	store.claims.Lock()
	defer store.claims.Unlock()
	task, err := scanTask(store.db.QueryRowContext(ctx, `UPDATE p6_reviews
		SET status = 'running', started_at = max(?, queued_at), worker_pid = ?
		WHERE sequence = (SELECT sequence FROM p6_reviews WHERE status = 'queued'
			AND (? = '' OR source_database = ?) ORDER BY sequence LIMIT 1)
		AND status = 'queued' RETURNING `+taskColumns, stamp(), os.Getpid(), store.sourceDatabase, store.sourceDatabase))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim P6 review: %w", err)
	}
	return &task, nil
}

func (store *Store) finish(ctx context.Context, id string, result threatrun.ReplayedRun, recomputeErr error) (*Task, error) {
	status := Completed
	message := ""
	var resultJSON any
	if recomputeErr == nil {
		raw, err := json.Marshal(result)
		if err != nil {
			return nil, fmt.Errorf("encode P6 review %q result: %w", id, err)
		}
		resultJSON = string(raw)
	} else {
		status = Failed
		message = recomputeErr.Error()
	}
	// Cancellation and completion compete only for the current running row.
	task, err := scanTask(store.db.QueryRowContext(ctx, `UPDATE p6_reviews
		SET status = ?, finished_at = max(?, started_at), result_json = ?, error = ?
		WHERE task_id = ? AND status = 'running'
		RETURNING `+taskColumns, status, stamp(), resultJSON, message, id))
	if errors.Is(err, sql.ErrNoRows) {
		task, err = store.Status(ctx, id)
		if err == nil && task.Status != Canceled {
			err = fmt.Errorf("task is %s", task.Status)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("finish P6 review %q: %w", id, err)
	}
	return &task, nil
}

func scanTask(row interface{ Scan(...any) error }) (Task, error) {
	var task Task
	var queued int64
	var started, finished, pid sql.NullInt64
	var result sql.NullString
	if err := row.Scan(&task.ID, &task.SourceTaskID, &task.SourceDatabase, &task.Status, &queued,
		&started, &finished, &pid, &result, &task.Error); err != nil {
		return Task{}, err
	}
	task.QueuedAt = time.Unix(0, queued).UTC()
	if started.Valid {
		task.StartedAt = time.Unix(0, started.Int64).UTC()
		task.WorkerPID = int(pid.Int64)
	}
	if finished.Valid {
		task.FinishedAt = time.Unix(0, finished.Int64).UTC()
	}
	if result.Valid {
		if err := json.Unmarshal([]byte(result.String), &task.Result); err != nil {
			return Task{}, fmt.Errorf("decode stored result: %w", err)
		}
	}
	return task, nil
}

func stamp() int64 { return time.Now().UnixNano() }

const schema = `
CREATE TABLE p6_reviews (
 sequence INTEGER PRIMARY KEY,
 task_id TEXT NOT NULL UNIQUE,
 source_task_id TEXT NOT NULL,
 source_database TEXT NOT NULL,
 status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'canceled')),
 queued_at INTEGER NOT NULL,
 started_at INTEGER,
 finished_at INTEGER,
 worker_pid INTEGER,
 result_json TEXT CHECK (result_json IS NULL OR json_type(result_json) IS 'object'),
 error TEXT NOT NULL DEFAULT '',
 CHECK (status <> 'queued' OR started_at IS NULL),
 CHECK (status IN ('queued', 'canceled') OR started_at IS NOT NULL),
 CHECK ((started_at IS NULL) = (worker_pid IS NULL)),
 CHECK ((status IN ('queued', 'running')) = (finished_at IS NULL)),
 CHECK (started_at >= queued_at),
 CHECK (finished_at >= coalesce(started_at, queued_at)),
 CHECK ((status = 'completed') = (result_json IS NOT NULL)),
 CHECK ((status = 'failed') = (length(error) > 0))
);
CREATE INDEX p6_waiting_reviews ON p6_reviews(sequence) WHERE status = 'queued';
`

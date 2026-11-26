package threatrun

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"veraxcore/internal/replay"
)

type RunStatus string

const (
	RunRunning   RunStatus = "running"
	RunCompleted RunStatus = "completed"
	RunPartial   RunStatus = "partial"
	RunFailed    RunStatus = "failed"
)

type StepStatus string

const (
	StepRunning StepStatus = "running"
	StepSuccess StepStatus = "success"
	StepFailed  StepStatus = "failed"
	StepMissing StepStatus = "missing"
)

type RunRecord struct {
	ID         string          `json:"task_id"`
	Plan       Plan            `json:"plan"`
	Endpoint   replay.Endpoint `json:"endpoint,omitzero"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at,omitzero"`
	Status     RunStatus       `json:"status"`
	Error      string          `json:"error,omitempty"`
	Decision   *Decision       `json:"decision,omitempty"`
	Steps      []StepRecord    `json:"steps"`
}

type RunSummary struct {
	ID         string    `json:"task_id"`
	ScenarioID string    `json:"scenario_id"`
	RuleID     string    `json:"rule_id"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Status     RunStatus `json:"status"`
	Outcome    string    `json:"outcome,omitempty"`
}

type StepRecord struct {
	Position   int           `json:"position"`
	ID         string        `json:"step_id"`
	Source     string        `json:"source"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at,omitzero"`
	Status     StepStatus    `json:"status"`
	Error      string        `json:"error,omitempty"`
	Evidence   []EvidenceRef `json:"evidence"`
}

type EvidenceRef struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Pointer    string `json:"pointer,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
}

type Decision struct {
	RuleID     string          `json:"rule_id"`
	Outcome    string          `json:"outcome"`
	ReasonCode string          `json:"reason_code,omitempty"`
	Reason     string          `json:"reason"`
	Expected   string          `json:"expected,omitempty"`
	Observed   string          `json:"observed,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
	Provenance *Provenance     `json:"provenance,omitempty"`
}

// Store holds P5 demo records in a database identified separately from the legacy repository.
type Store struct {
	db *sql.DB
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	return openStore(ctx, path, false)
}

func OpenReadOnlyStore(ctx context.Context, path string) (*Store, error) {
	return openStore(ctx, path, true)
}

func openStore(ctx context.Context, path string, readOnly bool) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("P5 database path is required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	mode := "ro"
	if !readOnly {
		mode = "rwc"
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, fmt.Errorf("create P5 database directory: %w", err)
		}
	}
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	query := url.Values{"mode": {mode}, "_pragma": {"busy_timeout(5000)", "foreign_keys(1)"}}
	uri := url.URL{Scheme: "file", Path: uriPath, RawQuery: query.Encode()}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	if err := verifyStore(ctx, db, readOnly); err != nil {
		db.Close()
		return nil, fmt.Errorf("open P5 database: %w", err)
	}
	return &Store{db: db}, nil
}

const p5ApplicationID = 0x56523500

func verifyStore(ctx context.Context, db *sql.DB, readOnly bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var applicationID int
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&applicationID); err != nil {
		return err
	}
	if applicationID == p5ApplicationID {
		return tx.Commit()
	}
	if readOnly || applicationID != 0 {
		return fmt.Errorf("database is not a P5 demo database")
	}
	var objectCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&objectCount); err != nil {
		return err
	}
	if objectCount != 0 {
		return fmt.Errorf("existing database is not a P5 demo database")
	}
	if _, err := tx.ExecContext(ctx, p5Schema); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", p5ApplicationID)); err != nil {
		return err
	}
	return tx.Commit()
}

func (store *Store) Close() error { return store.db.Close() }

// Start records the planned run before any observation takes place.
func (store *Store) Start(ctx context.Context, run RunRecord) error {
	plan, err := json.Marshal(run.Plan)
	if err != nil {
		return err
	}
	_, err = store.db.ExecContext(ctx, `INSERT INTO p5_runs(task_id, plan_json, started_at, status) VALUES (?, ?, ?, 'running')`,
		run.ID, string(plan), sqliteStamp(run.StartedAt))
	if err != nil {
		return fmt.Errorf("start P5 task: %w", err)
	}
	return nil
}

func (store *Store) Bind(ctx context.Context, id string, endpoint replay.Endpoint) error {
	raw, err := json.Marshal(endpoint)
	if err != nil {
		return err
	}
	result, err := store.db.ExecContext(ctx, `UPDATE p5_runs SET endpoint_json = ?
		WHERE task_id = ? AND status = 'running' AND endpoint_json IS NULL`, string(raw), id)
	return requireChange(result, err, "bind P5 task endpoint")
}

// StartStep records the attempt before invoking the selected observer.
func (store *Store) StartStep(ctx context.Context, id string, step StepRecord) error {
	if step.Position < 1 {
		return fmt.Errorf("P5 step position must start at 1")
	}
	planPath := fmt.Sprintf("$.steps[%d]", step.Position-1)
	result, err := store.db.ExecContext(ctx, `INSERT INTO p5_steps(task_id, position, step_id, source, started_at, status)
		SELECT task_id, ?, ?, ?, ?, 'running' FROM p5_runs
		WHERE task_id = ? AND status = 'running' AND endpoint_json IS NOT NULL
		AND json_extract(plan_json, ?) = ? AND json_extract(plan_json, ?) = ?
		AND ? = (SELECT count(*) + 1 FROM p5_steps WHERE task_id = p5_runs.task_id)
		AND NOT EXISTS (SELECT 1 FROM p5_steps WHERE task_id = p5_runs.task_id AND status = 'running')`,
		step.Position, step.ID, step.Source, sqliteStamp(step.StartedAt), id,
		planPath+".id", step.ID, planPath+".source", step.Source, step.Position)
	return requireChange(result, err, "start planned P5 step")
}

func (store *Store) FinishStep(ctx context.Context, id string, step StepRecord) error {
	evidence := step.Evidence
	if evidence == nil {
		evidence = []EvidenceRef{}
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	result, err := store.db.ExecContext(ctx, `UPDATE p5_steps SET finished_at = ?, status = ?, error = ?, evidence_json = ?
		WHERE task_id = ? AND position = ? AND step_id = ? AND source = ? AND status = 'running'`,
		sqliteStamp(step.FinishedAt), step.Status, step.Error, string(raw), id, step.Position, step.ID, step.Source)
	return requireChange(result, err, "finish P5 step")
}

func (store *Store) Finish(ctx context.Context, id string, finishedAt time.Time, status RunStatus, decision Decision, runError string) error {
	raw, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	result, err := store.db.ExecContext(ctx, `UPDATE p5_runs SET finished_at = ?, status = ?, outcome = ?, decision_json = ?, error = ?
		WHERE task_id = ? AND status = 'running' AND json_extract(plan_json, '$.rule.id') = ?
		AND NOT EXISTS (SELECT 1 FROM p5_steps WHERE task_id = p5_runs.task_id AND status = 'running')
		AND (? <> 'completed' OR (SELECT count(*) FROM p5_steps WHERE task_id = p5_runs.task_id AND status = 'success') = json_array_length(plan_json, '$.steps'))`,
		sqliteStamp(finishedAt), status, decision.Outcome, string(raw), runError, id, decision.RuleID, status)
	return requireChange(result, err, "finish P5 task")
}

func requireChange(result sql.Result, err error, operation string) error {
	if err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	if changed != 1 {
		return fmt.Errorf("%s: task or step is missing or does not allow this transition", operation)
	}
	return nil
}

// ListRecent returns stored task summaries in descending start time, then task ID.
func (store *Store) ListRecent(ctx context.Context, limit int) ([]RunSummary, error) {
	if limit < 1 || limit > 100 {
		return nil, fmt.Errorf("P5 history limit must be between 1 and 100")
	}
	// UTC timestamps have variable fractional precision. Trim the time zone
	// suffix so that a timestamp prefix sorts before its longer fraction.
	rows, err := store.db.QueryContext(ctx, `SELECT task_id,
		coalesce(json_extract(plan_json, '$.scenario.id'), ''),
		coalesce(json_extract(plan_json, '$.rule.id'), ''),
		started_at, coalesce(finished_at,''), status, coalesce(outcome,'')
		FROM p5_runs ORDER BY rtrim(started_at, 'Z') DESC, task_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list P5 tasks: %w", err)
	}
	defer rows.Close()

	runs := []RunSummary{}
	for rows.Next() {
		var run RunSummary
		var started, finished string
		if err := rows.Scan(&run.ID, &run.ScenarioID, &run.RuleID, &started, &finished, &run.Status, &run.Outcome); err != nil {
			return nil, fmt.Errorf("read P5 task summary: %w", err)
		}
		if run.StartedAt, run.FinishedAt, err = parseStoredTimes(started, finished); err != nil {
			return nil, fmt.Errorf("decode P5 task %q timestamps: %w", run.ID, err)
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list P5 tasks: %w", err)
	}
	return runs, nil
}

// Get returns a single SQLite snapshot of the task and its attempted steps.
func (store *Store) Get(ctx context.Context, id string) (RunRecord, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return RunRecord{}, err
	}
	defer tx.Rollback()
	var run RunRecord
	var plan, endpoint, decision, started, finished string
	if err := tx.QueryRowContext(ctx, `SELECT task_id, plan_json, coalesce(endpoint_json,''), started_at, coalesce(finished_at,''),
		status, coalesce(decision_json,''), error FROM p5_runs WHERE task_id = ?`, id).Scan(
		&run.ID, &plan, &endpoint, &started, &finished, &run.Status, &decision, &run.Error); err != nil {
		return RunRecord{}, fmt.Errorf("read P5 task %q: %w", id, err)
	}
	for _, field := range []struct {
		raw         string
		destination any
	}{{plan, &run.Plan}, {endpoint, &run.Endpoint}, {decision, &run.Decision}} {
		if field.raw != "" {
			if err := json.Unmarshal([]byte(field.raw), field.destination); err != nil {
				return RunRecord{}, fmt.Errorf("decode P5 task %q: %w", id, err)
			}
		}
	}
	if run.StartedAt, run.FinishedAt, err = parseStoredTimes(started, finished); err != nil {
		return RunRecord{}, fmt.Errorf("decode P5 task %q timestamps: %w", id, err)
	}

	rows, err := tx.QueryContext(ctx, `SELECT position, step_id, source, started_at, coalesce(finished_at,''), status, error, evidence_json
		FROM p5_steps WHERE task_id = ? ORDER BY position`, id)
	if err != nil {
		return RunRecord{}, fmt.Errorf("read P5 task %q steps: %w", id, err)
	}
	defer rows.Close()
	run.Steps = []StepRecord{}
	for rows.Next() {
		var step StepRecord
		var evidence string
		if err := rows.Scan(&step.Position, &step.ID, &step.Source, &started, &finished, &step.Status, &step.Error, &evidence); err != nil {
			return RunRecord{}, fmt.Errorf("read P5 task %q step: %w", id, err)
		}
		if step.StartedAt, step.FinishedAt, err = parseStoredTimes(started, finished); err != nil {
			return RunRecord{}, fmt.Errorf("decode P5 task %q step timestamps: %w", id, err)
		}
		if err := json.Unmarshal([]byte(evidence), &step.Evidence); err != nil {
			return RunRecord{}, fmt.Errorf("decode P5 task %q step evidence: %w", id, err)
		}
		run.Steps = append(run.Steps, step)
	}
	if err := rows.Err(); err != nil {
		return RunRecord{}, err
	}
	return run, tx.Commit()
}

func sqliteStamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseStoredTimes(started, finished string) (time.Time, time.Time, error) {
	start, err := time.Parse(time.RFC3339Nano, started)
	if err != nil || finished == "" {
		return start, time.Time{}, err
	}
	end, err := time.Parse(time.RFC3339Nano, finished)
	return start, end, err
}

const p5Schema = `
CREATE TABLE p5_runs (
 task_id TEXT PRIMARY KEY NOT NULL CHECK (length(task_id) > 0),
 plan_json TEXT NOT NULL CHECK (json_type(plan_json, '$.steps') IS 'array' AND json_array_length(plan_json, '$.steps') > 0),
 endpoint_json TEXT CHECK (endpoint_json IS NULL OR json_type(endpoint_json) = 'object'),
 started_at TEXT NOT NULL,
 finished_at TEXT,
 status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'partial', 'failed')),
 outcome TEXT,
 decision_json TEXT,
 error TEXT NOT NULL DEFAULT '',
 CHECK ((status = 'running' AND finished_at IS NULL AND outcome IS NULL AND decision_json IS NULL)
     OR (status <> 'running' AND finished_at IS NOT NULL AND outcome IS NOT NULL AND length(outcome) > 0
         AND decision_json IS NOT NULL AND json_extract(decision_json, '$.outcome') IS outcome))
);
CREATE TABLE p5_steps (
 task_id TEXT NOT NULL REFERENCES p5_runs(task_id),
 position INTEGER NOT NULL CHECK (position > 0),
 step_id TEXT NOT NULL,
 source TEXT NOT NULL,
 started_at TEXT NOT NULL,
 finished_at TEXT,
 status TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed', 'missing')),
 error TEXT NOT NULL DEFAULT '',
 evidence_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(evidence_json) = 'array'),
 PRIMARY KEY (task_id, position),
 UNIQUE (task_id, step_id),
 CHECK ((status = 'running' AND finished_at IS NULL) OR (status <> 'running' AND finished_at IS NOT NULL))
);
`

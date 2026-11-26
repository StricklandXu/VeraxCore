package repository

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"veraxcore/internal/model"
)

type SQLite struct {
	db *sql.DB
}

func OpenSQLite(ctx context.Context, path string) (*SQLite, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"+schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize SQLite: %w", err)
	}
	return &SQLite{db: db}, nil
}

func (repository *SQLite) Close() error { return repository.db.Close() }

// Save commits the task, tool executions, facts and verdicts atomically.
func (repository *SQLite) Save(ctx context.Context, report model.Report) error {
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO runs(id, target_url, target_host, asset_type, started_at, finished_at, status) VALUES(?,?,?,?,?,?,?)`,
		report.ID, report.Target.URL, report.Target.Host, report.Target.AssetType, timestamp(report.StartedAt), timestamp(report.FinishedAt), report.Status); err != nil {
		return fmt.Errorf("save task: %w", err)
	}
	for _, run := range []model.ToolRun{report.Nmap.Execution, report.Nuclei.Execution} {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO tool_runs(run_id, tool, status, exit_code, started_at, finished_at, error, stdout, stderr) VALUES(?,?,?,?,?,?,?,?,?)`,
			report.ID, run.Tool, run.Status, run.ExitCode, timestamp(run.StartedAt), timestamp(run.FinishedAt), run.Error, run.Stdout, run.Stderr); err != nil {
			return fmt.Errorf("save tool execution: %w", err)
		}
	}
	for _, fact := range report.Nmap.Ports {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO port_facts(run_id, host, protocol, port, state, service) VALUES(?,?,?,?,?,?)`,
			report.ID, fact.Host, fact.Protocol, fact.Port, fact.State, fact.Service); err != nil {
			return fmt.Errorf("save port fact: %w", err)
		}
	}
	for _, finding := range report.Nuclei.Findings {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO findings(run_id, template_id, name, severity, matched_at) VALUES(?,?,?,?,?)`,
			report.ID, finding.TemplateID, finding.Name, finding.Severity, finding.MatchedAt); err != nil {
			return fmt.Errorf("save finding: %w", err)
		}
	}
	for _, result := range report.Checks {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO check_results(run_id, rule_id, name, verdict, expected, observed, reason) VALUES(?,?,?,?,?,?,?)`,
			report.ID, result.RuleID, result.Name, result.Verdict, result.Expected, result.Observed, result.Reason); err != nil {
			return fmt.Errorf("save check result: %w", err)
		}
	}
	return tx.Commit()
}

func timestamp(value time.Time) string { return value.UTC().Format(time.RFC3339Nano) }

const schema = `
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY,
 target_url TEXT NOT NULL,
 target_host TEXT NOT NULL,
 asset_type TEXT NOT NULL,
 started_at TEXT NOT NULL,
 finished_at TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('completed','partial'))
);
CREATE TABLE IF NOT EXISTS tool_runs (
 run_id TEXT NOT NULL REFERENCES runs(id),
 tool TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('success','failed','timeout','canceled')),
 exit_code INTEGER NOT NULL,
 started_at TEXT NOT NULL,
 finished_at TEXT NOT NULL,
 error TEXT NOT NULL,
 stdout TEXT NOT NULL,
 stderr TEXT NOT NULL,
 PRIMARY KEY(run_id, tool)
);
CREATE TABLE IF NOT EXISTS port_facts (
 run_id TEXT NOT NULL REFERENCES runs(id),
 host TEXT NOT NULL,
 protocol TEXT NOT NULL,
 port INTEGER NOT NULL,
 state TEXT NOT NULL,
 service TEXT NOT NULL,
 PRIMARY KEY(run_id, host, protocol, port)
);
CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY,
 run_id TEXT NOT NULL REFERENCES runs(id),
 template_id TEXT NOT NULL,
 name TEXT NOT NULL,
 severity TEXT NOT NULL,
 matched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS check_results (
 run_id TEXT NOT NULL REFERENCES runs(id),
 rule_id TEXT NOT NULL,
 name TEXT NOT NULL,
 verdict TEXT NOT NULL CHECK(verdict IN ('compliant','non_compliant','unknown')),
 expected TEXT NOT NULL,
 observed TEXT NOT NULL,
 reason TEXT NOT NULL,
 PRIMARY KEY(run_id, rule_id)
);
`

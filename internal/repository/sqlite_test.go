package repository_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"veraxcore/internal/model"
	"veraxcore/internal/repository"
)

func TestSQLitePersistsReportAndEvidenceAfterReopen(t *testing.T) {
	for _, partial := range []bool{false, true} {
		name := "completed"
		if partial {
			name = "partial"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reports", "veraxcore.db")
			repo, err := repository.OpenSQLite(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = repo.Close() })
			report := sampleReport("persisted-run")
			if partial {
				report.Status = "partial"
				report.Nuclei.Execution.Status = model.ExecutionFailed
				// A tool can exit zero and still produce incomplete evidence.
				report.Nuclei.Execution.Error = "completion evidence is incomplete"
				report.Checks[1].Verdict = model.Unknown
				report.Checks[1].Reason = "Nuclei did not complete reliably"
			}
			if err := repo.Save(context.Background(), report); err != nil {
				t.Fatalf("save report: %v", err)
			}
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}

			// Use a separate read-only connection after the writer closes, rather
			// than inspecting repository state or an in-memory database.
			db := openReadOnly(t, path)
			assertReportCounts(t, db, report.ID, []int64{1, 2, 1, 1, 2})
			assertStoredReport(t, db, report)
			rows, err := db.Query("PRAGMA foreign_key_check")
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			if rows.Next() {
				t.Fatal("persisted report has a broken foreign-key relationship")
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSQLiteLateConstraintFailureRollsBackEntireReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "veraxcore.db")
	repo, err := repository.OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	baseline := sampleReport("already-committed")
	if err := repo.Save(context.Background(), baseline); err != nil {
		t.Fatal(err)
	}

	broken := sampleReport("must-roll-back")
	// The second check fails after the task, both tool executions, the port,
	// the finding and the first valid check have already been inserted.
	broken.Checks[1].Verdict = model.Verdict("invalid-verdict")
	err = repo.Save(context.Background(), broken)
	if err == nil || !strings.Contains(err.Error(), "save check result") {
		t.Fatalf("expected a late check-result constraint failure, got %v", err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}

	db := openReadOnly(t, path)
	assertReportCounts(t, db, broken.ID, []int64{0, 0, 0, 0, 0})
	assertReportCounts(t, db, baseline.ID, []int64{1, 2, 1, 1, 2})
	assertStoredReport(t, db, baseline)
}

func sampleReport(id string) model.Report {
	started := time.Date(2026, time.November, 20, 1, 2, 3, 456000000, time.UTC)
	return model.Report{
		ID: id, Target: model.Target{URL: "http://127.0.0.1:8080", Host: "127.0.0.1", AssetType: "web"},
		StartedAt: started, FinishedAt: started.Add(2 * time.Second), Status: "completed",
		Nmap: model.PortScan{
			Execution: model.ToolRun{
				Tool: "nmap", Status: model.ExecutionSuccess, ExitCode: 0,
				StartedAt: started, FinishedAt: started.Add(time.Second),
				Stdout: "<nmaprun>raw port evidence</nmaprun>\n", Stderr: "nmap diagnostic\n",
			},
			Ports: []model.PortFact{{Host: "127.0.0.1", Protocol: "tcp", Port: 3306, State: "open", Service: "mysql"}},
		},
		Nuclei: model.VulnerabilityScan{
			Execution: model.ToolRun{
				Tool: "nuclei", Status: model.ExecutionSuccess, ExitCode: 0,
				StartedAt: started.Add(time.Second), FinishedAt: started.Add(2 * time.Second),
				Stdout: "{\"template-id\":\"veraxcore-debug-exposure\"}\n", Stderr: "{\"requests\":1,\"errors\":0}\n",
			},
			Findings: []model.Finding{{TemplateID: "veraxcore-debug-exposure", Name: "Demo debug exposure", Severity: "info", MatchedAt: "http://127.0.0.1:8080/debug"}},
		},
		Checks: []model.CheckResult{
			{RuleID: "web-tcp-3306-closed", Name: "TCP 3306 应关闭", Verdict: model.NonCompliant, Expected: "TCP 3306 closed", Observed: "open", Reason: "已观察到不应开放的端口"},
			{RuleID: "web-debug-not-exposed", Name: "调试页面不应暴露", Verdict: model.NonCompliant, Expected: "veraxcore-debug-exposure not matched", Observed: "http://127.0.0.1:8080/debug", Reason: "本次检查命中了不应暴露的页面"},
		},
	}
}

func openReadOnly(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func assertReportCounts(t *testing.T, db *sql.DB, id string, want []int64) {
	t.Helper()
	for i, table := range []string{"runs", "tool_runs", "port_facts", "findings", "check_results"} {
		key := "run_id"
		if table == "runs" {
			key = "id"
		}
		var count int64
		if err := db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE "+key+" = ?", id).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want[i] {
			t.Errorf("%s rows for %q = %d, want %d", table, id, count, want[i])
		}
	}
}

func assertStoredReport(t *testing.T, db *sql.DB, report model.Report) {
	t.Helper()
	stamp := func(v time.Time) string { return v.UTC().Format(time.RFC3339Nano) }
	assertRow(t, db, `SELECT id,target_url,target_host,asset_type,started_at,finished_at,status FROM runs WHERE id=?`,
		[]any{report.ID}, []any{report.ID, report.Target.URL, report.Target.Host, report.Target.AssetType, stamp(report.StartedAt), stamp(report.FinishedAt), report.Status})
	for _, run := range []model.ToolRun{report.Nmap.Execution, report.Nuclei.Execution} {
		assertRow(t, db, `SELECT run_id,tool,status,exit_code,started_at,finished_at,error,stdout,stderr FROM tool_runs WHERE run_id=? AND tool=?`,
			[]any{report.ID, run.Tool}, []any{report.ID, run.Tool, string(run.Status), int64(run.ExitCode), stamp(run.StartedAt), stamp(run.FinishedAt), run.Error, run.Stdout, run.Stderr})
	}
	for _, fact := range report.Nmap.Ports {
		assertRow(t, db, `SELECT run_id,host,protocol,port,state,service FROM port_facts WHERE run_id=? AND protocol=? AND port=?`,
			[]any{report.ID, fact.Protocol, fact.Port}, []any{report.ID, fact.Host, fact.Protocol, int64(fact.Port), fact.State, fact.Service})
	}
	for _, finding := range report.Nuclei.Findings {
		assertRow(t, db, `SELECT run_id,template_id,name,severity,matched_at FROM findings WHERE run_id=? AND template_id=?`,
			[]any{report.ID, finding.TemplateID}, []any{report.ID, finding.TemplateID, finding.Name, finding.Severity, finding.MatchedAt})
	}
	for _, check := range report.Checks {
		assertRow(t, db, `SELECT run_id,rule_id,name,verdict,expected,observed,reason FROM check_results WHERE run_id=? AND rule_id=?`,
			[]any{report.ID, check.RuleID}, []any{report.ID, check.RuleID, check.Name, string(check.Verdict), check.Expected, check.Observed, check.Reason})
	}
}

func assertRow(t *testing.T, db *sql.DB, query string, args, want []any) {
	t.Helper()
	got := make([]any, len(want))
	dest := make([]any, len(want))
	for i := range got {
		dest[i] = &got[i]
	}
	if err := db.QueryRow(query, args...).Scan(dest...); err != nil {
		t.Fatalf("read persisted row (%s): %v", query, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("persisted row (%s)\n got: %#v\nwant: %#v", query, got, want)
	}
}

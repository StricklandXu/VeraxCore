package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"veraxcore/internal/model"
)

// The test executable supplies offline tool output while the real CLI,
// process executor, parsers, evaluator and SQLite repository remain connected.
func TestMain(m *testing.M) {
	if os.Getenv("VERAXCORE_CLI_TEST_TOOL") == "1" {
		args := os.Args[1:]
		tool := ""
		if slices.Contains(args, "-oX") {
			tool = "nmap"
		} else if slices.Contains(args, "-jsonl") {
			tool = "nuclei"
		}
		if tool != "" {
			file, err := os.OpenFile(os.Getenv("VERAXCORE_CLI_TEST_CALLS"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(9)
			}
			fmt.Fprintln(file, tool)
			file.Close()
			if tool == "nmap" {
				if testToolArg(args, "-p") != "3306" || args[len(args)-1] != "127.0.0.1" {
					fmt.Fprintln(os.Stderr, "unexpected Nmap target or port")
					os.Exit(9)
				}
				state := os.Getenv("VERAXCORE_CLI_TEST_PORT")
				if state == "timeout" {
					time.Sleep(time.Minute)
				}
				fmt.Printf(`<nmaprun><scaninfo protocol="tcp" services="3306"/><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="3306"><state state="%s"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`, state)
			} else {
				if testToolArg(args, "-id") != "veraxcore-debug-exposure" || testToolArg(args, "-tags") != "veraxcore-demo" {
					fmt.Fprintln(os.Stderr, "configured template selection did not reach Nuclei")
					os.Exit(9)
				}
				if _, err := os.Stat(testToolArg(args, "-t")); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(9)
				}
				mode := os.Getenv("VERAXCORE_CLI_TEST_NUCLEI")
				if mode == "match" {
					fmt.Printf("{\"template-id\":\"veraxcore-debug-exposure\",\"matched-at\":%q,\"info\":{\"name\":\"Demo Debug Exposure\",\"severity\":\"info\"}}\n", testToolArg(args, "-u")+"/debug")
				}
				requests := 1
				if mode == "incomplete" {
					requests = 0
				}
				fmt.Fprintf(os.Stderr, "{\"errors\":0,\"requests\":%d,\"templates\":1,\"total\":1}\n", requests)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func testToolArg(args []string, name string) string {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestCLIReportsAndPersistsTwoRuleContract(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	configPath, err := filepath.Abs(filepath.Join("..", "..", "configs", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, port, nuclei, status string
		missingNmap                bool
		code                       int
		verdicts                   [2]model.Verdict
		nmapStatus, nucleiStatus   model.ExecutionStatus
	}{
		{"both compliant", "closed", "no-match", "completed", false, 0, [2]model.Verdict{model.Compliant, model.Compliant}, model.ExecutionSuccess, model.ExecutionSuccess},
		{"both non compliant", "open", "match", "completed", false, 2, [2]model.Verdict{model.NonCompliant, model.NonCompliant}, model.ExecutionSuccess, model.ExecutionSuccess},
		{"filtered remains unknown", "filtered", "no-match", "completed", false, 3, [2]model.Verdict{model.Unknown, model.Compliant}, model.ExecutionSuccess, model.ExecutionSuccess},
		{"unknown takes precedence over non compliant", "open", "incomplete", "partial", false, 3, [2]model.Verdict{model.NonCompliant, model.Unknown}, model.ExecutionSuccess, model.ExecutionFailed},
		{"missing Nmap does not stop Nuclei", "closed", "no-match", "partial", true, 3, [2]model.Verdict{model.Unknown, model.Compliant}, model.ExecutionFailed, model.ExecutionSuccess},
		{"Nmap timeout does not stop Nuclei", "timeout", "no-match", "partial", false, 3, [2]model.Verdict{model.Unknown, model.Compliant}, model.ExecutionTimeout, model.ExecutionSuccess},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			dbPath := filepath.Join(directory, "results.db")
			callsPath := filepath.Join(directory, "calls.txt")
			t.Setenv("VERAXCORE_CLI_TEST_TOOL", "1")
			t.Setenv("VERAXCORE_CLI_TEST_CALLS", callsPath)
			t.Setenv("VERAXCORE_CLI_TEST_PORT", tc.port)
			t.Setenv("VERAXCORE_CLI_TEST_NUCLEI", tc.nuclei)
			nmapPath := executable
			if tc.missingNmap {
				nmapPath = filepath.Join(directory, "missing-nmap")
			}
			args := []string{"-target", "http://127.0.0.1:8080", "-asset-type", "web", "-rules", configPath,
				"-db", dbPath, "-runtime-dir", filepath.Join(directory, "runtime"), "-nmap", nmapPath, "-nuclei", executable, "-json"}
			if tc.port == "timeout" {
				args = append(args, "-tool-timeout", "2s")
			}
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), args, &stdout, &stderr); code != tc.code {
				t.Fatalf("exit=%d, want %d; stderr=%s stdout=%s", code, tc.code, stderr.String(), stdout.String())
			}
			var report model.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode report: %v; stderr=%s", err, stderr.String())
			}
			if report.Status != tc.status || report.Nmap.Execution.Status != tc.nmapStatus || report.Nuclei.Execution.Status != tc.nucleiStatus {
				t.Fatalf("unexpected execution states: %+v", report)
			}
			if len(report.Checks) != 2 || report.Checks[0].Verdict != tc.verdicts[0] || report.Checks[1].Verdict != tc.verdicts[1] {
				t.Fatalf("unexpected checks: %+v", report.Checks)
			}
			if report.Nmap.Execution.Status != model.ExecutionSuccess && report.Nmap.Execution.Error == "" {
				t.Fatal("failed tool lost its error evidence")
			}
			if tc.nuclei == "incomplete" && report.Nuclei.Execution.Error == "" {
				t.Fatal("incomplete scan lost its error evidence")
			}
			calls, err := os.ReadFile(callsPath)
			if err != nil {
				t.Fatal(err)
			}
			wantCalls := "nmap\nnuclei"
			if tc.missingNmap {
				wantCalls = "nuclei"
			}
			if strings.TrimSpace(string(calls)) != wantCalls {
				t.Fatalf("tool order=%q, want %q", calls, wantCalls)
			}
			assertPersistedCLIReport(t, dbPath, report)
		})
	}
}

func assertPersistedCLIReport(t *testing.T, dbPath string, report model.Report) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var status, target string
	if err := db.QueryRow("SELECT status, target_url FROM runs WHERE id = ?", report.ID).Scan(&status, &target); err != nil {
		t.Fatal(err)
	}
	if status != report.Status || target != report.Target.URL {
		t.Fatalf("stored task differs from JSON report: status=%s target=%s", status, target)
	}
	for _, check := range report.Checks {
		var verdict, reason string
		if err := db.QueryRow("SELECT verdict, reason FROM check_results WHERE run_id = ? AND rule_id = ?", report.ID, check.RuleID).Scan(&verdict, &reason); err != nil {
			t.Fatal(err)
		}
		if verdict != string(check.Verdict) || reason != check.Reason || reason == "" {
			t.Fatalf("stored check differs from report: verdict=%s reason=%s", verdict, reason)
		}
	}
	for _, execution := range []model.ToolRun{report.Nmap.Execution, report.Nuclei.Execution} {
		var storedStatus, storedError, stdout, stderr string
		var exitCode int
		if err := db.QueryRow("SELECT status, exit_code, error, stdout, stderr FROM tool_runs WHERE run_id = ? AND tool = ?", report.ID, execution.Tool).Scan(&storedStatus, &exitCode, &storedError, &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		if storedStatus != string(execution.Status) || exitCode != execution.ExitCode || storedError != execution.Error || stdout != execution.Stdout || stderr != execution.Stderr {
			t.Fatalf("stored %s execution differs from report", execution.Tool)
		}
	}
	for table, expected := range map[string]int{"runs": 1, "tool_runs": 2, "port_facts": len(report.Nmap.Ports), "findings": len(report.Nuclei.Findings), "check_results": 2} {
		var count int
		if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil || count != expected {
			t.Fatalf("%s count=%d, want %d; error=%v", table, count, expected, err)
		}
	}
}

func TestCLIRejectsInvalidInputBeforeLaunchingTools(t *testing.T) {
	validConfig := filepath.Join("..", "..", "configs", "rules.json")
	badConfig := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badConfig, []byte(`{"profiles":[],"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		args    []string
		message string
	}{
		{"missing target", nil, "HTTP(S) URL"},
		{"unsupported target scheme", []string{"-target", "file:///tmp/example"}, "HTTP(S) URL"},
		{"invalid timeout", []string{"-target", "http://127.0.0.1:8080", "-tool-timeout", "0s"}, "tool-timeout must be positive"},
		{"unexpected argument", []string{"-target", "http://127.0.0.1:8080", "unexpected"}, "no positional arguments"},
		{"bad configuration", []string{"-target", "http://127.0.0.1:8080", "-rules", badConfig}, "unknown field"},
		{"unconfigured asset type", []string{"-target", "http://127.0.0.1:8080", "-rules", validConfig, "-asset-type", "db"}, "no rule profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			dbPath := filepath.Join(directory, "should-not-exist.db")
			runtimePath := filepath.Join(directory, "runtime")
			args := append([]string{"-db", dbPath, "-runtime-dir", runtimePath}, tc.args...)
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), args, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), tc.message) || stdout.Len() != 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			for _, path := range []string{dbPath, runtimePath} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("invalid input reached initialization: path=%s error=%v", path, err)
				}
			}
		})
	}
}

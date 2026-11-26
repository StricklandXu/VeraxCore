package app_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"veraxcore/internal/app"
	"veraxcore/internal/model"
)

type portScannerFunc func(context.Context, model.Target, model.Profile) model.PortScan

func (scan portScannerFunc) Scan(ctx context.Context, target model.Target, profile model.Profile) model.PortScan {
	return scan(ctx, target, profile)
}

type vulnerabilityScannerFunc func(context.Context, model.Target, model.Profile) model.VulnerabilityScan

func (scan vulnerabilityScannerFunc) Scan(ctx context.Context, target model.Target, profile model.Profile) model.VulnerabilityScan {
	return scan(ctx, target, profile)
}

type repositoryFunc func(context.Context, model.Report) error

func (save repositoryFunc) Save(ctx context.Context, report model.Report) error {
	return save(ctx, report)
}

func TestRunnerScansEvaluatesAndSaves(t *testing.T) {
	target := model.Target{URL: "http://127.0.0.1:8080", Host: "127.0.0.1", AssetType: "web"}
	profile := model.Profile{AssetType: "web", Checks: []model.CheckRule{
		{ID: "port", Kind: model.PortClosed, Port: 3306},
		{ID: "debug", Kind: model.TemplateNotMatched, TemplateID: "demo-debug"},
	}}
	cases := []struct {
		name         string
		portStatus   model.ExecutionStatus
		nucleiStatus model.ExecutionStatus
		portState    string
		matched      bool
		wantStatus   string
		wantVerdicts []model.Verdict
	}{
		{"all compliant", model.ExecutionSuccess, model.ExecutionSuccess, "closed", false, "completed", []model.Verdict{model.Compliant, model.Compliant}},
		{"completed with findings", model.ExecutionSuccess, model.ExecutionSuccess, "open", true, "completed", []model.Verdict{model.NonCompliant, model.NonCompliant}},
		{"port failure does not stop nuclei", model.ExecutionFailed, model.ExecutionSuccess, "closed", true, "partial", []model.Verdict{model.Unknown, model.NonCompliant}},
		{"nuclei timeout preserves port verdict", model.ExecutionSuccess, model.ExecutionTimeout, "closed", false, "partial", []model.Verdict{model.Compliant, model.Unknown}},
		{"filtered evidence remains unknown", model.ExecutionSuccess, model.ExecutionSuccess, "filtered", false, "completed", []model.Verdict{model.Unknown, model.Compliant}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			var saved model.Report
			assertInput := func(gotTarget model.Target, gotProfile model.Profile) {
				t.Helper()
				if gotTarget != target || !reflect.DeepEqual(gotProfile, profile) {
					t.Fatalf("scanner input changed: target=%+v profile=%+v", gotTarget, gotProfile)
				}
			}
			runner := app.Runner{
				Ports: portScannerFunc(func(_ context.Context, gotTarget model.Target, gotProfile model.Profile) model.PortScan {
					calls = append(calls, "nmap")
					assertInput(gotTarget, gotProfile)
					return model.PortScan{Execution: model.ToolRun{Tool: "nmap", Status: tc.portStatus}, Ports: []model.PortFact{{Protocol: "tcp", Port: 3306, State: tc.portState}}}
				}),
				Vulnerabilities: vulnerabilityScannerFunc(func(_ context.Context, gotTarget model.Target, gotProfile model.Profile) model.VulnerabilityScan {
					calls = append(calls, "nuclei")
					assertInput(gotTarget, gotProfile)
					scan := model.VulnerabilityScan{Execution: model.ToolRun{Tool: "nuclei", Status: tc.nucleiStatus}}
					if tc.matched {
						scan.Findings = []model.Finding{{TemplateID: "demo-debug", MatchedAt: target.URL + "/debug"}}
					}
					return scan
				}),
				Repository: repositoryFunc(func(_ context.Context, report model.Report) error {
					calls = append(calls, "save")
					saved = report
					return nil
				}),
			}
			report, err := runner.Run(context.Background(), target, profile)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(calls, []string{"nmap", "nuclei", "save"}) {
				t.Fatalf("call order: %v", calls)
			}
			if report.ID == "" || report.Target != target || report.StartedAt.IsZero() || report.FinishedAt.IsZero() || report.Status != tc.wantStatus {
				t.Fatalf("unexpected report metadata: %+v", report)
			}
			if len(report.Checks) != len(tc.wantVerdicts) {
				t.Fatalf("checks: %+v", report.Checks)
			}
			for i, want := range tc.wantVerdicts {
				if report.Checks[i].RuleID != profile.Checks[i].ID || report.Checks[i].Verdict != want || report.Checks[i].Reason == "" {
					t.Errorf("check %d: got %+v, want verdict %s", i, report.Checks[i], want)
				}
			}
			if !reflect.DeepEqual(saved, report) {
				t.Fatal("saved report differs from returned report")
			}
		})
	}
}

func TestRunnerSavesCancellationEvidenceAndReturnsPersistenceError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wantErr := errors.New("storage unavailable")
	saves := 0
	runner := app.Runner{
		Ports: portScannerFunc(func(scanCtx context.Context, _ model.Target, _ model.Profile) model.PortScan {
			if !errors.Is(scanCtx.Err(), context.Canceled) {
				t.Fatal("port scanner did not receive cancellation")
			}
			return model.PortScan{Execution: model.ToolRun{Status: model.ExecutionCanceled}}
		}),
		Vulnerabilities: vulnerabilityScannerFunc(func(scanCtx context.Context, _ model.Target, _ model.Profile) model.VulnerabilityScan {
			if !errors.Is(scanCtx.Err(), context.Canceled) {
				t.Fatal("vulnerability scanner did not receive cancellation")
			}
			return model.VulnerabilityScan{Execution: model.ToolRun{Status: model.ExecutionCanceled}}
		}),
		Repository: repositoryFunc(func(saveCtx context.Context, report model.Report) error {
			saves++
			if saveCtx.Err() != nil {
				t.Fatalf("save context is already canceled: %v", saveCtx.Err())
			}
			if _, ok := saveCtx.Deadline(); !ok {
				t.Fatal("evidence persistence must have a bounded context")
			}
			if report.Status != "partial" || report.Nmap.Execution.Status != model.ExecutionCanceled || report.Nuclei.Execution.Status != model.ExecutionCanceled {
				t.Fatalf("cancellation evidence lost: %+v", report)
			}
			return wantErr
		}),
	}
	report, err := runner.Run(ctx, model.Target{}, model.Profile{})
	if !errors.Is(err, wantErr) || saves != 1 || report.ID == "" || report.Status != "partial" {
		t.Fatalf("report=%+v error=%v saves=%d", report, err, saves)
	}
}

func TestParseTarget(t *testing.T) {
	for _, tc := range []struct{ url, host string }{
		{"http://127.0.0.1:8080", "127.0.0.1"},
		{"https://example.test/path?q=value", "example.test"},
		{"http://[::1]:8080", "::1"},
	} {
		t.Run(tc.url, func(t *testing.T) {
			target, err := app.ParseTarget(tc.url, "web")
			if err != nil || target.URL != tc.url || target.Host != tc.host || target.AssetType != "web" {
				t.Fatalf("target=%+v error=%v", target, err)
			}
		})
	}
	for _, raw := range []string{"", "example.test", "ftp://example.test", "http:///path", "http://user:password@example.test", "http://example.test/#fragment", "http://-option", "http://a,b", "http://example.test:0", "http://example.test:65536", "http://example.test:invalid", "http://[::1"} {
		t.Run("reject "+raw, func(t *testing.T) {
			if _, err := app.ParseTarget(raw, "web"); err == nil {
				t.Fatalf("accepted invalid target %q", raw)
			}
		})
	}
	if _, err := app.ParseTarget("http://example.test", " \t"); err == nil {
		t.Fatal("accepted empty asset type")
	}
}

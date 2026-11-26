package threatrun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"veraxcore/internal/replay"
	"veraxcore/internal/repository"
)

func TestStorePersistsPartialTaskAndEnforcesPlanOrder(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "P5 demo.sqlite")
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const id = "p5-partial-fixture"
	plan := Plan{
		Rule: Rule{ID: "debug"},
		Steps: []Step{
			{ID: "first", Source: "http"},
			{ID: "second", Source: "marker"},
		},
	}
	stamp := time.Date(2026, time.November, 26, 8, 0, 0, 0, time.UTC)
	if err := store.Start(ctx, RunRecord{ID: id, Plan: plan, StartedAt: stamp}); err != nil {
		t.Fatal(err)
	}
	endpoint := replay.Endpoint{Scheme: "http", Host: "127.0.0.1", Port: 40273, Method: "GET", Path: "/debug"}
	if err := store.Bind(ctx, id, endpoint); err != nil {
		t.Fatal(err)
	}
	first := StepRecord{Position: 1, ID: "first", Source: "http", StartedAt: stamp}
	second := StepRecord{Position: 2, ID: "second", Source: "marker", StartedAt: stamp.Add(time.Second)}
	if err := store.StartStep(ctx, id, second); err == nil {
		t.Fatal("started a planned step out of order")
	}
	unplanned := first
	unplanned.Source = "tcp"
	if err := store.StartStep(ctx, id, unplanned); err == nil {
		t.Fatal("started an unplanned source")
	}
	if err := store.StartStep(ctx, id, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StartStep(ctx, id, second); err == nil {
		t.Fatal("started a second step while one was running")
	}
	first.Status, first.FinishedAt = StepSuccess, stamp.Add(time.Second)
	first.Evidence = []EvidenceRef{{Path: "archive.json", SHA256: "abc", Pointer: "#/records/0/http"}}
	if err := store.FinishStep(ctx, id, first); err != nil {
		t.Fatal(err)
	}
	if err := store.StartStep(ctx, id, second); err != nil {
		t.Fatal(err)
	}
	second.Status, second.FinishedAt = StepMissing, stamp.Add(2*time.Second)
	second.Error, second.Evidence = "fixture source did not provide a result", []EvidenceRef{}
	if err := store.FinishStep(ctx, id, second); err != nil {
		t.Fatal(err)
	}
	decision := Decision{RuleID: plan.Rule.ID, Outcome: "INSUFFICIENT_EVIDENCE", Reason: "missing second source"}
	if err := store.Finish(ctx, id, second.FinishedAt, RunCompleted, decision, ""); err == nil {
		t.Fatal("marked a task with missing evidence as completed")
	}
	if err := store.Finish(ctx, id, second.FinishedAt, RunPartial, decision, second.Error); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReadOnlyStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	got, err := reader.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Endpoint != endpoint || got.Status != RunPartial || got.Error != second.Error ||
		got.Decision == nil || got.Decision.Outcome != decision.Outcome || !reflect.DeepEqual(got.Steps, []StepRecord{first, second}) {
		t.Fatalf("unexpected reopened task: %+v", got)
	}
}

func TestStoreKeepsLegacyAndMissingDatabasePathsUntouched(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.sqlite")
	legacy, err := repository.OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if store, err := OpenStore(ctx, path); err == nil {
		_ = store.Close()
		t.Fatal("opened legacy database for P5 writes")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("legacy database changed during the rejected P5 open")
	}
	missing := filepath.Join(t.TempDir(), "missing.sqlite")
	if store, err := OpenReadOnlyStore(ctx, missing); err == nil {
		_ = store.Close()
		t.Fatal("opened missing database")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only open changed the missing database: %v", err)
	}
}

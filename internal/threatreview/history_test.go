package threatreview

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"veraxcore/internal/threatrun"
)

func TestReadOnlyHistorySortsAndPagesSavedTasks(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	path := filepath.Join(root, "review history #.sqlite")
	writer := openReviewTestStore(t, path)
	for _, row := range []struct {
		id     string
		queued int64
	}{
		{"p6-oldest", 100},
		{"p6-tie-a", 200},
		{"p6-newest", 300},
		{"p6-tie-z", 200},
	} {
		if _, err := writer.db.ExecContext(ctx, `INSERT INTO p6_reviews
			(task_id, source_task_id, source_database, status, queued_at) VALUES (?, ?, ?, 'queued', ?)`,
			row.id, "p5-archived", "source.sqlite", row.queued); err != nil {
			t.Fatal(err)
		}
	}
	claimed, err := writer.claim(ctx)
	if err != nil || claimed == nil || claimed.ID != "p6-oldest" {
		t.Fatalf("claim fixture task: %+v, %v", claimed, err)
	}
	replay := reviewResultForTest(claimed.SourceTaskID)
	completed, err := writer.finish(ctx, claimed.ID, replay, nil)
	if err != nil || completed == nil || !reflect.DeepEqual(completed.Result, &replay) {
		t.Fatalf("finish fixture task: %+v, %v", completed, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReadOnlyStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	for _, page := range []struct {
		offset, limit int
		ids           []string
		hasMore       bool
	}{
		{0, 2, []string{"p6-newest", "p6-tie-z"}, true},
		{2, 2, []string{"p6-tie-a", "p6-oldest"}, false},
		{4, 2, []string{}, false},
		{0, MaxHistoryLimit, []string{"p6-newest", "p6-tie-z", "p6-tie-a", "p6-oldest"}, false},
	} {
		tasks, hasMore, err := reader.ListHistory(ctx, page.offset, page.limit)
		if err != nil || hasMore != page.hasMore || len(tasks) != len(page.ids) {
			t.Fatalf("history offset %d limit %d: %+v, more=%v, %v", page.offset, page.limit, tasks, hasMore, err)
		}
		ids := make([]string, 0, len(tasks))
		for _, task := range tasks {
			ids = append(ids, task.ID)
			status, err := reader.Status(ctx, task.ID)
			if err != nil || !reflect.DeepEqual(task, status) {
				t.Fatalf("history versus status for %q: %+v versus %+v, %v", task.ID, task, status, err)
			}
			if task.ID == completed.ID && !reflect.DeepEqual(task, *completed) {
				t.Fatalf("history versus persisted result: %+v versus %+v", task, *completed)
			}
		}
		if !slices.Equal(ids, page.ids) {
			t.Fatalf("history order offset %d limit %d: got %v, want %v", page.offset, page.limit, ids, page.ids)
		}
	}
	for _, args := range [][2]int{{-1, 1}, {0, 0}, {0, -1}, {0, MaxHistoryLimit + 1}} {
		if _, _, err := reader.ListHistory(ctx, args[0], args[1]); err == nil {
			t.Fatalf("accepted invalid offset and limit %v", args)
		}
	}
	if _, err := reader.Status(ctx, "p6-unknown"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown review error: %v", err)
	}
	if _, err := reader.Cancel(ctx, "p6-newest"); err == nil {
		t.Fatal("read-only connection allowed an update")
	}
	assertHistoryFilesUnchanged(t, root, path, before)
}

func TestReadOnlyHistoryEmptyAndSeesLaterCommits(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "review.sqlite")
	writer := openReviewTestStore(t, path)
	reader, err := OpenReadOnlyStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if tasks, hasMore, err := reader.ListHistory(ctx, 0, 20); err != nil || tasks == nil || len(tasks) != 0 || hasMore {
		t.Fatalf("empty initialized P6 history: %+v, more=%v, %v", tasks, hasMore, err)
	}
	queued := enqueueReviewForTest(t, writer)
	if tasks, hasMore, err := reader.ListHistory(ctx, 0, 20); err != nil || hasMore || len(tasks) != 1 || !reflect.DeepEqual(tasks[0], queued) {
		t.Fatalf("history after another connection committed: %+v, more=%v, %v", tasks, hasMore, err)
	}
}

func TestReadOnlyStoreRejectsMissingAndWrongDatabases(t *testing.T) {
	ctx := t.Context()
	missingDir := filepath.Join(t.TempDir(), "missing")
	if store, err := OpenReadOnlyStore(ctx, filepath.Join(missingDir, "review.sqlite")); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "does not exist") {
		if store != nil {
			store.Close()
		}
		t.Fatalf("missing review database error: %v", err)
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opening missing review database created its parent: %v", err)
	}

	for _, test := range []struct {
		name   string
		create func(string) error
		want   string
	}{
		{"P5", func(path string) error {
			store, err := threatrun.OpenStore(ctx, path)
			if err != nil {
				return err
			}
			return store.Close()
		}, "not a P6 review database"},
		{"empty file", func(path string) error { return os.WriteFile(path, nil, 0600) }, "not an initialized P6 review database"},
		{"invalid SQLite", func(path string) error { return os.WriteFile(path, []byte("plain text"), 0600) }, "file is not a database"},
		{"missing schema", func(path string) error {
			db, err := openSQLite(path, "rwc")
			if err != nil {
				return err
			}
			defer db.Close()
			_, err = db.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", p6ApplicationID))
			return err
		}, "invalid P6 review schema"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "review.sqlite")
			if err := test.create(path); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if reader, err := OpenReadOnlyStore(t.Context(), path); err == nil || !strings.Contains(err.Error(), test.want) {
				if reader != nil {
					reader.Close()
				}
				t.Fatalf("invalid database error: got %v, want %q", err, test.want)
			}
			assertHistoryFilesUnchanged(t, root, path, before)
		})
	}
}

func assertHistoryFilesUnchanged(t *testing.T, root, path string, before []byte) {
	t.Helper()
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("read-only operation changed database contents: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("read-only operation created files: %v, %v", entries, err)
	}
}

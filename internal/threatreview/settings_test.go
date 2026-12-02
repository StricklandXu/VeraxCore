package threatreview

import (
	"path/filepath"
	"testing"
)

func TestSQLiteSettings(t *testing.T) {
	queue, err := OpenStore(t.Context(), filepath.Join(t.TempDir(), "review.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	settings, err := queue.SQLiteSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if settings.Version == "" || settings.JournalMode == "" || settings.Synchronous < 0 || settings.Synchronous > 3 || settings.BusyTimeoutMS != 5000 || settings.MaxOpenConnections != 0 {
		t.Fatalf("unexpected queue settings: %+v", settings)
	}
}

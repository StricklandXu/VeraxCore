package threatreviewweb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

func TestHistoryHandlerPagesAndEmptyStates(t *testing.T) {
	latest := sampleTask("p6-latest", threatreview.Completed)
	older := sampleTask("p6-older", threatreview.Running)
	older.QueuedAt = latest.QueuedAt.Add(-time.Minute)
	store := &memoryHistory{tasks: []threatreview.Task{latest, older}}
	h := testHandler(t, store)

	res := request(h, http.MethodGet, "/?limit=1")
	requireBody(t, res, http.StatusOK, latest.ID, latest.SourceTaskID, "completed", latest.QueuedAt.Format(time.RFC3339Nano),
		`href="/review?id=p6-latest"`, `href="/?limit=1&amp;page=2" rel="next"`)
	if strings.Contains(res.Body.String(), older.ID) || store.offset != 0 || store.limit != 1 {
		t.Fatalf("unexpected first page or store arguments offset=%d limit=%d", store.offset, store.limit)
	}
	res = request(h, http.MethodGet, "/?page=2&limit=1")
	requireBody(t, res, http.StatusOK, older.ID, "running", `href="/?limit=1&amp;page=1" rel="prev"`)
	if strings.Contains(res.Body.String(), latest.ID) || strings.Contains(res.Body.String(), `rel="next"`) || store.offset != 1 {
		t.Fatalf("unexpected last page or store offset=%d", store.offset)
	}
	requireBody(t, request(h, http.MethodGet, "/?page=3&limit=1"), http.StatusOK, "本页没有复核任务")
	store.tasks = nil
	requireBody(t, request(h, http.MethodGet, "/"), http.StatusOK, "暂无复核任务")
	if store.offset != 0 || store.limit != 20 {
		t.Fatalf("unexpected pagination defaults offset=%d limit=%d", store.offset, store.limit)
	}
}

func TestDetailHandlerOutcomeAndLifecycleStates(t *testing.T) {
	match := sampleTask("p6-match", threatreview.Completed)
	match.Result = &threatrun.ReplayedRun{
		StoredOutcome: "INSUFFICIENT_EVIDENCE", MatchesStored: true,
		Decision: threatrun.Decision{Outcome: "INSUFFICIENT_EVIDENCE", Reason: "archived evidence excluded", ReasonCode: "evidence_excluded"},
		VerifiedOriginals: []threatrun.EvidenceRef{
			{EvidenceID: "p5-http", Path: `C:\Users\Local User\evidence\wire.json`, SHA256: strings.Repeat("a", 64), Pointer: "#/http"},
		},
	}
	mismatch := sampleTask("p6-mismatch", threatreview.Completed)
	mismatch.Result = &threatrun.ReplayedRun{
		StoredOutcome: "CONFLICT", Decision: threatrun.Decision{
			Outcome: "CONFIRMED", Reason: "两份可比较的正证均表明该演示入口的 GET /debug 返回 HTTP 200 且正文包含演示标记。",
		},
	}
	failed := sampleTask("p6-failed", threatreview.Failed)
	failed.Error = "original evidence SHA-256 mismatch"
	queued := sampleTask("p6-queued", threatreview.Queued)
	running := sampleTask("p6-running", threatreview.Running)
	canceled := sampleTask("p6-canceled", threatreview.Canceled)
	h := testHandler(t, &memoryHistory{tasks: []threatreview.Task{match, mismatch, failed, queued, running, canceled}})

	res := request(h, http.MethodGet, "/review?id="+match.ID)
	requireBody(t, res, http.StatusOK, match.ID, match.SourceTaskID, "completed", "INSUFFICIENT_EVIDENCE", "matches_stored = true",
		"archived evidence excluded", "evidence_excluded", "p5-http", "wire.json", strings.Repeat("a", 64), "#/http")
	if strings.Contains(res.Body.String(), `C:\Users`) || strings.Contains(res.Body.String(), "暂无结果") {
		t.Fatalf("unexpected result body %q", res.Body.String())
	}
	requireBody(t, request(h, http.MethodGet, "/review?id="+mismatch.ID), http.StatusOK, "CONFLICT", "CONFIRMED", "不一致", "matches_stored = false", mismatch.Result.Decision.Reason)
	for _, task := range []threatreview.Task{failed, queued, running, canceled} {
		t.Run(string(task.Status), func(t *testing.T) {
			res := request(h, http.MethodGet, "/review?id="+task.ID)
			requireBody(t, res, http.StatusOK, task.ID, string(task.Status), "暂无结果")
			if strings.Contains(res.Body.String(), "matches_stored =") {
				t.Fatal("rendered a comparison without a result")
			}
			if task.Status == threatreview.Failed {
				requireBody(t, res, http.StatusOK, "失败诊断", task.Error)
			}
		})
	}
}

func TestHandlerEscapesSavedTextAndHidesPaths(t *testing.T) {
	const markup = `<script>alert("水 & 火")</script>`
	const filename = `<原件&样例>.json`
	const windowsPath = `C:\Users\Local User\Project Folder\secret.json`
	const posixPath = `/home/local user/Project Folder/secret.json`
	const uncPath = `\\local-host\shared folder\secret.json`
	task := sampleTask("p6-escaped", threatreview.Completed)
	task.SourceDatabase = windowsPath
	task.SourceTaskID = markup
	task.Result = &threatrun.ReplayedRun{
		StoredOutcome: markup,
		Decision: threatrun.Decision{
			Outcome: "CONFIRMED", Reason: markup, Expected: `original "` + posixPath + `"`,
			Details: []byte(`{"path":"/some/secret/path"}`),
		},
		VerifiedOriginals: []threatrun.EvidenceRef{
			{EvidenceID: markup, Path: "/outside/private dir/" + filename, SHA256: "fixture-digest", Pointer: "#/" + markup},
			{EvidenceID: "other-evidence", Path: "other.json", SHA256: "other-digest", Pointer: uncPath},
		},
	}
	failed := sampleTask("p6-escaped-error", threatreview.Failed)
	failed.Error = "original evidence unavailable: GetFileAttributesEx " + windowsPath + ": path was missing\n" +
		"open " + posixPath + ": permission denied\ncan't inspect " + uncPath + "\n" + markup +
		"\n<strong>C:\\Private Profile\\exposed.json</strong>"
	h := testHandler(t, &memoryHistory{tasks: []threatreview.Task{task, failed}})

	for _, target := range []string{"/", "/review?id=" + task.ID, "/review?id=" + failed.ID} {
		res := request(h, http.MethodGet, target)
		requireBody(t, res, http.StatusOK, html.EscapeString(markup))
		for _, forbidden := range []string{"<script>", "</script>", "Local User", "local user", "local-host", "shared folder", "Project Folder", "Private Profile", "/outside", "/some/secret/path"} {
			if strings.Contains(res.Body.String(), forbidden) {
				t.Fatalf("%s leaked %q", target, forbidden)
			}
		}
	}
	requireBody(t, request(h, http.MethodGet, "/review?id="+task.ID), http.StatusOK, html.EscapeString(filename), "#/"+html.EscapeString(markup))
	requireBody(t, request(h, http.MethodGet, "/review?id="+failed.ID), http.StatusOK, "[路径已隐藏]", "path was missing", "permission denied")
}

func TestHandlerRejectsInvalidRequests(t *testing.T) {
	store := &memoryHistory{}
	h := testHandler(t, store)

	for _, target := range []string{
		"/?page=0", "/?page=", "/?page=-1", "/?page=9223372036854775807&limit=2", "/?limit=101", "/?limit=1&limit=2", "/?page=%xy", "/?db=other.sqlite",
		"/review", "/review?id=", "/review?id=a&id=b", "/review?id=a&path=secret.json", "/review?id=%2Ftmp%2Fsecret.json", "/review?id=C%3A%5Csecret.json", "/styles.css?file=abc",
	} {
		t.Run(target, func(t *testing.T) {
			if res := request(h, http.MethodGet, target); res.Code != http.StatusBadRequest {
				t.Fatalf("got %d, want 400", res.Code)
			}
		})
	}
	if store.offset != 0 || store.limit != 0 || store.taskID != "" {
		t.Fatal("invalid requests reached the store")
	}
	requireBody(t, request(h, http.MethodGet, "/review?id=p6-missing"), http.StatusNotFound, "复核任务不存在")
	if res := request(h, http.MethodGet, "/evidence/secret.json"); res.Code != http.StatusNotFound {
		t.Fatalf("unregistered evidence route: %d", res.Code)
	}
	if res := request(h, http.MethodPost, "/review?id=p6-missing"); res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("non-GET method: %d", res.Code)
	}
	if res := request(h, http.MethodHead, "/"); res.Code != http.StatusOK || res.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %q", res.Code, res.Body.String())
	}
	res := request(h, http.MethodGet, "/styles.css")
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "text/css; charset=utf-8" || res.Body.Len() == 0 {
		t.Fatalf("stylesheet: %d, %v", res.Code, res.Header())
	}
	if !strings.Contains(res.Header().Get("Content-Security-Policy"), "default-src 'none'") || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing content or caching controls")
	}
	store.err = errors.New(`secret database C:\Users\private\p6.sqlite`)
	for _, target := range []string{"/", "/review?id=p6-unknown"} {
		res := request(h, http.MethodGet, target)
		requireBody(t, res, http.StatusInternalServerError, "请检查启动时指定的 P6 复核库")
		if strings.Contains(res.Body.String(), "secret database") {
			t.Fatal("database error leaked to response")
		}
	}
}

type memoryHistory struct {
	tasks         []threatreview.Task
	err           error
	offset, limit int
	taskID        string
}

func (m *memoryHistory) ListHistory(_ context.Context, offset, limit int) ([]threatreview.Task, bool, error) {
	m.offset, m.limit = offset, limit
	if m.err != nil || offset >= len(m.tasks) {
		return nil, false, m.err
	}
	end := min(len(m.tasks), offset+limit)
	return m.tasks[offset:end], end < len(m.tasks), nil
}

func (m *memoryHistory) Status(_ context.Context, id string) (threatreview.Task, error) {
	m.taskID = id
	if m.err != nil {
		return threatreview.Task{}, m.err
	}
	for _, task := range m.tasks {
		if task.ID == id {
			return task, nil
		}
	}
	return threatreview.Task{}, fmt.Errorf("review missing: %w", sql.ErrNoRows)
}

func sampleTask(id string, status threatreview.Status) threatreview.Task {
	return threatreview.Task{
		ID: id, SourceTaskID: "p5-source", Status: status,
		QueuedAt: time.Date(2026, time.November, 26, 13, 0, 0, 0, time.UTC),
	}
}

func testHandler(t *testing.T, store historyReader) http.Handler {
	t.Helper()
	h, err := newHandler(store)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func request(h http.Handler, method, target string) *httptest.ResponseRecorder {
	res := httptest.NewRecorder()
	h.ServeHTTP(res, httptest.NewRequest(method, target, nil))
	return res
}

func requireBody(t *testing.T, res *httptest.ResponseRecorder, status int, fragments ...string) {
	t.Helper()
	if res.Code != status {
		t.Fatalf("status %d, wanted %d, body %q", res.Code, status, res.Body.String())
	}
	for _, fragment := range fragments {
		if !strings.Contains(res.Body.String(), fragment) {
			t.Fatalf("missing %q in response %q", fragment, res.Body.String())
		}
	}
}

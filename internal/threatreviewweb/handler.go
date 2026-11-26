// Package threatreviewweb displays persisted P6 review records over local HTTP.
package threatreviewweb

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"veraxcore/internal/threatreview"
)

//go:embed templates.gohtml styles.css
var assets embed.FS

type historyReader interface {
	ListHistory(context.Context, int, int) ([]threatreview.Task, bool, error)
	Status(context.Context, string) (threatreview.Task, error)
}

type handler struct {
	store     historyReader
	templates *template.Template
	style     []byte
}

// NewHandler serves only persisted review history and detail pages.
func NewHandler(store *threatreview.Store) (http.Handler, error) {
	return newHandler(store)
}

func newHandler(store historyReader) (http.Handler, error) {
	templates, err := template.ParseFS(assets, "templates.gohtml")
	if err != nil {
		return nil, err
	}
	style, err := assets.ReadFile("styles.css")
	if err != nil {
		return nil, err
	}
	h := handler{store: store, templates: templates, style: style}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.history)
	mux.HandleFunc("GET /review", h.detail)
	mux.HandleFunc("GET /styles.css", h.styles)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	}), nil
}

type historyView struct {
	Rows             []historyRow
	Page, Limit      int
	PrevURL, NextURL string
}

type historyRow struct {
	ID, SourceID, Status, StatusClass string
	QueuedAt, StartedAt, FinishedAt   string
	DetailURL                         string
}

type detailView struct {
	historyRow
	Error  string
	Result *resultView
}

type resultView struct {
	StoredOutcome, Outcome, MatchLabel, MatchClass string
	ReasonCode, Reason, Expected, Observed         string
	MatchesStored                                  bool
	Evidence                                       []evidenceView
}

type evidenceView struct {
	ID, Filename, SHA256, Pointer string
}

type errorView struct {
	Title, Message string
}

const defaultLimit = 20

func (h handler) history(w http.ResponseWriter, r *http.Request) {
	params, ok := readQuery(r, "page", "limit")
	page, validPage := positiveInt(params.Get("page"), 1)
	limit, validLimit := positiveInt(params.Get("limit"), defaultLimit)
	if !ok || !validPage || !validLimit || limit > threatreview.MaxHistoryLimit || page > (math.MaxInt-1)/limit {
		h.showError(w, r, http.StatusBadRequest, "无效分页参数", "page 必须为正整数，limit 必须为 1 到 100，且每个参数只能填写一次。")
		return
	}
	tasks, more, err := h.store.ListHistory(r.Context(), (page-1)*limit, limit)
	if err != nil {
		h.showError(w, r, http.StatusInternalServerError, "无法读取复核历史", "请检查启动时指定的 P6 复核库。")
		return
	}
	view := historyView{Rows: make([]historyRow, 0, len(tasks)), Page: page, Limit: limit}
	for _, task := range tasks {
		view.Rows = append(view.Rows, makeHistoryRow(task))
	}
	if page > 1 {
		view.PrevURL = pageURL(page-1, limit)
	}
	if more {
		view.NextURL = pageURL(page+1, limit)
	}
	h.render(w, r, http.StatusOK, "history", view)
}

func (h handler) detail(w http.ResponseWriter, r *http.Request) {
	params, ok := readQuery(r, "id")
	id := params.Get("id")
	if !ok || !validTaskID(id) {
		h.showError(w, r, http.StatusBadRequest, "无效复核任务 ID", "请从复核历史选择一条记录，或提供一个有效的复核任务 ID。")
		return
	}
	task, err := h.store.Status(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		h.showError(w, r, http.StatusNotFound, "复核任务不存在", "当前复核库中没有该任务。")
		return
	}
	if err != nil {
		h.showError(w, r, http.StatusInternalServerError, "无法读取复核详情", "请检查启动时指定的 P6 复核库。")
		return
	}
	view := detailView{historyRow: makeHistoryRow(task), Error: hideAbsolutePaths(task.Error)}
	if task.Result != nil {
		result := task.Result
		view.Result = &resultView{
			StoredOutcome: hideAbsolutePaths(result.StoredOutcome), Outcome: hideAbsolutePaths(result.Decision.Outcome),
			ReasonCode: hideAbsolutePaths(result.Decision.ReasonCode), Reason: hideAbsolutePaths(result.Decision.Reason),
			Expected: hideAbsolutePaths(result.Decision.Expected), Observed: hideAbsolutePaths(result.Decision.Observed),
			MatchLabel: "不一致", MatchClass: "mismatch", MatchesStored: result.MatchesStored,
			Evidence: make([]evidenceView, 0, len(result.VerifiedOriginals)),
		}
		if result.MatchesStored {
			view.Result.MatchLabel, view.Result.MatchClass = "一致", "match"
		}
		for _, ref := range result.VerifiedOriginals {
			view.Result.Evidence = append(view.Result.Evidence, evidenceView{
				ID: hideAbsolutePaths(ref.EvidenceID), Filename: evidenceFilename(ref.Path),
				SHA256: hideAbsolutePaths(ref.SHA256), Pointer: hideAbsolutePaths(ref.Pointer),
			})
		}
	}
	h.render(w, r, http.StatusOK, "detail", view)
}

func (h handler) styles(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		h.showError(w, r, http.StatusBadRequest, "无效请求", "此页面资源无需参数。")
		return
	}
	writeResponse(w, r, http.StatusOK, "text/css; charset=utf-8", h.style)
}

func (h handler) showError(w http.ResponseWriter, r *http.Request, code int, title, message string) {
	h.render(w, r, code, "error", errorView{Title: title, Message: message})
}

func (h handler) render(w http.ResponseWriter, r *http.Request, code int, name string, view any) {
	var body bytes.Buffer
	if err := h.templates.ExecuteTemplate(&body, name, view); err != nil {
		http.Error(w, "无法显示页面。", http.StatusInternalServerError)
		return
	}
	writeResponse(w, r, code, "text/html; charset=utf-8", body.Bytes())
}

func writeResponse(w http.ResponseWriter, r *http.Request, code int, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func readQuery(r *http.Request, allowed ...string) (url.Values, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for key, values := range query {
		if !slices.Contains(allowed, key) || len(values) != 1 || values[0] == "" {
			return nil, false
		}
	}
	return query, true
}

func positiveInt(raw string, fallback int) (int, bool) {
	if raw == "" {
		return fallback, true
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n > 0
}

func pageURL(page, limit int) string {
	query := url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(limit)}}
	return "/?" + query.Encode()
}

func validTaskID(id string) bool {
	return id != "" && len(id) <= 128 && utf8.ValidString(id) && strings.IndexFunc(id, func(r rune) bool {
		return r == '/' || r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func makeHistoryRow(task threatreview.Task) historyRow {
	row := historyRow{
		ID: hideAbsolutePaths(task.ID), SourceID: hideAbsolutePaths(task.SourceTaskID),
		Status: hideAbsolutePaths(string(task.Status)), StatusClass: "unknown",
		QueuedAt: utcStamp(task.QueuedAt), StartedAt: utcStamp(task.StartedAt), FinishedAt: utcStamp(task.FinishedAt),
	}
	switch task.Status {
	case threatreview.Queued, threatreview.Running, threatreview.Completed, threatreview.Failed, threatreview.Canceled:
		row.StatusClass = string(task.Status)
	}
	if validTaskID(task.ID) {
		row.DetailURL = "/review?" + url.Values{"id": {task.ID}}.Encode()
	}
	return row
}

func utcStamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func evidenceFilename(original string) string {
	name := path.Base(strings.ReplaceAll(original, `\`, "/"))
	if name == "." || name == "/" {
		return ""
	}
	return name
}

const absolutePathStart = `(?:[a-z]:[/\\]|\\\\|file:/+|/)`

var (
	// os.PathError places the path between its operation and the final system error.
	pathErrorText    = regexp.MustCompile(`(?im)(\b(?:GetFileAttributesEx|FindFirstFile|CreateFile|lstat|stat|open|read) )` + absolutePathStart + `[^\r\n]*: `)
	absolutePathText = regexp.MustCompile(`(?im)(^|[\s"'(=,>\[【“：])` + absolutePathStart + `[^\r\n"'<>]*`)
)

func hideAbsolutePaths(text string) string {
	text = pathErrorText.ReplaceAllString(text, `${1}[路径已隐藏]: `)
	var safe strings.Builder
	for {
		match := absolutePathText.FindStringSubmatchIndex(text)
		if match == nil {
			safe.WriteString(text)
			return safe.String()
		}
		start := match[3]
		safe.WriteString(text[:start])
		if keepDemoRequestTarget(text[:start], text[start:]) {
			safe.WriteString("/debug")
			text = text[start+len("/debug"):]
			continue
		}
		safe.WriteString("[路径已隐藏]")
		text = text[match[1]:]
	}
}

// The saved P5 HTTP reason includes the public demo route as a request target.
func keepDemoRequestTarget(prefix, tail string) bool {
	if prefix != "GET " && !strings.HasSuffix(prefix, " GET ") {
		return false
	}
	rest, ok := strings.CutPrefix(tail, "/debug")
	next, _ := utf8.DecodeRuneInString(rest)
	return ok && (rest == "" || unicode.IsSpace(next) || next == '。')
}

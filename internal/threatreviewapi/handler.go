// Package threatreviewapi exposes local control of the persistent P6 queue.
package threatreviewapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"veraxcore/internal/jsoncheck"
	"veraxcore/internal/reviewdisplay"
	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

const collectionPath = "/api/reviews"

type handler struct {
	store          *threatreview.Store
	sourceDatabase string
}

func NewHandler(store *threatreview.Store, sourceDatabase string) http.Handler {
	return handler{store: store, sourceDatabase: sourceDatabase}
}

type acceptedReview struct {
	ID        string              `json:"task_id"`
	Status    threatreview.Status `json:"status"`
	StatusURL string              `json:"status_url"`
}

type reviewStatus struct {
	ID           string              `json:"task_id"`
	SourceTaskID string              `json:"source_task_id"`
	Status       threatreview.Status `json:"status"`
	QueuedAt     time.Time           `json:"queued_at"`
	StartedAt    time.Time           `json:"started_at,omitzero"`
	FinishedAt   time.Time           `json:"finished_at,omitzero"`
	WorkerPID    int                 `json:"worker_pid,omitempty"`
	Result       any                 `json:"result,omitempty"`
	Error        string              `json:"error,omitempty"`
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !localHost(r.Host) || (r.Method == http.MethodPost && r.Header.Get("Origin") != "" &&
		r.Header.Get("Origin") != "http://"+r.Host) {
		writeError(w, http.StatusForbidden, "local_origin_required", "Use the local loopback endpoint.")
		return
	}

	requestPath := r.URL.EscapedPath()
	if requestPath == collectionPath {
		if validateRequest(w, r, http.MethodPost, true) {
			h.submit(w, r)
		}
		return
	}
	id, found := strings.CutPrefix(requestPath, collectionPath+"/")
	id, cancel := strings.CutSuffix(id, "/cancel")
	if !found || strings.Contains(id, "/") {
		writeError(w, http.StatusNotFound, "route_not_found", "Review API endpoint does not exist.")
		return
	}
	id, err := url.PathUnescape(id)
	if err != nil || id == "." || id == ".." || !reviewdisplay.ValidTaskID(id) {
		writeError(w, http.StatusBadRequest, "invalid_review_id", "Provide a valid review task ID.")
		return
	}
	if cancel {
		if validateRequest(w, r, http.MethodPost, false) {
			h.cancel(w, r, id)
		}
		return
	}
	if validateRequest(w, r, http.MethodGet, false) {
		h.status(w, r, id)
	}
}

func localHost(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.EqualFold(host, "localhost") || net.ParseIP(strings.Trim(host, "[]")).IsLoopback()
}

func validateRequest(w http.ResponseWriter, r *http.Request, method string, allowBody bool) bool {
	switch {
	case r.Method != method:
		w.Header().Set("Allow", method)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use "+method+" for this endpoint.")
	case r.URL.RawQuery != "" || (!allowBody && r.ContentLength != 0):
		writeError(w, http.StatusBadRequest, "invalid_request", "This endpoint does not accept query parameters or an extra body.")
	default:
		return true
	}
	return false
}

func (h handler) submit(w http.ResponseWriter, r *http.Request) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Send an application/json body.")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Request body exceeds 4096 bytes.")
		return
	}
	var fields map[string]json.RawMessage
	var sourceID string
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(raw, &fields) != nil || len(fields) != 1 ||
		jsoncheck.RejectDuplicateKeys(raw) != nil || json.Unmarshal(fields["source_task_id"], &sourceID) != nil ||
		sourceID == "." || sourceID == ".." || !reviewdisplay.ValidTaskID(sourceID) {
		writeError(w, http.StatusBadRequest, "invalid_submission", "Send an object containing only a valid source_task_id.")
		return
	}

	resume := h.store.PauseClaims()
	defer resume()
	task, err := h.store.Submit(r.Context(), h.sourceDatabase, sourceID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "source_not_found", "P5 source task does not exist.")
	case errors.Is(err, threatreview.ErrSourceNotFinished):
		writeError(w, http.StatusConflict, "source_not_finished", "P5 source task has not finished archiving.")
	case err != nil:
		serverError(w, err)
	default:
		target := collectionPath + "/" + url.PathEscape(task.ID)
		w.Header().Set("Location", target)
		writeJSON(w, http.StatusAccepted, acceptedReview{ID: task.ID, Status: task.Status, StatusURL: target})
		// Release the local worker after handing the acknowledgment to HTTP.
		_ = http.NewResponseController(w).Flush()
	}
}

func (h handler) status(w http.ResponseWriter, r *http.Request, id string) {
	task, err := h.store.Status(r.Context(), id)
	writeTask(w, task, err)
}

func (h handler) cancel(w http.ResponseWriter, r *http.Request, id string) {
	task, err := h.store.Cancel(r.Context(), id)
	writeTask(w, task, err)
}

func writeTask(w http.ResponseWriter, task threatreview.Task, err error) {
	var conflict *threatreview.CancelConflictError
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "review_not_found", "Review task does not exist.")
	case errors.As(err, &conflict):
		writeError(w, http.StatusConflict, "review_finished", conflict.Error()+".")
	case err != nil:
		serverError(w, err)
	default:
		view := reviewStatus{
			ID: reviewdisplay.HideAbsolutePaths(task.ID), SourceTaskID: reviewdisplay.HideAbsolutePaths(task.SourceTaskID),
			Status: task.Status, QueuedAt: task.QueuedAt, StartedAt: task.StartedAt, FinishedAt: task.FinishedAt,
			WorkerPID: task.WorkerPID, Error: reviewdisplay.HideAbsolutePaths(task.Error),
		}
		if task.Result != nil {
			result, err := ResultView(task.Result)
			if err != nil {
				serverError(w, err)
				return
			}
			view.Result = result
		}
		writeJSON(w, http.StatusOK, view)
	}
}

// ResultView returns the HTTP representation of a replayed result, with local paths redacted.
func ResultView(result *threatrun.ReplayedRun) (any, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var view any
	if err := decoder.Decode(&view); err != nil {
		return nil, err
	}
	return redactValue("", view), nil
}

// Decision details contain nested admitted and excluded archive references.
// Redact the whole result, preserving the CLI's field names and JSON pointers.
func redactValue(key string, value any) any {
	switch value := value.(type) {
	case map[string]any:
		for name, member := range value {
			value[name] = redactValue(name, member)
		}
	case []any:
		for i, member := range value {
			value[i] = redactValue(key, member)
		}
	case string:
		if key == "path" {
			return reviewdisplay.EvidenceFilename(value)
		}
		return reviewdisplay.HideAbsolutePaths(value)
	}
	return value
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("review API: %v", err)
	writeError(w, http.StatusInternalServerError, "review_store_error", "Unable to access review data.")
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

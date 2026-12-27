package agent

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed web/index.html
var dashFS embed.FS

const maxCaptureBytes = 64 * 1024 // 64 KiB cap per captured body

type reqSummary struct {
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	DurationMs int64     `json:"durationMs"`
	Replayed   bool      `json:"replayed,omitempty"`
}

type reqRecord struct {
	ID          uint64              `json:"id"`
	Time        time.Time           `json:"time"`
	Method      string              `json:"method"`
	Path        string              `json:"path"`
	Status      int                 `json:"status"`
	DurationMs  int64               `json:"durationMs"`
	ReqHeaders  map[string][]string `json:"reqHeaders,omitempty"`
	ReqBody     string              `json:"reqBody,omitempty"`
	ReqTrunc    bool                `json:"reqTruncated,omitempty"`
	RespHeaders map[string][]string `json:"respHeaders,omitempty"`
	RespBody    string              `json:"respBody,omitempty"`
	RespTrunc   bool                `json:"respTruncated,omitempty"`
	Replayed    bool                `json:"replayed,omitempty"`

	// Unexported raw request fields preserved in memory so local Replay sends
	// exact headers (e.g. webhook HMAC signatures) and bytes to localhost.
	rawReqHeaders http.Header
	rawReqBody    []byte
}

func (r reqRecord) summary() reqSummary {
	return reqSummary{
		ID:         r.ID,
		Time:       r.Time,
		Method:     r.Method,
		Path:       r.Path,
		Status:     r.Status,
		DurationMs: r.DurationMs,
		Replayed:   r.Replayed,
	}
}

type metaResponse struct {
	URL       string     `json:"url,omitempty"`
	Local     string     `json:"local"`
	Protected bool       `json:"protected"`
	Connected bool       `json:"connected"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// inspector keeps a bounded, in-memory ring of recent requests for the
// local dashboard.
type inspector struct {
	mu      sync.RWMutex
	max     int
	nextID  uint64
	records []reqRecord
}

func newInspector(max int) *inspector { return &inspector{max: max} }

func (i *inspector) record(r reqRecord) reqRecord {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.nextID++
	r.ID = i.nextID
	i.records = append(i.records, r)
	if len(i.records) > i.max {
		i.records = i.records[len(i.records)-i.max:]
	}
	return r
}

// summaries returns lightweight request summaries, newest first.
func (i *inspector) summaries() []reqSummary {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]reqSummary, len(i.records))
	for idx, rec := range i.records {
		out[len(i.records)-1-idx] = rec.summary()
	}
	return out
}

func (i *inspector) get(id uint64) (reqRecord, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for idx := len(i.records) - 1; idx >= 0; idx-- {
		if i.records[idx].ID == id {
			return i.records[idx], true
		}
	}
	return reqRecord{}, false
}

func (i *inspector) clear() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.records = nil
}

var redactedHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
}

func sanitizeHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		if _, sensitive := redactedHeaders[strings.ToLower(k)]; sensitive {
			out[k] = []string{"[redacted]"}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func formatBodyPreview(b []byte, contentType string) string {
	if len(b) == 0 {
		return ""
	}
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") || strings.Contains(ct, "octet-stream") ||
		!utf8.Valid(b) {
		return fmt.Sprintf("[binary payload: %d bytes]", len(b))
	}
	return string(b)
}

func (a *Agent) replayRequest(ctx context.Context, id uint64) (reqRecord, int, error) {
	orig, ok := a.insp.get(id)
	if !ok {
		return reqRecord{}, http.StatusNotFound, errors.New("request not found")
	}
	if orig.ReqTrunc {
		return reqRecord{}, http.StatusBadRequest, errors.New("cannot replay request with truncated body (>64 KiB)")
	}

	target, err := url.Parse(orig.Path)
	if err != nil {
		return reqRecord{}, http.StatusBadRequest, fmt.Errorf("invalid path %q: %w", orig.Path, err)
	}
	fullURL := a.localURL.ResolveReference(target)

	var bodyReader io.Reader
	if len(orig.rawReqBody) > 0 {
		bodyReader = bytes.NewReader(orig.rawReqBody)
	}
	req, err := http.NewRequestWithContext(ctx, orig.Method, fullURL.String(), bodyReader)
	if err != nil {
		return reqRecord{}, http.StatusInternalServerError, err
	}
	for k, vals := range orig.rawReqHeaders {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Host = a.localURL.Host

	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		rec := a.insp.record(reqRecord{
			Time:          start,
			Method:        orig.Method,
			Path:          orig.Path,
			Status:        http.StatusBadGateway,
			DurationMs:    time.Since(start).Milliseconds(),
			ReqHeaders:    orig.ReqHeaders,
			ReqBody:       orig.ReqBody,
			RespBody:      fmt.Sprintf("devnat replay error: %v", err),
			Replayed:      true,
			rawReqHeaders: orig.rawReqHeaders.Clone(),
			rawReqBody:    append([]byte(nil), orig.rawReqBody...),
		})
		return rec, http.StatusBadGateway, nil
	}
	defer resp.Body.Close()

	limited, _ := io.ReadAll(io.LimitReader(resp.Body, maxCaptureBytes+1))
	respTrunc := false
	if len(limited) > maxCaptureBytes {
		limited = limited[:maxCaptureBytes]
		respTrunc = true
	}

	rec := a.insp.record(reqRecord{
		Time:          start,
		Method:        orig.Method,
		Path:          orig.Path,
		Status:        resp.StatusCode,
		DurationMs:    time.Since(start).Milliseconds(),
		ReqHeaders:    orig.ReqHeaders,
		ReqBody:       orig.ReqBody,
		RespHeaders:   sanitizeHeaders(resp.Header),
		RespBody:      formatBodyPreview(limited, resp.Header.Get("Content-Type")),
		RespTrunc:     respTrunc,
		Replayed:      true,
		rawReqHeaders: orig.rawReqHeaders.Clone(),
		rawReqBody:    append([]byte(nil), orig.rawReqBody...),
	})
	return rec, http.StatusOK, nil
}

func (a *Agent) serveDashboard(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/requests", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(a.insp.summaries())
		case http.MethodDelete:
			a.insp.clear()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/requests/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/requests/")
		if strings.HasSuffix(rest, "/replay") {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			idStr := strings.TrimSuffix(rest, "/replay")
			id, err := strconv.ParseUint(idStr, 10, 64)
			if err != nil {
				http.Error(w, "invalid request id", http.StatusBadRequest)
				return
			}
			rec, code, err := a.replayRequest(r.Context(), id)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(rec)
			return
		}

		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id, err := strconv.ParseUint(rest, 10, 64)
		if err != nil {
			http.Error(w, "invalid request id", http.StatusBadRequest)
			return
		}
		rec, ok := a.insp.get(id)
		if !ok {
			http.Error(w, "request not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rec)
	})
	mux.HandleFunc("/api/meta", func(w http.ResponseWriter, r *http.Request) {
		pubURL, exp, connected := a.getMeta()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metaResponse{
			URL:       pubURL,
			Local:     a.cfg.Local,
			Protected: a.cfg.Password != "",
			Connected: connected,
			ExpiresAt: exp,
		})
	})
	if sub, err := fs.Sub(dashFS, "web"); err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}

	srv := &http.Server{
		Addr:              a.cfg.Dashboard,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("dashboard stopped: %v", err)
	}
}

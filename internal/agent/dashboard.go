package agent

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"sync"
	"time"
)

//go:embed web/index.html
var dashFS embed.FS

type reqRecord struct {
	Time       time.Time `json:"time"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	DurationMs int64     `json:"durationMs"`
}

type metaResponse struct {
	URL       string     `json:"url,omitempty"`
	Local     string     `json:"local"`
	Protected bool       `json:"protected"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// inspector keeps a bounded, in-memory ring of recent requests for the
// local dashboard.
type inspector struct {
	mu      sync.RWMutex
	max     int
	records []reqRecord
}

func newInspector(max int) *inspector { return &inspector{max: max} }

func (i *inspector) record(r reqRecord) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.records = append(i.records, r)
	if len(i.records) > i.max {
		i.records = i.records[len(i.records)-i.max:]
	}
}

// snapshot returns recent requests, newest first.
func (i *inspector) snapshot() []reqRecord {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]reqRecord, len(i.records))
	copy(out, i.records)
	for l, r := 0, len(out)-1; l < r; l, r = l+1, r-1 {
		out[l], out[r] = out[r], out[l]
	}
	return out
}

func (a *Agent) serveDashboard(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/requests", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.insp.snapshot())
	})
	mux.HandleFunc("/api/meta", func(w http.ResponseWriter, r *http.Request) {
		pubURL, exp := a.getMeta()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metaResponse{
			URL:       pubURL,
			Local:     a.cfg.Local,
			Protected: a.cfg.Password != "",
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

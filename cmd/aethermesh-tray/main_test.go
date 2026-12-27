package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Loki-616MU/aethermesh/cmd/internal/api"
)

func TestWatchHealth(t *testing.T) {
	var tunnel atomic.Value
	tunnel.Store("HEALTHY")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case tunnel.Load() == "":
			http.Error(w, "gone", http.StatusServiceUnavailable)
		case strings.HasSuffix(r.URL.Path, "/health"):
			w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(r.URL.Path, "/tunnels"):
			w.Write([]byte(`[{"status":"` + tunnel.Load().(string) + `"}]`))
		default:
			w.Write([]byte(`[]`))
		}
	}))
	defer srv.Close()
	client, err := api.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type report struct {
		health health
		alert  bool
	}
	reports := make(chan report, 10)
	go watchHealth(ctx, client, 5*time.Millisecond, func(s state, alert bool) { reports <- report{s.health, alert} })
	for _, step := range []struct {
		tunnel string
		want   report
	}{
		{"HEALTHY", report{healthy, false}}, // the first report is never an alert
		{"DOWN", report{degraded, true}},
		{"", report{offline, true}},
		{"UP", report{healthy, true}},
	} {
		tunnel.Store(step.tunnel)
		select {
		case got := <-reports:
			if got != step.want {
				t.Fatalf("tunnel %q: got %+v, want %+v", step.tunnel, got, step.want)
			}
		case <-ctx.Done():
			t.Fatalf("tunnel %q: no report", step.tunnel)
		}
	}
}

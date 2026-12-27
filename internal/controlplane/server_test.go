package controlplane

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/reconciler"
	"github.com/Loki-616MU/aethermesh/internal/store"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

func TestServerSitesCollisionsServicesMetricsAndSSE(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/mesh.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	broker := NewSSEBroker(st)
	rec := reconciler.New(st, nil, broker, reconciler.Config{})
	srv := NewServer(st, rec, broker, nil, Config{})

	post := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}

	// Register two overlapping sites (first with explicit site_index=1, second auto-allocated)
	w1 := post("/api/v1/sites", `{"name":"site-a","ipv4_cidr":"10.10.0.0/16","underlay_ip":"192.0.2.1","site_index":1}`)
	if w1.Code != http.StatusOK {
		t.Fatalf("site-a status=%d body=%s", w1.Code, w1.Body.String())
	}
	var siteA types.Site
	if err := json.Unmarshal(w1.Body.Bytes(), &siteA); err != nil {
		t.Fatal(err)
	}

	w2 := post("/api/v1/sites", `{"name":"site-b","ipv4_cidr":"10.10.1.0/24","underlay_ip":"192.0.2.2"}`)
	if w2.Code != http.StatusOK {
		t.Fatalf("site-b status=%d body=%s", w2.Code, w2.Body.String())
	}
	var siteB types.Site
	if err := json.Unmarshal(w2.Body.Bytes(), &siteB); err != nil {
		t.Fatal(err)
	}
	if siteA.SiteIndex != 1 || siteB.SiteIndex != 2 {
		t.Fatalf("expected site indices 1 and 2, got %d and %d", siteA.SiteIndex, siteB.SiteIndex)
	}

	// Verify collision & auto-created tunnel
	cs, err := st.ListCollisions(context.Background())
	if err != nil || len(cs) != 1 || !cs[0].Resolved {
		t.Fatalf("expected 1 resolved collision, got %+v err=%v", cs, err)
	}
	ts, err := st.ListTunnels(context.Background())
	if err != nil || len(ts) != 1 {
		t.Fatalf("expected 1 tunnel, got %+v err=%v", ts, err)
	}

	// Register two services on site-a and ensure distinct CLAT IPs
	sw1 := post("/api/v1/services", `{"fqdn":"db.site-a.aethermesh.internal","site_id":"`+siteA.ID+`","local_ipv4":"10.10.1.10","port":5432}`)
	if sw1.Code != http.StatusOK {
		t.Fatalf("svc1 failed: %d %s", sw1.Code, sw1.Body.String())
	}
	sw2 := post("/api/v1/services", `{"fqdn":"api.site-a.aethermesh.internal","site_id":"`+siteA.ID+`","local_ipv4":"10.10.1.11","port":8080}`)
	if sw2.Code != http.StatusOK {
		t.Fatalf("svc2 failed: %d %s", sw2.Code, sw2.Body.String())
	}
	var s1, s2 types.ServiceRecord
	_ = json.Unmarshal(sw1.Body.Bytes(), &s1)
	_ = json.Unmarshal(sw2.Body.Bytes(), &s2)
	if s1.CLATIPv4 == s2.CLATIPv4 {
		t.Fatalf("expected distinct CLAT IPs, got %s and %s", s1.CLATIPv4, s2.CLATIPv4)
	}

	// Check /metrics
	mr := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mw := httptest.NewRecorder()
	srv.ServeHTTP(mw, mr)
	if mw.Code != http.StatusOK || !strings.Contains(mw.Body.String(), "aethermesh_sites_total 2") {
		t.Fatalf("unexpected metrics response: %d %s", mw.Code, mw.Body.String())
	}

	// Check SSE stream over real httptest server
	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, tsrv.URL+"/api/v1/events/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	go func() {
		time.Sleep(50 * time.Millisecond)
		broker.PublishEvent(types.SeverityInfo, "test", "sse-ping")
	}()

	scanner := bufio.NewScanner(resp.Body)
	gotEvent := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "sse-ping") {
			gotEvent = true
			break
		}
	}
	if !gotEvent {
		t.Fatalf("expected SSE event sse-ping, got none (err=%v)", scanner.Err())
	}
}

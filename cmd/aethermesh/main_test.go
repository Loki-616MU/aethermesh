package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

func fakeAPI(t *testing.T) (url string, posted map[string]string) {
	t.Helper()
	posted = map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"id":"id-1","name":"hq","ipv4_cidr":"10.0.0.0/24"},{"id":"id-2","name":"evil\u001b[2J"}]`))
	})
	mux.HandleFunc("POST /api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		var req types.RegisterServiceRequest
		json.NewDecoder(r.Body).Decode(&req)
		posted["site"] = req.SiteID
		json.NewEncoder(w).Encode(types.ServiceRecord{FQDN: req.FQDN, SiteID: req.SiteID, LocalIPv4: req.LocalIPv4})
	})
	mux.HandleFunc("GET /api/v1/tunnels", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "database is locked", http.StatusInternalServerError)
	})
	mux.HandleFunc("GET /api/v1/events/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("data: {\"severity\":\"WARN\",\"component\":\"dns64\",\"message\":\"hello\"}\n\n"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, posted
}

func cli(url string, args ...string) (string, error) {
	var out, errOut bytes.Buffer
	err := run(context.Background(), append([]string{"--api", url}, args...), &out, &errOut)
	return out.String(), err
}

func TestCommands(t *testing.T) {
	url, posted := fakeAPI(t)
	out, err := cli(url, "sites")
	if err != nil || !strings.Contains(out, "10.0.0.0/24") {
		t.Errorf("sites: %q, %v", out, err)
	}
	if strings.Contains(out, "\x1b") {
		t.Error("terminal escape sequence passed through")
	}
	if out, err = cli(url, "--json", "sites", "list"); err != nil || !json.Valid([]byte(out)) {
		t.Errorf("json: %q, %v", out, err)
	}
	out, err = cli(url, "services", "add", "--fqdn", "a.aethermesh.internal", "--site", "hq", "--local-ipv4", "10.0.0.5")
	if err != nil || posted["site"] != "id-1" || !strings.Contains(out, "hq") {
		t.Errorf("services add: site %q, %q, %v", posted["site"], out, err)
	}
	if _, err = cli(url, "services", "add", "--fqdn", "a", "--site", "nowhere", "--local-ipv4", "10.0.0.5"); err == nil {
		t.Error("unknown site accepted")
	}
	if _, err = cli(url, "tunnels"); err == nil || !strings.Contains(err.Error(), "database is locked") {
		t.Errorf("server error lost: %v", err)
	}
	if out, _ = cli(url, "events", "--follow"); !strings.Contains(out, "hello") {
		t.Errorf("events: %q", out)
	}
	if out, err = cli("http://127.0.0.1:1", "keygen"); err != nil || len(strings.Fields(out)) != 6 {
		t.Errorf("keygen must work offline: %q, %v", out, err)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"fly"}, {"sites", "remove"}, {"sites", "add", "--name", "x"}, {"status", "extra"}, {"sites", "list", "--bogus"}} {
		if _, err := cli("http://127.0.0.1:1", args...); !errors.As(err, new(usageError)) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

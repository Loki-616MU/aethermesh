package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Loki-616MU/aethermesh/cmd/internal/api"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

func TestParseConfigPriority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	text := "# comment\n---\nsite_name: \"HQ: main\" # note\nipv4-cidr: 10.1.0.0/16\r\nunderlay-ip: '192.0.2.1'\ndb: C:\\data\\a.db\ndataplane: mock\nmetrics:\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	c, warning, err := parseConfig([]string{"--config", path, "--ipv4-cidr", "10.2.0.0/16"}, io.Discard)
	if err != nil || warning != "" {
		t.Fatal(err, warning)
	}
	if c.siteName != "HQ: main" || c.ipv4CIDR != "10.2.0.0/16" || c.underlayIP != "192.0.2.1" || c.db != `C:\data\a.db` || c.metrics != "" {
		t.Fatalf("got %+v", c)
	}
	for name, bad := range map[string]string{
		"unknown key": "sitename: x", "nested": "a:\n  b: c", "duplicate": "mtu: 1400\nmtu: 1300", "list": "dns-upstream: [a]", "type": "mtu: big", "no space": "mtu:1400",
	} {
		os.WriteFile(path, []byte(bad), 0o600)
		if _, _, err := parseConfig([]string{"--config", path}, io.Discard); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, warning, err := parseConfig([]string{"--config", path + ".missing"}, io.Discard); err != nil || warning == "" {
		t.Errorf("missing file: warning %q, err %v", warning, err)
	}
	if _, _, err := parseConfig([]string{"--dataplane", "magic"}, io.Discard); err == nil {
		t.Error("unknown dataplane accepted")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// startDaemon runs the whole daemon in mock mode. stop ends it and returns
// serve's error.
func startDaemon(t *testing.T, dir string, args ...string) (client *api.Client, metrics string, stop func() error) {
	t.Helper()
	listen, metrics := freeAddr(t), freeAddr(t)
	args = append([]string{"--dataplane", "mock", "--db", filepath.Join(dir, "a.db"), "--key-file", filepath.Join(dir, "key"), "--listen", listen, "--metrics", metrics}, args...)
	c, _, err := parseConfig(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- serve(ctx, c, slog.New(slog.DiscardHandler), func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("daemon stopped: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("daemon not ready")
	}
	client, err = api.New("http://" + listen)
	if err != nil {
		t.Fatal(err)
	}
	return client, metrics, func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("daemon did not stop")
			return nil
		}
	}
}

func TestDaemon(t *testing.T) {
	dir := t.TempDir()
	client, metrics, stop := startDaemon(t, dir, "--site-name", "hq", "--ipv4-cidr", "10.0.0.0/24")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	branch, err := client.AddSite(ctx, types.RegisterSiteRequest{Name: "branch", IPv4CIDR: "10.0.0.0/24", UnderlayIP: "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := client.AddService(ctx, types.RegisterServiceRequest{FQDN: "db.aethermesh.internal", SiteID: branch.ID, LocalIPv4: "10.0.0.5", Port: 5432})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(svc.NAT64IPv6, strings.TrimSuffix(branch.NAT64Prefix, "/96")) {
		t.Errorf("service %+v not in %s", svc, branch.NAT64Prefix)
	}
	s, err := client.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.Sites != 2 || s.Collisions != 1 || s.Tunnels != 1 || s.Healthy != 1 || s.LocalSiteID == "" {
		t.Errorf("summary %+v", s)
	}

	for url, want := range map[string]string{client.URL(): "<", "http://" + metrics + "/metrics": "aethermesh_sites_total 2"} {
		resp, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), want) {
			t.Errorf("%s: %s %.80q", url, resp.Status, b)
		}
	}
	// A web page the user happens to visit must not be able to change the mesh.
	req, _ := http.NewRequest(http.MethodPost, client.URL()+"api/v1/reconcile", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site POST: %v %v", resp, err)
	}

	// Shutdown must not wait for open event streams.
	following := make(chan error, 1)
	go func() { following <- client.Follow(ctx, func(types.Event) {}) }()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("shutdown took %v", d)
	}
	<-following

	// A restart finds the same site again.
	client, _, stop = startDaemon(t, dir, "--site-name", "hq")
	if again, err := client.Summary(ctx); err != nil || again.LocalSiteID != s.LocalSiteID || again.Sites != 2 {
		t.Errorf("after restart: %+v, %v", again, err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	// With another key this host would claim an identity it cannot prove.
	if err := os.Remove(filepath.Join(dir, "key")); err != nil {
		t.Fatal(err)
	}
	c, _, err := parseConfig([]string{"--dataplane", "mock", "--site-name", "hq", "--db", filepath.Join(dir, "a.db"), "--key-file", filepath.Join(dir, "key"), "--listen", freeAddr(t), "--metrics", ""}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := serve(ctx, c, slog.New(slog.DiscardHandler), func() {}); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Errorf("changed key: %v", err)
	}
}

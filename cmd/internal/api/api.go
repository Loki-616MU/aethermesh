// Package api is the client for aethermeshd's HTTP API, shared by the CLI and
// the tray companion.
package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

// DefaultURL is where aethermeshd listens unless configured otherwise.
const DefaultURL = "http://127.0.0.1:8080"

// URLFromEnv returns $AETHERMESH_API or DefaultURL.
func URLFromEnv() string {
	if v := os.Getenv("AETHERMESH_API"); v != "" {
		return v
	}
	return DefaultURL
}

// Client talks to one daemon.
type Client struct {
	base string
	http *http.Client
}

// New returns a client for the daemon at base.
func New(base string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid API address %q (want http://host:port)", base)
	}
	return &Client{base: strings.TrimRight(base, "/"), http: &http.Client{}}, nil
}

// URL returns the dashboard's address.
func (c *Client) URL() string { return c.base + "/" }

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.send(ctx, method, path, in)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("unexpected response from %s: %w", c.base, err)
	}
	return nil
}

func (c *Client) send(ctx context.Context, method, path string, in any) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach aethermeshd at %s: %w", c.base, err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("aethermeshd: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return resp, nil
}

func get[T any](ctx context.Context, c *Client, path string) (v T, err error) {
	return v, c.do(ctx, http.MethodGet, path, nil, &v)
}

// Health is the daemon's self-description.
type Health struct {
	OK          bool   `json:"ok"`
	LocalSiteID string `json:"local_site_id"`
}

func (c *Client) Health(ctx context.Context) (Health, error) {
	return get[Health](ctx, c, "/api/v1/health")
}
func (c *Client) Sites(ctx context.Context) ([]types.Site, error) {
	return get[[]types.Site](ctx, c, "/api/v1/sites")
}
func (c *Client) Services(ctx context.Context) ([]types.ServiceRecord, error) {
	return get[[]types.ServiceRecord](ctx, c, "/api/v1/services")
}
func (c *Client) Collisions(ctx context.Context) ([]types.Collision, error) {
	return get[[]types.Collision](ctx, c, "/api/v1/collisions")
}
func (c *Client) Tunnels(ctx context.Context) ([]types.Tunnel, error) {
	return get[[]types.Tunnel](ctx, c, "/api/v1/tunnels")
}
func (c *Client) Events(ctx context.Context) ([]types.Event, error) {
	return get[[]types.Event](ctx, c, "/api/v1/events")
}

// AddSite registers a site.
func (c *Client) AddSite(ctx context.Context, r types.RegisterSiteRequest) (site types.Site, err error) {
	return site, c.do(ctx, http.MethodPost, "/api/v1/sites", r, &site)
}

// AddService registers a service.
func (c *Client) AddService(ctx context.Context, r types.RegisterServiceRequest) (svc types.ServiceRecord, err error) {
	return svc, c.do(ctx, http.MethodPost, "/api/v1/services", r, &svc)
}

// Reconcile asks the daemon to reconcile now.
func (c *Client) Reconcile(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/reconcile", nil, nil)
}

// Follow calls fn for each new event until ctx ends or the stream breaks.
func (c *Client) Follow(ctx context.Context, fn func(types.Event)) error {
	resp, err := c.send(ctx, http.MethodGet, "/api/v1/events/stream", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		var e types.Event
		if err := json.Unmarshal([]byte(strings.TrimSpace(data)), &e); err != nil {
			return fmt.Errorf("malformed event: %w", err)
		}
		fn(e)
	}
	if ctx.Err() != nil {
		return nil
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return fmt.Errorf("aethermeshd closed the event stream")
}

// Summary condenses the mesh's state to one line.
type Summary struct {
	LocalSiteID string `json:"local_site_id"`
	Sites       int    `json:"sites"`
	Services    int    `json:"services"`
	Collisions  int    `json:"collisions"`
	Tunnels     int    `json:"tunnels"`
	Healthy     int    `json:"healthy_tunnels"`
}

// Degraded reports whether any tunnel needs attention.
func (s Summary) Degraded() bool { return s.Healthy < s.Tunnels }

func (s Summary) String() string {
	return fmt.Sprintf("%d/%d tunnels healthy, %d sites", s.Healthy, s.Tunnels, s.Sites)
}

// Summary collects a Summary.
func (c *Client) Summary(ctx context.Context) (Summary, error) {
	h, err := c.Health(ctx)
	if err != nil {
		return Summary{}, err
	}
	sites, err := c.Sites(ctx)
	if err != nil {
		return Summary{}, err
	}
	services, err := c.Services(ctx)
	if err != nil {
		return Summary{}, err
	}
	collisions, err := c.Collisions(ctx)
	if err != nil {
		return Summary{}, err
	}
	tunnels, err := c.Tunnels(ctx)
	if err != nil {
		return Summary{}, err
	}
	s := Summary{LocalSiteID: h.LocalSiteID, Sites: len(sites), Services: len(services), Collisions: len(collisions), Tunnels: len(tunnels)}
	for _, t := range tunnels {
		if t.Status == types.TunnelHealthy || t.Status == types.TunnelUp {
			s.Healthy++
		}
	}
	return s, nil
}

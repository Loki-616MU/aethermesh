//go:build linux

package nat64

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

type recorder struct {
	cmds []string
	fail string
}

func (r *recorder) run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	r.cmds = append(r.cmds, cmd)
	if r.fail != "" && strings.Contains(cmd, r.fail) {
		return []byte("boom"), errors.New("exit status 1")
	}
	return nil, nil
}

func TestJoolLifecycle(t *testing.T) {
	r := &recorder{}
	j := newJool("wg0", slog.New(slog.DiscardHandler), r.run)
	cfg := testConfig("1")
	cfg.Pool4 = netip.MustParsePrefix("192.0.2.0/28")
	if err := j.Configure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"jool instance add aethermesh --netfilter --pool6 fd42:8f1c:1:64::/96",
		"jool -i aethermesh pool4 add --tcp 192.0.2.0/28 61001-65535",
		"ip6tables -t mangle -A FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1340",
	} {
		if !slices.Contains(r.cmds, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(r.cmds, "\n"))
		}
	}
	r.cmds = nil
	if err := j.Configure(context.Background(), cfg); err != nil || len(r.cmds) != 0 {
		t.Errorf("unchanged config ran %v (err %v)", r.cmds, err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.cmds, "jool instance remove aethermesh") {
		t.Errorf("not removed: %v", r.cmds)
	}
}

func TestJoolRollsBackOnFailure(t *testing.T) {
	r := &recorder{fail: "TCPMSS"}
	j := newJool("wg0", slog.New(slog.DiscardHandler), r.run)
	err := j.Configure(context.Background(), testConfig("1"))
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	if last := r.cmds[len(r.cmds)-1]; last != "jool instance remove aethermesh" {
		t.Errorf("last command %q", last)
	}
	if j.active {
		t.Error("marked active after failure")
	}
}

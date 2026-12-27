package dns64

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

func svc(fqdn, clat string) types.ServiceRecord {
	return types.ServiceRecord{FQDN: fqdn, LocalIPv4: "10.0.0.5", NAT64IPv6: "fd42:8f1c:2:64::a00:5", CLATIPv4: clat}
}

func newServer(t *testing.T, cfg Config, services ...types.ServiceRecord) *Server {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(services); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func listen(t *testing.T, s *Server) string {
	t.Helper()
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	return s.servers[0].PacketConn.LocalAddr().String()
}

func ask(t *testing.T, network, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	resp, _, err := (&dns.Client{Net: network}).Exchange(new(dns.Msg).SetQuestion(name, qtype), addr)
	if err != nil {
		t.Fatalf("%s %s: %v", network, name, err)
	}
	return resp
}

func TestAnswers(t *testing.T) {
	addr := listen(t, newServer(t, Config{},
		svc("db.site-b.aethermesh.internal", "198.18.0.1"), svc("Pure6.aethermesh.internal", "")))
	cases := []struct {
		name  string
		qtype uint16
		rcode int
		want  string
	}{
		{"db.site-b.aethermesh.internal.", dns.TypeAAAA, dns.RcodeSuccess, "fd42:8f1c:2:64::a00:5"},
		{"DB.Site-B.AetherMesh.Internal.", dns.TypeAAAA, dns.RcodeSuccess, "fd42:8f1c:2:64::a00:5"},
		{"db.site-b.aethermesh.internal.", dns.TypeA, dns.RcodeSuccess, "198.18.0.1"},
		{"pure6.aethermesh.internal.", dns.TypeAAAA, dns.RcodeSuccess, "fd42:8f1c:2:64::a00:5"},
		{"pure6.aethermesh.internal.", dns.TypeA, dns.RcodeSuccess, ""},  // NODATA, not NXDOMAIN
		{"site-b.aethermesh.internal.", dns.TypeA, dns.RcodeSuccess, ""}, // parent of a service
		{"db.site-b.aethermesh.internal.", dns.TypeMX, dns.RcodeSuccess, ""},
		{"nope.aethermesh.internal.", dns.TypeAAAA, dns.RcodeNameError, ""},
		{"example.com.", dns.TypeA, dns.RcodeRefused, ""},
		{"notaethermesh.internal.", dns.TypeA, dns.RcodeRefused, ""},
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, c := range cases {
			resp := ask(t, network, addr, c.name, c.qtype)
			got := ""
			for _, rr := range resp.Answer {
				switch v := rr.(type) {
				case *dns.A:
					got += v.A.String()
				case *dns.AAAA:
					got += v.AAAA.String()
				}
			}
			if resp.Rcode != c.rcode || got != c.want {
				t.Errorf("%s %s %s: got %s %q, want %s %q", network, c.name, dns.TypeToString[c.qtype],
					dns.RcodeToString[resp.Rcode], got, dns.RcodeToString[c.rcode], c.want)
			}
			if c.rcode != dns.RcodeRefused && c.want == "" && len(resp.Ns) != 1 {
				t.Errorf("%s: negative answer has no SOA", c.name)
			}
		}
	}
}

func TestForwarding(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if strings.HasSuffix(r.Question[0].Name, "aethermesh.internal.") {
			t.Error("mesh name leaked upstream")
		}
		m := new(dns.Msg).SetReply(r)
		rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.7")
		m.Answer = []dns.RR{rr}
		w.WriteMsg(m)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()
	addr := listen(t, newServer(t, Config{Upstreams: []string{pc.LocalAddr().String()}}))
	if resp := ask(t, "udp", addr, "example.com.", dns.TypeA); len(resp.Answer) != 1 {
		t.Errorf("not forwarded: %v", resp)
	}
	if resp := ask(t, "udp", addr, "nope.aethermesh.internal.", dns.TypeA); resp.Rcode != dns.RcodeNameError {
		t.Errorf("got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestUpdateRejectsBadRecords(t *testing.T) {
	s := newServer(t, Config{}, svc("ok.aethermesh.internal", ""))
	wrongHost := svc("a.aethermesh.internal", "")
	wrongHost.LocalIPv4 = "10.0.0.6"
	for name, bad := range map[string][]types.ServiceRecord{
		"foreign domain":  {svc("a.example.com", "")},
		"zone apex":       {svc("aethermesh.internal", "")},
		"space in name":   {svc("a b.aethermesh.internal", "")},
		"bad clat":        {svc("a.aethermesh.internal", "fd42::1")},
		"wrong embedding": {wrongHost},
		"duplicate":       {svc("a.aethermesh.internal", ""), svc("A.aethermesh.internal.", "")},
	} {
		if s.Update(bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(s.zone.Load().records) != 1 {
		t.Error("failed update changed the zone")
	}
}

// TestConcurrentReload checks that a query sees one whole zone or the other.
// Run it with -race.
func TestConcurrentReload(t *testing.T) {
	zones := [2][]types.ServiceRecord{
		{svc("a.aethermesh.internal", "198.18.0.1")},
		{{FQDN: "a.aethermesh.internal", LocalIPv4: "10.0.0.6", NAT64IPv6: "fd42:8f1c:3:64::a00:6", CLATIPv4: "198.18.0.2"}},
	}
	valid := map[string]bool{"fd42:8f1c:2:64::a00:5 198.18.0.1": true, "fd42:8f1c:3:64::a00:6 198.18.0.2": true}
	s := newServer(t, Config{}, zones[0]...)
	stop := make(chan struct{})
	var updater, readers sync.WaitGroup
	updater.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if err := s.Update(zones[i%2]); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
	for range 8 {
		readers.Go(func() {
			for range 2000 {
				resp := s.answer(new(dns.Msg).SetQuestion("a.aethermesh.internal.", dns.TypeANY), true)
				if len(resp.Answer) != 2 {
					t.Errorf("%d answers", len(resp.Answer))
					return
				}
				got := fmt.Sprintf("%s %s", resp.Answer[0].(*dns.AAAA).AAAA, resp.Answer[1].(*dns.A).A)
				if !valid[got] {
					t.Errorf("mixed zones: %s", got)
					return
				}
			}
		})
	}
	readers.Wait()
	close(stop)
	updater.Wait()
}

func TestCoreDNSFiles(t *testing.T) {
	corefile, err := RenderCorefile(CoreDNSConfig{Bind: []string{"127.0.0.1"}, Upstreams: []string{"192.0.2.53:53"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"aethermesh.internal:53 {", `hosts "/etc/coredns/aethermesh.hosts" {`, "bind 127.0.0.1", "forward . 192.0.2.53:53"} {
		if !strings.Contains(corefile, want) {
			t.Errorf("Corefile lacks %q:\n%s", want, corefile)
		}
	}
	if _, err := RenderCorefile(CoreDNSConfig{Domain: "x {\n import /etc/passwd"}); err == nil {
		t.Error("injection accepted")
	}
	hosts, err := RenderHosts("", []types.ServiceRecord{svc("z.aethermesh.internal", ""), svc("a.aethermesh.internal", "198.18.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	want := "# Generated by AetherMesh; do not edit.\nfd42:8f1c:2:64::a00:5 a.aethermesh.internal\n198.18.0.1 a.aethermesh.internal\nfd42:8f1c:2:64::a00:5 z.aethermesh.internal\n"
	if hosts != want {
		t.Errorf("got:\n%s\nwant:\n%s", hosts, want)
	}
	path := filepath.Join(t.TempDir(), "hosts")
	if err := WriteFile(path, hosts); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != hosts {
		t.Error("file content differs")
	}
}

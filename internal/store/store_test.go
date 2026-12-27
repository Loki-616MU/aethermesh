package store

import (
	"context"
	"github.com/Loki-616MU/aethermesh/internal/types"
	"testing"
)

func TestOpenAllocateAndSiteCRUD(t *testing.T) {
	s, e := Open(t.TempDir() + "/mesh.db")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	n, e := s.NextSiteIndex(context.Background())
	if e != nil || n != 1 {
		t.Fatalf("index=%d err=%v", n, e)
	}
	v := types.Site{ID: "a", Name: "A", IPv4CIDR: "10.0.0.0/16", UnderlayIP: "192.0.2.1", ULASubnet: "fd42::1/64", NAT64Prefix: "fd42::64/96", SiteIndex: n, Status: types.SitePending}
	if e = s.CreateSite(context.Background(), v); e != nil {
		t.Fatal(e)
	}
	got, e := s.GetSite(context.Background(), "a")
	if e != nil || got.Name != "A" {
		t.Fatalf("%+v %v", got, e)
	}
	// Explicit site_index=2 should be skipped by NextSiteIndex.
	v2 := types.Site{ID: "b", Name: "B", IPv4CIDR: "10.0.0.0/16", UnderlayIP: "192.0.2.2", ULASubnet: "fd42:8f1c:0002:0001::/64", NAT64Prefix: "fd42:8f1c:0002:0064::/96", SiteIndex: 2, Status: types.SitePending}
	if e = s.CreateSite(context.Background(), v2); e != nil {
		t.Fatal(e)
	}
	n3, e := s.NextSiteIndex(context.Background())
	if e != nil || n3 != 3 {
		t.Fatalf("expected NextSiteIndex to skip 2 and return 3, got %d err=%v", n3, e)
	}
}

package allocator

import (
	"net/netip"
	"testing"
)

func TestAllocationsUnique(t *testing.T) {
	for i := 1; i <= 1000; i++ {
		a, e := Allocate(i)
		if e != nil {
			t.Fatal(e)
		}
		if a.SitePrefix.Bits() != 48 || a.ULAPrefix.Bits() != 64 || a.NAT64Prefix.Bits() != 96 {
			t.Fatal(a)
		}
		if a.ULAPrefix.Overlaps(a.NAT64Prefix) {
			t.Fatalf("overlap at %d", i)
		}
		if i > 1 {
			b, _ := Allocate(i - 1)
			if a.SitePrefix.Overlaps(b.SitePrefix) || a.ULAPrefix.Overlaps(b.ULAPrefix) || a.NAT64Prefix.Overlaps(b.NAT64Prefix) {
				t.Fatalf("allocation overlap %d", i)
			}
		}
	}
	p := "fd42:8f1c:0001:0064::/96"
	v, e := SynthesizeNAT64(p, "192.0.2.33")
	if e != nil {
		t.Fatal(e)
	}
	out, e := ExtractIPv4FromNAT64(p, v)
	if e != nil || out != netip.MustParseAddr("192.0.2.33") {
		t.Fatalf("%v %v", out, e)
	}

	seenCLAT := map[netip.Addr]int{}
	for site := 1; site <= 512; site++ {
		for host := 1; host <= 5; host++ {
			addr, err := AllocateCLAT(site, host)
			if err != nil {
				t.Fatalf("site %d host %d: %v", site, host, err)
			}
			if prev, dup := seenCLAT[addr]; dup {
				t.Fatalf("duplicate CLAT %s for site %d and %d", addr, prev, site)
			}
			seenCLAT[addr] = site
		}
	}
}

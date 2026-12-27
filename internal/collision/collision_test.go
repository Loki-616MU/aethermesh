package collision

import (
	"github.com/Loki-616MU/aethermesh/internal/types"
	"net/netip"
	"testing"
)

func TestDetectOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
		typ  types.CollisionType
	}{{"10.0.0.0/24", "10.0.0.0/24", true, types.CollisionExact}, {"10.0.0.0/16", "10.0.1.0/24", true, types.CollisionSuperset}, {"10.0.1.0/24", "10.0.0.0/16", true, types.CollisionSubset}, {"10.1.0.0/16", "10.2.0.0/16", false, ""}}
	for _, c := range cases {
		ok, typ := DetectOverlap(netip.MustParsePrefix(c.a), netip.MustParsePrefix(c.b))
		if ok != c.want || typ != c.typ {
			t.Fatalf("%s vs %s: %v %s", c.a, c.b, ok, typ)
		}
	}
}
func TestTrieDescendant(t *testing.T) {
	tr := NewTrie()
	tr.Insert("a", netip.MustParsePrefix("10.0.1.0/24"))
	got := tr.Insert("b", netip.MustParsePrefix("10.0.0.0/16"))
	if len(got) != 1 || got[0].Type != types.CollisionSubset {
		t.Fatalf("got %#v", got)
	}
}

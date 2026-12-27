package collision

import (
	"net/netip"
	"sort"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

// Match describes an existing prefix which overlaps an inserted prefix.
type Match struct {
	SiteID string
	Prefix netip.Prefix
	Type   types.CollisionType
}

// Trie stores IPv4 prefixes in a binary prefix tree.
type Trie struct{ root *node }
type node struct {
	child   [2]*node
	entries []entry
}
type entry struct {
	siteID string
	prefix netip.Prefix
}

func NewTrie() *Trie { return &Trie{root: &node{}} }

func DetectOverlap(a, b netip.Prefix) (bool, types.CollisionType) {
	a, b = a.Masked(), b.Masked()
	if !a.IsValid() || !b.IsValid() || !a.Addr().Is4() || !b.Addr().Is4() || !a.Overlaps(b) {
		return false, ""
	}
	if a.Bits() == b.Bits() {
		return true, types.CollisionExact
	}
	if a.Bits() < b.Bits() {
		return true, types.CollisionSuperset
	}
	return true, types.CollisionSubset
}

func (t *Trie) Insert(siteID string, p netip.Prefix) []Match {
	if t == nil || !p.IsValid() || !p.Addr().Is4() {
		return nil
	}
	p = p.Masked()
	cur := t.root
	found := []entry{}
	for _, e := range cur.entries {
		found = append(found, e)
	}
	a := p.Addr().As4()
	for bit := 0; bit < p.Bits(); bit++ {
		v := (a[bit/8] >> uint(7-bit%8)) & 1
		if cur.child[v] == nil {
			cur.child[v] = &node{}
		}
		cur = cur.child[v]
		for _, e := range cur.entries {
			found = append(found, e)
		}
	}
	// Existing descendants overlap the new prefix too.
	var walk func(*node)
	walk = func(n *node) {
		if n == nil {
			return
		}
		found = append(found, n.entries...)
		walk(n.child[0])
		walk(n.child[1])
	}
	walk(cur)
	seen := map[string]bool{}
	out := []Match{}
	for _, e := range found {
		if e.siteID == siteID {
			continue
		}
		key := e.siteID + "|" + e.prefix.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		_, typ := DetectOverlap(e.prefix, p)
		out = append(out, Match{e.siteID, e.prefix, typ})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SiteID == out[j].SiteID {
			return out[i].Prefix.String() < out[j].Prefix.String()
		}
		return out[i].SiteID < out[j].SiteID
	})
	cur.entries = append(cur.entries, entry{siteID, p})
	return out
}

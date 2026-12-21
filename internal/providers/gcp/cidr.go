package gcp

import (
	"math/big"
	"net/netip"
	"sort"
	"strings"
)

// coversEverything reports whether the given CIDR ranges together cover the whole IPv4 or the whole IPv6
// address space: "0.0.0.0/0", but also "0.0.0.0/1" with "128.0.0.0/1", or any other split of it. bad lists the
// entries that are not CIDR ranges; the caller decides what an unreadable range means.
//
// A bare address ("203.0.113.7") counts as a single address. IPv4-mapped IPv6 ranges are taken as IPv6.
func coversEverything(ranges []string) (v4, v6 bool, bad []string) {
	type span struct{ lo, hi *big.Int }
	var spans4, spans6 []span
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		var pfx netip.Prefix
		var err error
		if strings.Contains(r, "/") {
			pfx, err = netip.ParsePrefix(r)
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(r)
			if err == nil {
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil || pfx.Addr().Zone() != "" {
			bad = append(bad, r)
			continue
		}
		pfx = pfx.Masked()
		bits := pfx.Addr().BitLen()
		lo := new(big.Int).SetBytes(pfx.Addr().AsSlice())
		size := new(big.Int).Lsh(big.NewInt(1), uint(bits-pfx.Bits()))
		hi := new(big.Int).Add(lo, size)
		hi.Sub(hi, big.NewInt(1))
		if pfx.Addr().Is4() {
			spans4 = append(spans4, span{lo, hi})
		} else {
			spans6 = append(spans6, span{lo, hi})
		}
	}
	covers := func(spans []span, bits int) bool {
		if len(spans) == 0 {
			return false
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i].lo.Cmp(spans[j].lo) < 0 })
		max := new(big.Int).Lsh(big.NewInt(1), uint(bits))
		max.Sub(max, big.NewInt(1))
		next := big.NewInt(0) // first address not yet covered
		for _, s := range spans {
			if s.lo.Cmp(next) > 0 {
				return false
			}
			if s.hi.Cmp(next) >= 0 {
				next = new(big.Int).Add(s.hi, big.NewInt(1))
			}
		}
		return next.Cmp(max) > 0
	}
	return covers(spans4, 32), covers(spans6, 128), bad
}

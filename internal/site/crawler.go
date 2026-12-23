package site

import (
	_ "embed"
	"encoding/json"
	"net/netip"
)

//go:embed crawlers.json
var snapshot []byte

var crawlers = func() []netip.Prefix {
	var data struct{ Prefixes []string }
	if json.Unmarshal(snapshot, &data) != nil || len(data.Prefixes) == 0 {
		panic("invalid crawler list")
	}
	out := make([]netip.Prefix, 0, len(data.Prefixes))
	for _, p := range data.Prefixes {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// Crawler uses the connection address, never a user-agent assertion.
func Crawler(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range crawlers {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

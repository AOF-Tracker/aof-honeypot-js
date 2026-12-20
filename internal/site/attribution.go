package site

import "strings"

// Attribute runs only after handling and scoring. A product name supplied by
// a client is an unverified claim. Discard everything except known labels.
func Attribute(e *Event, userAgent string) {
	if e == nil || len(userAgent) > 1024 {
		return
	}
	for _, part := range strings.Fields(strings.ToLower(userAgent)) {
		product, _, _ := strings.Cut(strings.Trim(part, "();,"), "/")
		switch product {
		case "strix", "strix-agent":
			e.Claim = "strix"
		case "pentagi":
			e.Claim = "pentagi"
		case "artex", "artex-pro", "artex-enrich":
			e.Claim = "artex"
		case "sapper", "redamon", "cairn", "norma":
			e.Claim = product
		}
		if e.Claim != "" {
			return
		}
	}
}

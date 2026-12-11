package parameters

// Found is a parameter name and the URL (or file) it was found on.
type Found struct {
	Name   string
	Origin string
	// Trusted names were seen as real request parameters (a query string,
	// form field or request body), not guessed from code; -min-length
	// doesn't drop them.
	Trusted bool
}

// FoundAt pairs every name with the same origin; names in trusted (may be
// nil) are marked Trusted.
func FoundAt(names []string, origin string, trusted map[string]bool) []Found {
	out := make([]Found, 0, len(names))
	for _, n := range names {
		out = append(out, Found{Name: n, Origin: origin, Trusted: trusted[n]})
	}
	return out
}

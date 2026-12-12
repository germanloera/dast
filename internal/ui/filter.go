package ui

import "strings"

// Match reports whether an item contains every word of the filter.
func (i Item) Match(filter string) bool {
	text := strings.ToLower(i.Label + " " + i.Detail)
	for _, w := range strings.Fields(strings.ToLower(filter)) {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

package ui

import (
	"strings"
	"unicode/utf8"
)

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

// maxLabel leaves room for details on a screen of 80 columns.
const maxLabel = 44

// LabelWidth returns the width of the label column. One very long label must
// not push the details of all others off the screen.
func LabelWidth(items []Item) int {
	w := 0
	for _, i := range items {
		w = max(w, utf8.RuneCountInString(Clean(i.Label)))
	}
	return min(w, maxLabel)
}

// Row lays out an item in columns. Long labels are shortened if cut is set.
func (i Item) Row(w int, cut bool) string {
	l := []rune(Clean(i.Label))
	if i.Detail == "" {
		return string(l)
	}
	if cut && len(l) > w {
		l = append(l[:w-3], []rune("...")...)
	}
	return string(l) + strings.Repeat(" ", max(0, w-len(l))) + "  " + Clean(i.Detail)
}

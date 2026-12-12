// Package ui describes screens once. The tui and text packages draw them.
package ui

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Fact is a labelled value.
type Fact struct{ Label, Value string }

// Block is a part of a Document: facts, then a table, then notes.
type Block struct {
	Heading string
	Facts   []Fact
	Headers []string
	Rows    [][]string
	Notes   []string
}

// Add appends a fact.
func (b *Block) Add(label, format string, a ...any) {
	b.Facts = append(b.Facts, Fact{label, fmt.Sprintf(format, a...)})
}

// Document is a read-only screen.
type Document struct {
	Title  string
	Blocks []Block
}

// Clean makes text from the system safe to print. Control characters could
// otherwise carry terminal escape sequences, and bidirectional overrides could
// make a path look like a different one.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			return '?'
		}
		return r
	}, s)
}

// Plain writes the document as text.
func (d Document) Plain(w io.Writer) {
	fmt.Fprintf(w, "%s\n%s\n", Clean(d.Title), strings.Repeat("=", utf8.RuneCountInString(d.Title)))
	for _, l := range d.Lines() {
		fmt.Fprintln(w, l.Text)
	}
}

// Line is one laid-out line of a document.
type Line struct {
	Text    string
	Heading bool
}

// Lines lays the document out without wrapping.
func (d Document) Lines() []Line {
	var out []Line
	add := func(s string) { out = append(out, Line{Text: strings.TrimRight(s, " ")}) }
	for _, b := range d.Blocks {
		if len(out) > 0 || b.Heading != "" {
			add("")
		}
		if b.Heading != "" {
			out = append(out, Line{Clean(b.Heading), true})
		}
		w := 0
		for _, f := range b.Facts {
			w = max(w, utf8.RuneCountInString(f.Label))
		}
		for _, f := range b.Facts {
			add("  " + pad(f.Label, w) + "  " + Clean(f.Value))
		}
		if len(b.Rows) > 0 {
			rows := append([][]string{b.Headers}, b.Rows...)
			widths := make([]int, len(b.Headers))
			for _, r := range rows {
				for i := range min(len(r), len(widths)) {
					widths[i] = max(widths[i], utf8.RuneCountInString(Clean(r[i])))
				}
			}
			for n, r := range rows {
				var s strings.Builder
				s.WriteString("  ")
				for i := range min(len(r), len(widths)) {
					s.WriteString(pad(Clean(r[i]), widths[i]) + "  ")
				}
				add(s.String())
				if n == 0 {
					s.Reset()
					s.WriteString("  ")
					for _, w := range widths {
						s.WriteString(strings.Repeat("-", w) + "  ")
					}
					add(s.String())
				}
			}
		}
		for _, n := range b.Notes {
			add("  Note: " + Clean(n))
		}
	}
	return out
}

func pad(s string, w int) string {
	return s + strings.Repeat(" ", max(0, w-utf8.RuneCountInString(s)))
}

// Bytes formats a size with binary units.
func Bytes(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n), -1
	for f >= 1024 && i < 5 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %ciB", f, "KMGTPE"[i])
}

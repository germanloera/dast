package text

import (
	"bytes"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/ui"
)

func TestPagingCountsWrappedLines(t *testing.T) {
	var b ui.Block
	for range 10 {
		b.Add("", "%s", strings.Repeat("x", 25)) // 29 columns, so 3 rows at width 10
	}
	var out bytes.Buffer
	f := New(strings.NewReader("\n\nq\n\n"), &out)
	f.Size = func() (int, int) { return 10, 10 }
	f.Run(func() { f.Show(ui.Document{Title: "T", Blocks: []ui.Block{b}}) })
	parts := strings.Split(out.String(), "-- Enter for more")
	if len(parts) != 4 {
		t.Fatalf("%d pauses:\n%s", len(parts)-1, out.String())
	}
	if n := strings.Count(parts[1], "xxx x") + strings.Count(parts[1], strings.Repeat("x", 25)); n != 3 {
		t.Fatalf("%d lines on a page", n)
	}
}

func TestDestructivePhrase(t *testing.T) {
	for in, want := range map[string]bool{"yes\n": false, "DELETE x\n": true} {
		var ok bool
		f := New(strings.NewReader(in), &bytes.Buffer{})
		f.Run(func() { _, ok = f.Confirm(ui.Document{Title: "T"}, "delete", "DELETE x") })
		if ok != want {
			t.Errorf("%q: %v", in, ok)
		}
	}
}

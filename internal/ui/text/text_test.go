package text

import (
	"bytes"
	"fmt"
	"slices"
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

func TestFilterChecklistAndSecret(t *testing.T) {
	items := make([]ui.Item, 100)
	for i := range items {
		items[i] = ui.Item{Label: fmt.Sprintf("entry%03d", i)}
	}
	var out bytes.Buffer
	f := New(strings.NewReader("/ENTRY 09\n96\n1 3\n9\n\n pass word \n"), &out)
	var echo []bool
	f.Echo = func(on bool) { echo = append(echo, on) }
	var n int
	var on []bool
	var vals []string
	f.Run(func() {
		n, _ = f.Menu("M", "", items, "Back")
		on, _ = f.Checklist("C", "", items[:3], []bool{true, false, false})
		vals, _ = f.Form("F", "", []ui.Field{{Label: "Password", Secret: true}})
	})
	if n != 95 || !strings.Contains(out.String(), "11 of 100") || !strings.Contains(out.String(), "first 60 of 100") {
		t.Errorf("menu chose %d\n%s", n, out.String())
	}
	if !slices.Equal(on, []bool{false, false, true}) {
		t.Errorf("checklist %v", on)
	}
	if len(vals) != 1 || vals[0] != " pass word " || !slices.Equal(echo, []bool{false, true}) || strings.Contains(out.String(), "pass word") {
		t.Errorf("secret %q echo %v", vals, echo)
	}
}

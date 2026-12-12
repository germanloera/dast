package ui

import (
	"strings"
	"testing"
)

func TestLongLabelKeepsDetailsVisible(t *testing.T) {
	long := Item{Label: strings.Repeat("x", 90), Detail: "FAILED"}
	items := []Item{{Label: "ssh", Detail: "running"}, long, {Label: "Refresh"}}
	w := LabelWidth(items)
	for _, i := range items[:2] {
		if c := strings.Index(i.Row(w, true), i.Detail); c != w+2 || c > 50 {
			t.Errorf("details at column %d: %q", c, i.Row(w, true))
		}
	}
	if !strings.Contains(long.Row(w, false), long.Label) {
		t.Error("the text interface must show the whole name")
	}
	if s := items[2].Row(w, true); s != "Refresh" {
		t.Errorf("%q", s)
	}
}

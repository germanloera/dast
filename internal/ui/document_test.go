package ui

import (
	"strings"
	"testing"
)

func TestCleanStripsTerminalControl(t *testing.T) {
	for _, s := range []string{"\x1b]0;title\x07", "a\x9b31m", "x‮gpj.exe", "\xff"} {
		got := Clean(s)
		if strings.ContainsAny(got, "\x1b\x07\u009b‮") || strings.Contains(got, "\xff") {
			t.Errorf("%q -> %q", s, got)
		}
	}
	if Clean("ñandú 日本") != "ñandú 日本" {
		t.Error("damaged normal text")
	}
}

func TestLayout(t *testing.T) {
	b := Block{Heading: "H", Headers: []string{"A", "Long"}, Rows: [][]string{{"ññ", "1"}, {"x"}}, Notes: []string{"n"}}
	b.Add("K", "%d", 5)
	var sb strings.Builder
	Document{Title: "T", Blocks: []Block{b}}.Plain(&sb)
	want := "T\n=\n\nH\n  K  5\n  A   Long\n  --  ----\n  ññ  1\n  x\n  Note: n\n"
	if sb.String() != want {
		t.Errorf("got\n%s", sb.String())
	}
}

func TestBytes(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1536: "1.5 KiB", 1 << 30: "1.0 GiB"} {
		if got := Bytes(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}

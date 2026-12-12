package bootstrap

import "testing"

func TestChoose(t *testing.T) {
	good := Terminal{Term: "xterm", TTY: true, Width: 80, Height: 24, Known: true}
	with := func(f func(*Terminal)) Terminal { t := good; f(&t); return t }
	for _, c := range []struct {
		mode, want string
		term       Terminal
	}{
		{"auto", "tui", good},
		{"text", "text", good},
		{"auto", "text", with(func(t *Terminal) { t.TTY = false })},
		{"tui", "text", with(func(t *Terminal) { t.TTY = false })},
		{"auto", "text", with(func(t *Terminal) { t.Term = "dumb" })},
		{"auto", "text", with(func(t *Terminal) { t.Term = "" })},
		{"auto", "text", with(func(t *Terminal) { t.Known = false })},
		{"auto", "text", with(func(t *Terminal) { t.Width = 40 })},
		{"tui", "tui", with(func(t *Terminal) { t.Width = 40 })},
	} {
		if got, reason := Choose(c.mode, c.term); got != c.want || (got == "text" && c.mode != "text" && reason == "") {
			t.Errorf("%s %+v: %s (%s)", c.mode, c.term, got, reason)
		}
	}
}

package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiagnostics(t *testing.T) {
	const file = "/saved.txt"
	a, out := newText(t, false, menu("Logs & Diagnostics"),
		"2", "3", "the beginning", "all", "hello", "50", "", // System, filter: the beginning, all levels
		"2", file, "", // save
		"2", file, "", "0", // a second time: the file exists
		"0", "0", "0")
	p := a.Host.FS.Host("/var/log/syslog")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("Dec 14 11:00:00 pc app[7]: hello password=planted1 \x1b[2J\nDec 14 11:00:01 pc app[7]: something else\n"), 0o644)
	s := script(t, a, out)
	expect(t, s, "there is no systemd journal here", "hello password=[REDACTED]", "It cannot know every secret", "Saved", "the file exists already")
	if strings.Contains(s, "planted1") || strings.Contains(s, "something else") || strings.Contains(s, "\x1b[2J") {
		t.Error(s)
	}
	host := a.Host.FS.Host(file)
	st, err := os.Stat(host)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	b, _ := os.ReadFile(host)
	if !strings.Contains(string(b), "app: hello") || strings.Contains(string(b), "planted1") {
		t.Errorf("%s", b)
	}
}

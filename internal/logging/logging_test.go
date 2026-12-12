package logging

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	secret := "hunter2secret"
	for _, s := range []string{
		"password=" + secret,
		`"password": "` + secret + `"`,
		"DB_PASSWORD='" + secret + " x'",
		"api_key: " + secret,
		"Authorization: Bearer " + secret,
		"https://user:" + secret + "@example.com/x",
		"root:$6$salt$" + secret + ":19000:",
		"root:$y$j9T$" + secret + ":19000:",
		"-----BEGIN OPENSSH PRIVATE KEY-----\n" + secret + "\n-----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n" + secret,
	} {
		if got := Redact(s); strings.Contains(got, secret) {
			t.Errorf("leaked: %q -> %q", s, got)
		}
	}
	for _, s := range []string{"restored /etc/fstab", "port=22 user=ger", "https://example.com/a"} {
		if Redact(s) != s {
			t.Errorf("changed harmless text %q -> %q", s, Redact(s))
		}
	}
}

func TestLogFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "dast.log")
	l, c, err := Open(p, slog.LevelInfo)
	if err != nil {
		t.Fatal(err)
	}
	l.Info("saved", "category", Settings, "password", "pw-one", "err", errors.New("token=pw-two"),
		"args", []string{"psk=pw-three"}, "other", struct{ Password string }{"pw-four"})
	l.Warn("careful", "category", Backup)
	l.Debug("hidden")
	c.Close()

	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "pw-") {
		t.Fatalf("secret in log: %s", raw)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	h, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	h.WriteString("{broken\n")
	h.Close()

	all, damaged, err := Read(p, Filter{})
	if err != nil || len(all) != 2 || damaged != 1 {
		t.Fatalf("%v %d %v", all, damaged, err)
	}
	for _, f := range []Filter{{Category: Backup}, {Level: "warn"}, {Text: "CAREFUL"}, {Max: 1}} {
		if got, _, _ := Read(p, f); len(got) != 1 || got[0].Message != "careful" {
			t.Errorf("%+v: %v", f, got)
		}
	}
}

func TestRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dast.log")
	os.WriteFile(p, make([]byte, rotateAt+1), 0o600)
	_, c, err := Open(p, slog.LevelInfo)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if st, err := os.Stat(p + ".1"); err != nil || st.Size() != rotateAt+1 {
		t.Fatal("old log not kept", err)
	}
}

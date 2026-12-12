package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/germanloera/dast/internal/fsx"
)

func TestLayers(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		h := filepath.Join(dir, p)
		os.MkdirAll(filepath.Dir(h), 0o755)
		if err := os.WriteFile(h, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f := fsx.New(dir)
	if c, w := Load(f, "/u.json"); c != Default() || w != nil {
		t.Fatal(c, w)
	}
	write(SystemPath, `{"color": false, "log_level": "warn"}`)
	write("/u.json", `{"log_level": "debug"}`)
	c, w := Load(f, "/u.json")
	if c.Color || c.LogLevel != "debug" || c.ProbeTimeout != 8 || w != nil {
		t.Fatal(c, w)
	}
	for _, bad := range []string{`{`, `{"nope":1}`, `{"probe_timeout_seconds":0}`, `{} {}`, `{"log_level":"debug","interface":"x"}`} {
		write("/u.json", bad)
		if c, w := Load(f, "/u.json"); len(w) != 1 || c.LogLevel != "warn" {
			t.Errorf("%s: %v %v", bad, c, w)
		}
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	c := Default()
	c.ProbeTimeout = 30
	if got, err := Decode(c.Encode()); err != nil || got != c {
		t.Fatal(got, err)
	}
}

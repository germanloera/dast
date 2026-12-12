package backup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/fsx"
)

func newStore(t *testing.T) Store {
	t.Helper()
	dir := t.TempDir()
	for p, s := range map[string]string{"etc/apt/sources.list": "deb x", "etc/apt/sources.list.d/a.list": "deb a",
		"etc/ssh/sshd_config": "Port 22", "etc/ssh/ssh_host_ed25519_key": "PRIVATE"} {
		h := filepath.Join(dir, p)
		os.MkdirAll(filepath.Dir(h), 0o755)
		if err := os.WriteFile(h, []byte(s), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("sources.list", filepath.Join(dir, "etc/apt/link"))
	return Store{FS: fsx.New(dir), Dir: DefaultDir, Now: time.Now}
}

func TestRoundTrip(t *testing.T) {
	s := newStore(t)
	m, err := s.Create([]string{"/etc/apt", "/etc/new"}, "test", false)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := s.Diff(m.ID); err != nil || len(d) != 0 {
		t.Fatal(d, err)
	}
	h := s.FS.Host
	os.WriteFile(h("/etc/apt/sources.list"), []byte("changed"), 0o640)
	os.Chmod(h("/etc/apt/sources.list.d/a.list"), 0o600)
	os.Remove(h("/etc/apt/link"))
	os.WriteFile(h("/etc/new"), []byte("new"), 0o644)
	os.WriteFile(h("/etc/apt/later"), []byte("keep"), 0o644)

	d, err := s.Diff(m.ID)
	if err != nil || len(d) != 4 {
		t.Fatal(d, err)
	}
	if _, err := s.Restore(m.ID); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Diff(m.ID); len(d) != 0 {
		t.Fatal(d)
	}
	if s.FS.Exists("/etc/new") || !s.FS.Exists("/etc/apt/later") {
		t.Fatal("wrong files removed or kept")
	}
	if st, _ := s.FS.Stat(DefaultDir); st.Mode().Perm() != 0o700 {
		t.Fatal("store is not private")
	}
}

func TestTypeChanges(t *testing.T) {
	s := newStore(t)
	m, err := s.Create([]string{"/etc/apt/sources.list", "/etc/apt/link", "/etc/dir", "/etc/dir/f"}, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	h := s.FS.Host
	os.Remove(h("/etc/apt/sources.list"))
	os.Symlink("/etc/passwd", h("/etc/apt/sources.list"))
	os.Remove(h("/etc/apt/link"))
	os.WriteFile(h("/etc/apt/link"), nil, 0o644)
	os.Mkdir(h("/etc/dir"), 0o755)
	os.WriteFile(h("/etc/dir/f"), nil, 0o644)
	if _, err := s.Restore(m.ID); err != nil {
		t.Fatal(err)
	}
	if s.FS.ReadString("/etc/apt/sources.list") != "deb x" || s.FS.Exists("/etc/dir") {
		t.Fatal("not restored")
	}
	if l, _ := s.FS.Readlink("/etc/apt/link"); l != "sources.list" {
		t.Fatal(l)
	}
}

func TestSecretsAreOptIn(t *testing.T) {
	s := newStore(t)
	const key = "/etc/ssh/ssh_host_ed25519_key"
	has := func(roots []string, secrets bool) bool {
		e, skipped, err := s.Collect(roots, secrets)
		if err != nil {
			t.Fatal(err)
		}
		found := slices.ContainsFunc(e, func(e Entry) bool { return e.Path == key })
		if found == slices.ContainsFunc(skipped, func(p string) bool { return strings.HasPrefix(p, key) }) {
			t.Error("a skipped file must be reported")
		}
		return found
	}
	if has([]string{"/etc/ssh"}, false) || !has([]string{"/etc/ssh"}, true) || !has([]string{key}, false) {
		t.Fatal("wrong handling of sensitive files")
	}
}

func TestDamageIsDetected(t *testing.T) {
	s := newStore(t)
	m, err := s.Create([]string{"/etc/apt"}, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	dir := s.FS.Host(filepath.Join(DefaultDir, m.ID))
	var blob string
	for _, e := range m.Entries {
		if e.Kind == File {
			blob = filepath.Join(dir, e.Blob)
		}
	}
	os.WriteFile(blob, []byte("evil"), 0o600)
	os.WriteFile(s.FS.Host("/etc/apt/sources.list"), []byte("current"), 0o644)
	if _, err := s.Restore(m.ID); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatal(err)
	}
	if s.FS.ReadString("/etc/apt/sources.list") != "current" {
		t.Fatal("partially restored from a damaged backup")
	}
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o600)
	l, err := s.List()
	if err != nil || len(l) != 1 || l[0].Err == nil {
		t.Fatal(l, err)
	}
}

func TestPathsAndIDs(t *testing.T) {
	for _, p := range []string{"etc", "/etc/../root", "/home/x", "/etcetera", "/"} {
		if CheckPath(p) == nil {
			t.Errorf("accepted %q", p)
		}
	}
	for _, id := range []string{"", "..", "../../etc", "20260101T000000Z-zzzzzzzz", "20260101T000000Z-00000000/.."} {
		if ValidID(id) == nil {
			t.Errorf("accepted %q", id)
		}
	}
}

func TestFailedCreateLeavesNothing(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	s := newStore(t)
	os.Chmod(s.FS.Host("/etc/apt/sources.list"), 0)
	if _, err := s.Create([]string{"/etc/apt"}, "t", false); err == nil {
		t.Fatal("no error")
	}
	if e, _ := s.FS.ReadDir(DefaultDir); len(e) != 0 {
		t.Fatal(e)
	}
}

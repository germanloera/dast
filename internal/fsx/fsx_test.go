package fsx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func meta(mode os.FileMode) Meta { return Meta{Mode: mode, UID: os.Getuid(), GID: os.Getgid()} }

func newFS(t *testing.T) FS {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	return New(dir)
}

func TestWriteAtomic(t *testing.T) {
	f := newFS(t)
	for _, s := range []string{"one", "two"} {
		if err := f.WriteAtomic("/etc/a", []byte(s), meta(0o640)); err != nil {
			t.Fatal(err)
		}
		if got := f.ReadString("/etc/a"); got != s {
			t.Fatalf("got %q", got)
		}
	}
	st, _ := f.Stat("/etc/a")
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	if ents, _ := f.ReadDir("/etc"); len(ents) != 1 {
		t.Fatalf("temporary files left behind: %v", ents)
	}
}

func TestWriteRefusesLinks(t *testing.T) {
	f := newFS(t)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	os.Symlink(victim, f.Host("/etc/a"))
	if err := f.WriteAtomic("/etc/a", []byte("x"), meta(0o600)); err == nil {
		t.Fatal("followed a link")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("victim changed")
	}
}

func TestRefusesDirectoriesOthersCanChange(t *testing.T) {
	f := newFS(t)
	os.Mkdir(f.Host("/open"), 0o777)
	os.Chmod(f.Host("/open"), 0o777)
	os.Mkdir(f.Host("/open/sub"), 0o755)
	for _, p := range []string{"/open/a", "/open/sub/a"} {
		err := f.WriteAtomic(p, []byte("x"), meta(0o600))
		if err == nil || !strings.Contains(err.Error(), "other users can write") {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestXattrsSurviveReplacement(t *testing.T) {
	f := newFS(t)
	f.WriteAtomic("/etc/a", []byte("1"), meta(0o600))
	if err := unix.Lsetxattr(f.Host("/etc/a"), "user.dast", []byte("v"), 0); err != nil {
		t.Skip("no extended attributes here:", err)
	}
	m, err := f.MetaOf("/etc/a")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WriteAtomic("/etc/a", []byte("2"), m); err != nil {
		t.Fatal(err)
	}
	if m, _ = f.MetaOf("/etc/a"); string(m.Xattrs["user.dast"]) != "v" {
		t.Fatalf("lost: %v", m.Xattrs)
	}
}

func TestReadFileRejectsSpecialFiles(t *testing.T) {
	f := newFS(t)
	if err := syscall.Mkfifo(f.Host("/etc/fifo"), 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := f.ReadFile("/etc/fifo"); err == nil {
		t.Fatal("read a FIFO")
	}
	if _, err := f.ReadFile("/etc"); err == nil {
		t.Fatal("read a directory")
	}
}

func TestRemoveIsNotRecursive(t *testing.T) {
	f := newFS(t)
	f.WriteAtomic("/etc/a", nil, meta(0o600))
	if err := f.Remove("/etc"); err == nil {
		t.Fatal("removed a directory with content")
	}
	if err := f.Remove("/etc/none"); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove("/none/none"); err != nil {
		t.Fatal(err)
	}
}

func TestWith(t *testing.T) {
	f := New(t.TempDir())
	for _, p := range []string{"/a.conf", "/b.conf"} {
		if err := os.WriteFile(f.Host(p), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v := f.With(map[string][]byte{"/a.conf": []byte("new"), "/b.conf": nil, "/c.conf": {}})
	if v.ReadString("/a.conf") != "new" || f.ReadString("/a.conf") != "old" {
		t.Error("wrong contents")
	}
	if _, err := v.ReadFile("/b.conf"); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	if got := strings.Join(v.Glob("/*.conf"), " "); got != "/a.conf /c.conf" {
		t.Error(got)
	}
}

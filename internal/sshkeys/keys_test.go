package sshkeys

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/fsx"
)

const dir = "/home/u/.ssh"

func newFS(t *testing.T) fsx.FS {
	f := fsx.New(t.TempDir())
	if err := os.MkdirAll(f.Host("/home/u"), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

func mode(t *testing.T, f fsx.FS, p string) os.FileMode {
	st, err := f.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestGenerate(t *testing.T) {
	for _, pass := range []string{"", "correct horse"} {
		f := newFS(t)
		k, err := Generate(f, dir+"/id_test", "ana@home pc", pass)
		if err != nil {
			t.Fatal(err)
		}
		if mode(t, f, dir) != 0o700 || mode(t, f, k.Path) != 0o600 || mode(t, f, k.Path+".pub") != 0o644 {
			t.Error("wrong permissions")
		}
		l, err := List(f, dir)
		if err != nil || len(l) != 1 || l[0] != k || l[0].Type != "ssh-ed25519" || l[0].Encrypted != (pass != "") {
			t.Fatalf("%v\n%+v\n%+v", err, l, k)
		}
		if _, err := Signer(f, k.Path, pass); err != nil {
			t.Error(err)
		}
		if pass != "" {
			for _, wrong := range []string{"", "wrong one"} {
				if _, err := Signer(f, k.Path, wrong); !errors.Is(err, ErrPassphrase) {
					t.Error(err)
				}
			}
			if err := SetComment(f, k, "new", "wrong one"); !errors.Is(err, ErrPassphrase) {
				t.Error(err)
			}
		}
		before := f.ReadString(k.Path)
		if _, err := Generate(f, k.Path, "", ""); err == nil || f.ReadString(k.Path) != before {
			t.Error("an existing key was replaced")
		}
		if err := SetComment(f, k, "new comment", pass); err != nil {
			t.Fatal(err)
		}
		if l, _ = List(f, dir); l[0].Comment != "new comment" || l[0].Fingerprint != k.Fingerprint || mode(t, f, k.Path) != 0o600 {
			t.Errorf("%+v", l)
		}
		// OpenSSH itself must agree.
		if _, err := exec.LookPath("ssh-keygen"); err != nil {
			t.Skip("ssh-keygen is not installed")
		}
		run := func(args ...string) string {
			out, err := exec.Command("ssh-keygen", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			return string(out)
		}
		h := f.Host(k.Path)
		if out := run("-l", "-f", h); !strings.Contains(out, k.Fingerprint+" new comment (ED25519)") {
			t.Error(out)
		}
		if out := run("-y", "-P", pass, "-f", h); strings.TrimSpace(out) != l[0].Line {
			t.Errorf("%q, want %q", out, l[0].Line)
		}
		if err := Delete(f, k); err != nil {
			t.Fatal(err)
		}
		if l, _ = List(f, dir); len(l) != 0 {
			t.Error("not deleted")
		}
	}
}

func TestRefusedKeys(t *testing.T) {
	f := newFS(t)
	for _, n := range []string{"config", "authorized_keys", "../x", "a b", "-x", ".hidden", "x.pub", ""} {
		if _, err := Generate(f, dir+"/"+n, "", ""); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	if _, err := Generate(f, dir+"/a", "two\nlines", ""); err == nil {
		t.Error("comment with a line break accepted")
	}
	if _, err := Generate(f, dir+"/a", "", "short"); err == nil || strings.Contains(err.Error(), "short\"") {
		t.Error("short passphrase", err)
	}
	if f.Exists(dir) {
		t.Error("a refused key left traces")
	}
	os.Mkdir(f.Host("/shared"), 0o777)
	os.Chmod(f.Host("/shared"), 0o777)
	if _, err := Generate(f, "/shared/a", "", ""); err == nil {
		t.Error("a directory that others can write to was accepted")
	}
	k, err := Generate(f, dir+"/a", "c", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{f.ReadString(k.Path), k.Line + "\n" + k.Line, `command="x" ` + k.Line, "ssh-ed25519 AAAA", "", "ssh-ed25519"} {
		if _, err := Import(f, dir, "b", s); err == nil || strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("imported %.20q: %v", s, err)
		}
	}
	if _, err := Import(f, dir, "a", k.Line); err == nil {
		t.Error("import replaced a key")
	}
	if _, err := Import(f, dir, "b", k.Line); err != nil {
		t.Error(err)
	}
	os.WriteFile(f.Host(dir+"/broken.pub"), []byte("ssh-rsa \x1b[2Jgarbage"), 0o600)
	os.WriteFile(f.Host(dir+"/odd"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), 0o644)
	l, err := List(f, dir)
	if err != nil || len(l) != 3 || l[2].Problem == "" {
		t.Errorf("%v %+v", err, l)
	}
}

func TestExport(t *testing.T) {
	f := newFS(t)
	k, err := Generate(f, dir+"/a", "c", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ExportPrivate(f, k, "/home/u/copy"); err != nil || mode(t, f, "/home/u/copy") != 0o600 {
		t.Error(err)
	}
	if err := ExportPrivate(f, k, "/home/u/copy"); err == nil {
		t.Error("an existing file was replaced")
	}
	os.Symlink(f.Host("/home/u/target"), f.Host("/home/u/link"))
	if err := ExportPublic(f, k, "/home/u/link"); err == nil || f.Exists("/home/u/target") {
		t.Error("a link was followed")
	}
}

func TestAuthorizedKeys(t *testing.T) {
	f := newFS(t)
	a, _ := Generate(f, dir+"/a", "a", "")
	b, _ := Generate(f, dir+"/b", "b", "")
	if added, err := Authorize(f, dir, a.Line); err != nil || !added || mode(t, f, AuthorizedFile(dir)) != 0o600 {
		t.Fatal(err, added)
	}
	// What else is in the file stays untouched, including a missing last line end.
	text := "# my keys\n\n" + `from="10.0.0.*" ` + b.Line + "\nnot a key\n" + a.Line
	os.WriteFile(f.Host(AuthorizedFile(dir)), []byte(text), 0o600)
	if added, err := Authorize(f, dir, b.Line); err != nil || added {
		t.Error("a key was added twice", err)
	}
	if err := Revoke(f, dir, a.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.ReadFile(AuthorizedFile(dir)); string(got) != strings.TrimSuffix(text, a.Line) {
		t.Errorf("%q", got)
	}
	if old, _ := filepath.Glob(f.Host(AuthorizedFile(dir) + ".dast-*")); len(old) != 1 {
		t.Error("the old file was not kept", old)
	}
	if err := Revoke(f, dir, a.Fingerprint); err == nil {
		t.Error("removed a key that is not there")
	}
	os.WriteFile(f.Host(AuthorizedFile(dir)), []byte("# end"), 0o600)
	if _, err := Authorize(f, dir, a.Line); err != nil || f.ReadString(AuthorizedFile(dir)) != "# end\n"+a.Line {
		t.Errorf("%v %q", err, f.ReadString(AuthorizedFile(dir)))
	}
}

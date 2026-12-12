package sshkeys

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/fsx"
)

// Entry is a key that may log in.
type Entry struct {
	Type        string
	Comment     string
	Fingerprint string
	Options     []string
}

// Entries reads the text of an authorized_keys file.
func Entries(text string) (out []Entry) {
	for _, l := range strings.Split(text, "\n") {
		if k, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil {
			out = append(out, Entry{k.Type(), comment, ssh.FingerprintSHA256(k), opts})
		}
	}
	return
}

// Without removes a key and leaves everything else exactly as it is.
func Without(text, fingerprint string) (string, int) {
	n := 0
	l := slices.DeleteFunc(strings.SplitAfter(text, "\n"), func(l string) bool {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil || ssh.FingerprintSHA256(k) != fingerprint {
			return false
		}
		n++
		return true
	})
	return strings.Join(l, ""), n
}

// AuthorizedFile is the usual place below a .ssh directory.
func AuthorizedFile(dir string) string { return path.Join(dir, "authorized_keys") }

// Authorized lists the keys that may log in to this account.
func Authorized(f fsx.FS, dir string) ([]Entry, error) {
	b, err := f.ReadFile(AuthorizedFile(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return Entries(string(b)), err
}

// BackupSuffix marks the previous version of a changed file.
const BackupSuffix = ".dast-backup"

// save replaces the file and keeps the old one next to it.
func save(f fsx.FS, dir string, old []byte, text string) error {
	p, m := AuthorizedFile(dir), own(0o600)
	if old != nil {
		if err := f.WriteAtomic(p+BackupSuffix, old, m); err != nil {
			return err
		}
		var err error
		if m, err = f.MetaOf(p); err != nil {
			return err
		}
	}
	return f.WriteAtomic(p, []byte(text), m)
}

// Authorize lets a key log in to this account. It reports whether the key was
// new.
func Authorize(f fsx.FS, dir, line string) (bool, error) {
	k, comment, err := ParsePublic(line)
	if err != nil {
		return false, err
	}
	if err := prepare(f, dir); err != nil {
		return false, err
	}
	old, err := f.ReadFile(AuthorizedFile(dir))
	if errors.Is(err, fs.ErrNotExist) {
		old = nil
	} else if err != nil {
		return false, err
	}
	fp := ssh.FingerprintSHA256(k)
	if slices.ContainsFunc(Entries(string(old)), func(e Entry) bool { return e.Fingerprint == fp }) {
		return false, nil
	}
	text := string(old)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return true, save(f, dir, old, text+Line(k, comment)+"\n")
}

// Revoke removes a key from this account.
func Revoke(f fsx.FS, dir, fingerprint string) error {
	old, err := f.ReadFile(AuthorizedFile(dir))
	if err != nil {
		return err
	}
	text, n := Without(string(old), fingerprint)
	if n == 0 {
		return errors.New("this key is no longer in the file")
	}
	return save(f, dir, old, text)
}

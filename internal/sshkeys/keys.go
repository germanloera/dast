// Package sshkeys manages the SSH keys of the person who runs DAST. It works
// with that person's own rights only. Private keys and passphrases are never
// returned, logged or put into errors.
package sshkeys

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/validation"
)

// MinPassphrase is the shortest passphrase that DAST sets.
const MinPassphrase = 8

// Key is a key pair, or one half of it.
type Key struct {
	Path        string // of the private key, without ".pub"
	Private     bool   // the private key is here
	Public      bool   // the .pub file is here
	Type        string
	Comment     string
	Fingerprint string
	Encrypted   bool
	Line        string // the public key as written to authorized_keys
	Problem     string
}

// Name is the file name.
func (k Key) Name() string { return path.Base(k.Path) }

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+-]{0,99}$`)

// CheckName accepts a file name for a new key.
func CheckName(s string) error {
	if !nameRE.MatchString(s) || strings.HasSuffix(s, ".pub") || slices.Contains([]string{"config", "known_hosts", "authorized_keys", "authorized_keys2", "environment", "rc"}, s) {
		return errors.New("use letters, digits and . _ @ + - for the file name, without .pub, and not a name that SSH uses itself")
	}
	return nil
}

// CheckComment accepts a key comment.
func CheckComment(s string) error {
	if len(s) > 200 || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) || s != strings.TrimSpace(s) {
		return errors.New("the comment is too long, or has control characters or spaces at its ends")
	}
	return nil
}

// CheckPassphrase accepts a new passphrase, or none.
func CheckPassphrase(s string) error {
	switch {
	case s == "":
		return nil
	case utf8.RuneCountInString(s) < MinPassphrase:
		return fmt.Errorf("the passphrase must have at least %d characters, or be empty", MinPassphrase)
	case len(s) > 500 || strings.ContainsFunc(s, unicode.IsControl):
		return errors.New("the passphrase is too long or contains control characters")
	}
	return nil
}

// Line formats a public key for authorized_keys.
func Line(k ssh.PublicKey, comment string) string {
	return strings.TrimSpace(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + comment)
}

// ParsePublic reads one public key as found in a .pub file. Options are not
// accepted, because they would be lost.
func ParsePublic(s string) (ssh.PublicKey, string, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "PRIVATE KEY") {
		return nil, "", errors.New("this is a private key; never hand it out. The public key ends in .pub")
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, "", errors.New("give exactly one public key")
	}
	k, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(opts) > 0 {
		return nil, "", errors.New("this is not a public key in the usual form, for example \"ssh-ed25519 AAAA... name\"")
	}
	if strings.ContainsFunc(comment, unicode.IsControl) {
		return nil, "", errors.New("the comment contains control characters")
	}
	return k, comment, nil
}

const maxKeyFile = 64 << 10

// List finds the keys in a directory. An absent directory is empty.
func List(f fsx.FS, dir string) ([]Key, error) {
	ents, err := f.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	found := map[string]*Key{}
	get := func(p string) *Key {
		if found[p] == nil {
			found[p] = &Key{Path: p}
		}
		return found[p]
	}
	for _, e := range ents {
		p := path.Join(dir, e.Name())
		st, err := f.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxKeyFile {
			continue
		}
		b, err := f.ReadFile(p)
		if err != nil {
			continue
		}
		if base, ok := strings.CutSuffix(p, ".pub"); ok {
			k, comment, err := ParsePublic(string(b))
			if err != nil {
				continue
			}
			x := get(base)
			x.Public, x.Comment = true, comment
			x.fill(k)
		} else if block, _ := pem.Decode(b); block != nil && strings.HasSuffix(block.Type, "PRIVATE KEY") {
			x := get(p)
			x.Private = true
			if st.Mode().Perm()&0o077 != 0 {
				x.Problem = "other users may be able to read the private key"
			}
		}
	}
	var out []Key
	for _, k := range found {
		if k.Private {
			k.inspect(f)
		}
		out = append(out, *k)
	}
	slices.SortFunc(out, func(a, b Key) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

func (k *Key) fill(p ssh.PublicKey) {
	k.Type, k.Fingerprint, k.Line = p.Type(), ssh.FingerprintSHA256(p), Line(p, k.Comment)
}

// inspect compares the private key with the public one.
func (k *Key) inspect(f fsx.FS) {
	b, err := f.ReadFile(k.Path)
	if err != nil {
		return
	}
	var pub ssh.PublicKey
	signer, err := ssh.ParsePrivateKey(b)
	var locked *ssh.PassphraseMissingError
	switch {
	case err == nil:
		pub = signer.PublicKey()
	case errors.As(err, &locked):
		k.Encrypted, pub = true, locked.PublicKey
	}
	if pub == nil {
		return // an old format that hides the public key, or a hardware key
	}
	if !k.Public {
		k.fill(pub)
	} else if ssh.FingerprintSHA256(pub) != k.Fingerprint {
		k.Problem = "the .pub file belongs to another private key"
	}
}

// create writes a new file and never replaces one.
func create(f fsx.FS, p string, data []byte, mode fs.FileMode) (err error) {
	h, err := os.OpenFile(f.Host(p), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists already and is not replaced", p)
	}
	if err != nil {
		return err
	}
	defer func() {
		h.Close()
		if err != nil {
			os.Remove(f.Host(p))
		}
	}()
	if err := h.Chmod(mode); err != nil {
		return err
	}
	// File systems without permissions, as on many USB sticks, ignore this.
	if st, err := h.Stat(); err != nil || st.Mode().Perm() != mode {
		return fmt.Errorf("%s cannot be protected from other users on this file system", p)
	}
	if _, err := h.Write(data); err != nil {
		return err
	}
	return h.Sync()
}

// prepare makes a protected directory, or checks an existing one.
func prepare(f fsx.FS, dir string) error {
	if err := validation.AbsPath(dir); err != nil {
		return err
	}
	if !f.Exists(dir) {
		if err := f.CheckTrusted(path.Dir(dir)); err != nil {
			return err
		}
		if err := os.Mkdir(f.Host(dir), 0o700); err != nil {
			return err
		}
	}
	return f.CheckTrusted(dir)
}

// Generate makes an Ed25519 key pair at p and p.pub.
func Generate(f fsx.FS, p, comment, passphrase string) (Key, error) {
	k := Key{Path: p, Private: true, Public: true, Comment: comment, Encrypted: passphrase != ""}
	if err := errors.Join(validation.AbsPath(p), CheckName(path.Base(p)), CheckComment(comment), CheckPassphrase(passphrase)); err != nil {
		return k, err
	}
	for _, q := range []string{p, p + ".pub"} {
		if _, err := f.Lstat(q); !errors.Is(err, fs.ErrNotExist) {
			return k, fmt.Errorf("%s exists already and is not replaced", q)
		}
	}
	if err := prepare(f, path.Dir(p)); err != nil {
		return k, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return k, err
	}
	b, pub, err := encode(priv, comment, passphrase)
	if err != nil {
		return k, err
	}
	k.fill(pub)
	if err := create(f, p, b, 0o600); err != nil {
		return k, err
	}
	if err := create(f, p+".pub", []byte(k.Line+"\n"), 0o644); err != nil {
		return k, errors.Join(err, os.Remove(f.Host(p))) // made a moment ago
	}
	return k, nil
}

// encode writes a private key in OpenSSH's format and reads it back.
func encode(key crypto.PrivateKey, comment, passphrase string) ([]byte, ssh.PublicKey, error) {
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, nil, err
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, comment, []byte(passphrase))
	}
	if err != nil {
		return nil, nil, err
	}
	b := pem.EncodeToMemory(block)
	back, err := parse(b, passphrase)
	if err != nil {
		return nil, nil, err
	}
	if s, err := ssh.NewSignerFromKey(back); err != nil || !bytes.Equal(s.PublicKey().Marshal(), signer.PublicKey().Marshal()) {
		return nil, nil, errors.New("the new key could not be read back")
	}
	return b, signer.PublicKey(), nil
}

func parse(b []byte, passphrase string) (crypto.PrivateKey, error) {
	if passphrase == "" {
		return ssh.ParseRawPrivateKey(b)
	}
	return ssh.ParseRawPrivateKeyWithPassphrase(b, []byte(passphrase))
}

// ErrPassphrase reports a wrong or missing passphrase.
var ErrPassphrase = errors.New("the passphrase is wrong")

// Signer opens a private key for use.
func Signer(f fsx.FS, p, passphrase string) (ssh.Signer, error) {
	b, err := f.ReadFile(p)
	if err != nil {
		return nil, err
	}
	k, err := parse(b, passphrase)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if passphrase != "" || errors.As(err, &missing) {
			return nil, ErrPassphrase
		}
		return nil, fmt.Errorf("%s cannot be used: %w", p, err)
	}
	return ssh.NewSignerFromKey(k)
}

func own(mode fs.FileMode) fsx.Meta { return fsx.Meta{Mode: mode, UID: os.Getuid(), GID: os.Getgid()} }

// SetComment changes the comment in both files. Private keys in other formats
// have none, so only the .pub file changes there.
func SetComment(f fsx.FS, k Key, comment, passphrase string) error {
	if err := CheckComment(comment); err != nil {
		return err
	}
	if !k.Public {
		return errors.New("there is no .pub file")
	}
	pub, _, err := ParsePublic(k.Line)
	if err != nil {
		return err
	}
	if k.Private {
		b, err := f.ReadFile(k.Path)
		if err != nil {
			return err
		}
		if block, _ := pem.Decode(b); block != nil && block.Type == "OPENSSH PRIVATE KEY" && !strings.HasPrefix(k.Type, "sk-") {
			key, err := parse(b, passphrase)
			if err != nil {
				return ErrPassphrase
			}
			out, got, err := encode(key, comment, passphrase)
			if err != nil {
				return err
			}
			if !bytes.Equal(got.Marshal(), pub.Marshal()) {
				return errors.New("the .pub file belongs to another private key")
			}
			if err := f.WriteAtomic(k.Path, out, own(0o600)); err != nil {
				return err
			}
		}
	}
	return f.WriteAtomic(k.Path+".pub", []byte(Line(pub, comment)+"\n"), own(0o644))
}

// Import saves somebody's public key as name.pub.
func Import(f fsx.FS, dir, name, text string) (Key, error) {
	k := Key{Path: path.Join(dir, name), Public: true}
	if err := CheckName(name); err != nil {
		return k, err
	}
	pub, comment, err := ParsePublic(text)
	if err != nil {
		return k, err
	}
	if _, err := f.Lstat(k.Path); err == nil {
		return k, fmt.Errorf("%s exists already; choose another name", k.Path)
	}
	if err := prepare(f, dir); err != nil {
		return k, err
	}
	k.Comment = comment
	k.fill(pub)
	return k, create(f, k.Path+".pub", []byte(k.Line+"\n"), 0o644)
}

// ExportPublic copies the public key to a new file.
func ExportPublic(f fsx.FS, k Key, to string) error {
	if err := validation.AbsPath(to); err != nil {
		return err
	}
	return create(f, to, []byte(k.Line+"\n"), 0o644)
}

// ExportPrivate copies the private key to a new file that only its owner can
// read.
func ExportPrivate(f fsx.FS, k Key, to string) error {
	if err := validation.AbsPath(to); err != nil {
		return err
	}
	b, err := f.ReadFile(k.Path)
	if err != nil {
		return err
	}
	return create(f, to, b, 0o600)
}

// Delete removes both files of a key.
func Delete(f fsx.FS, k Key) error {
	var errs []error
	for _, p := range []string{k.Path, k.Path + ".pub"} {
		if st, err := f.Lstat(p); err == nil && st.Mode().IsRegular() {
			errs = append(errs, f.Remove(p))
		}
	}
	return errors.Join(errs...)
}

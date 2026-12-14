// Package fsx provides file access relative to a system root, with atomic
// writes that refuse to follow links or use directories others can change.
package fsx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// FS maps logical absolute paths such as /etc/fstab below Root. Root is "/"
// on a real system and a fixture directory in tests.
type FS struct {
	root string
	over *map[string][]byte // see With
}

// With returns a view for reading, in which some files have other contents, or
// are missing if that is nil. Only ReadFile, ReadString and Glob know it; it
// answers how programs would judge files that are not written yet.
func (f FS) With(files map[string][]byte) FS { f.over = &files; return f }

// New returns an FS rooted at dir.
func New(dir string) FS { return FS{root: filepath.Clean(dir)} }

// IsHost reports whether this is the real system root.
func (f FS) IsHost() bool { return f.root == "/" }

// Host converts a logical path to a path usable with package os.
func (f FS) Host(p string) string { return filepath.Join(f.root, p) }

func (f FS) logical(host string) string {
	if f.root == "/" {
		return host
	}
	if r := strings.TrimPrefix(host, f.root); r != "" {
		return r
	}
	return "/"
}

// MaxRead bounds ReadFile.
const MaxRead = 64 << 20

// ReadFile reads a regular file of at most MaxRead bytes.
func (f FS) ReadFile(p string) ([]byte, error) {
	if f.over != nil {
		if b, ok := (*f.over)[p]; ok {
			if b == nil {
				return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
			}
			return slices.Clone(b), nil
		}
	}
	// O_NONBLOCK keeps a FIFO from blocking the open.
	h, err := os.OpenFile(f.Host(p), os.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if st, err := h.Stat(); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	b, err := io.ReadAll(io.LimitReader(h, MaxRead+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxRead {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, MaxRead)
	}
	return b, nil
}

// ReadString returns the trimmed content of a small file, or "".
func (f FS) ReadString(p string) string {
	b, err := f.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Lstat does not follow a final symbolic link.
func (f FS) Lstat(p string) (fs.FileInfo, error) { return os.Lstat(f.Host(p)) }

// Stat follows symbolic links.
func (f FS) Stat(p string) (fs.FileInfo, error) { return os.Stat(f.Host(p)) }

// Readlink returns the target of a symbolic link.
func (f FS) Readlink(p string) (string, error) { return os.Readlink(f.Host(p)) }

// ReadDir lists a directory sorted by name.
func (f FS) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(f.Host(p)) }

// Exists reports whether p exists, following links.
func (f FS) Exists(p string) bool { _, err := f.Stat(p); return err == nil }

// Glob returns sorted logical paths matching pattern.
func (f FS) Glob(pattern string) []string {
	m, _ := filepath.Glob(f.Host(pattern))
	for i := range m {
		m[i] = f.logical(m[i])
	}
	if f.over != nil {
		for p, b := range *f.over {
			m = slices.DeleteFunc(m, func(x string) bool { return x == p })
			if ok, _ := filepath.Match(pattern, p); ok && b != nil {
				m = append(m, p)
			}
		}
	}
	sort.Strings(m)
	return m
}

// Meta is the ownership and protection of a file.
type Meta struct {
	Mode   fs.FileMode       `json:"mode"`
	UID    int               `json:"uid"`
	GID    int               `json:"gid"`
	Xattrs map[string][]byte `json:"xattrs,omitempty"`
}

// MetaOf reads ownership, mode and extended attributes (which hold ACLs)
// without following a final link.
func (f FS) MetaOf(p string) (Meta, error) {
	st, err := f.Lstat(p)
	if err != nil {
		return Meta{}, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return Meta{}, errors.New("no ownership information")
	}
	m := Meta{Mode: st.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky),
		UID: int(sys.Uid), GID: int(sys.Gid)}
	if st.Mode()&fs.ModeSymlink == 0 {
		m.Xattrs, err = readXattrs(f.Host(p))
	}
	return m, err
}

func readXattrs(host string) (map[string][]byte, error) {
	n, err := unix.Llistxattr(host, nil)
	if err == unix.ENOTSUP || (err == nil && n == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list attributes of %s: %w", host, err)
	}
	buf := make([]byte, n)
	if n, err = unix.Llistxattr(host, buf); err != nil {
		return nil, fmt.Errorf("list attributes of %s: %w", host, err)
	}
	out := map[string][]byte{}
	for _, name := range strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), "\x00") {
		size, err := unix.Lgetxattr(host, name, nil)
		if err != nil {
			return nil, fmt.Errorf("read attribute %s of %s: %w", name, host, err)
		}
		v := make([]byte, size)
		if size > 0 {
			if size, err = unix.Lgetxattr(host, name, v); err != nil {
				return nil, fmt.Errorf("read attribute %s of %s: %w", name, host, err)
			}
		}
		out[name] = v[:size]
	}
	return out, nil
}

// CheckTrusted verifies that nobody except root or the current user can
// rename or replace entries in dir or any directory above it. Without this a
// privileged write could be redirected.
func (f FS) CheckTrusted(dir string) error {
	host, err := filepath.EvalSymlinks(f.Host(dir))
	if err != nil {
		return err
	}
	euid := uint32(os.Geteuid())
	for {
		st, err := os.Lstat(host)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("%s is not a directory", f.logical(host))
		}
		sys := st.Sys().(*syscall.Stat_t)
		if sys.Uid != 0 && sys.Uid != euid {
			return fmt.Errorf("refusing to use %s: it belongs to another user (uid %d)", f.logical(host), sys.Uid)
		}
		// Group write is acceptable only where the group is root's or our own.
		wide := st.Mode().Perm()&0o002 != 0 ||
			(st.Mode().Perm()&0o020 != 0 && sys.Gid != 0 && (euid == 0 || int(sys.Gid) != os.Getegid()))
		if wide && st.Mode()&fs.ModeSticky == 0 {
			return fmt.Errorf("refusing to use %s: other users can write to it", f.logical(host))
		}
		if host == f.root || host == "/" {
			return nil
		}
		host = filepath.Dir(host)
	}
}

// WriteAtomic replaces p with data. A reader sees the old or the new content,
// never a mixture. A final symbolic link is refused.
func (f FS) WriteAtomic(p string, data []byte, m Meta) (err error) {
	dir := filepath.Dir(p)
	if err := f.CheckTrusted(dir); err != nil {
		return err
	}
	if st, err := f.Lstat(p); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("refusing to replace %s: it is not a regular file", p)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp := filepath.Join(f.Host(dir), ".dast-"+randomHex(8)+".tmp")
	h, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		h.Close()
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if _, err = h.Write(data); err != nil {
		return err
	}
	if err = applyMeta(tmp, m); err != nil {
		return err
	}
	if err = h.Sync(); err != nil {
		return err
	}
	if err = os.Rename(tmp, f.Host(p)); err != nil {
		return err
	}
	return syncDir(f.Host(dir))
}

// applyMeta sets the owner first because chown clears setuid bits.
func applyMeta(host string, m Meta) error {
	if os.Geteuid() == 0 {
		if err := os.Lchown(host, m.UID, m.GID); err != nil {
			return err
		}
	}
	if err := os.Chmod(host, m.Mode); err != nil {
		return err
	}
	for k, v := range m.Xattrs {
		if err := unix.Lsetxattr(host, k, v, 0); err != nil {
			return fmt.Errorf("set attribute %s: %w", k, err)
		}
	}
	return nil
}

// WriteSymlink atomically creates or replaces the link p. It refuses to
// replace a directory.
func (f FS) WriteSymlink(p, target string, uid, gid int) error {
	dir := filepath.Dir(p)
	if err := f.CheckTrusted(dir); err != nil {
		return err
	}
	if st, err := f.Lstat(p); err == nil && st.IsDir() {
		return fmt.Errorf("refusing to replace directory %s with a link", p)
	}
	tmp := filepath.Join(f.Host(dir), ".dast-"+randomHex(8)+".tmp")
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Lchown(tmp, uid, gid); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, f.Host(p)); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(f.Host(dir))
}

// Remove deletes a file, a link or an empty directory. It is never recursive,
// and a missing path is fine.
func (f FS) Remove(p string) error {
	if err := f.CheckTrusted(filepath.Dir(p)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	err := unix.Unlink(f.Host(p))
	if err == unix.EISDIR {
		err = unix.Rmdir(f.Host(p))
	}
	if err != nil && err != unix.ENOENT {
		return &fs.PathError{Op: "remove", Path: p, Err: err}
	}
	return nil
}

// Mkdir creates one directory with the given ownership if it is missing.
func (f FS) Mkdir(p string, m Meta) error {
	if st, err := f.Lstat(p); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", p)
		}
		return nil
	}
	if err := f.CheckTrusted(filepath.Dir(p)); err != nil {
		return err
	}
	if err := os.Mkdir(f.Host(p), 0o700); err != nil {
		return err
	}
	return applyMeta(f.Host(p), m)
}

// MkdirAll creates p and missing parents, all with the given mode, owned by
// the current user.
func (f FS) MkdirAll(p string, mode fs.FileMode) error {
	if st, err := f.Stat(p); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", p)
		}
		return f.CheckTrusted(p)
	}
	if parent := filepath.Dir(p); parent != p {
		if err := f.MkdirAll(parent, mode); err != nil {
			return err
		}
	}
	return f.Mkdir(p, Meta{Mode: mode, UID: os.Geteuid(), GID: os.Getegid()})
}

func syncDir(host string) error {
	d, err := os.Open(host)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}

// RandomID returns n random bytes in hexadecimal.
func RandomID(n int) string { return randomHex(n) }

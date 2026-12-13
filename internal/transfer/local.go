package transfer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// umask is what this user takes away from new files. It is read once, before
// other goroutines create files.
var umask = func() fs.FileMode {
	u := unix.Umask(0o077)
	unix.Umask(u)
	return fs.FileMode(u)
}()

// Local is this computer. Writing is possible only below Base, after Open.
type Local struct {
	HomeDir string
	Base    string
	root    *os.Root
}

var _ Side = (*Local)(nil)

// Open creates the target directory if necessary. From then on nothing can be
// written outside of it, not even through links.
func (l *Local) Open(ctx context.Context) error {
	if err := os.MkdirAll(l.Base, 0o755); err != nil {
		return err
	}
	var err error
	l.root, err = os.OpenRoot(l.Base)
	return err
}

// Close ends the access to the target directory.
func (l *Local) Close() error {
	if l.root == nil {
		return nil
	}
	return l.root.Close()
}

// rel turns a path below Base into one for the root.
func (l *Local) rel(p string) (*os.Root, string, error) {
	if l.root == nil {
		return nil, "", errors.New("internal error: the target directory is not open")
	}
	r, err := filepath.Rel(l.Base, p)
	if err != nil || !filepath.IsLocal(r) {
		return nil, "", fmt.Errorf("%s is outside of %s", p, l.Base)
	}
	return l.root, r, nil
}

func infoOf(st fs.FileInfo) Info {
	i := Info{Name: st.Name(), Size: st.Size(), Mode: st.Mode(), Time: st.ModTime(), UID: -1}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		i.UID = int(s.Uid)
	}
	return i
}

// Home implements Side.
func (l *Local) Home() string { return l.HomeDir }

// UID implements Side.
func (l *Local) UID() int { return os.Geteuid() }

// Stat implements Side.
func (l *Local) Stat(_ context.Context, p string) (Info, error) {
	st, err := os.Stat(p)
	if err != nil {
		return Info{}, err
	}
	return infoOf(st), nil
}

// Lstat implements Side.
func (l *Local) Lstat(_ context.Context, p string) (Info, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return Info{}, err
	}
	return infoOf(st), nil
}

// List implements Side.
func (l *Local) List(_ context.Context, dir string) ([]Info, error) {
	d, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(d))
	for _, e := range d {
		st, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // deleted meanwhile
		}
		if err != nil {
			return nil, err
		}
		out = append(out, infoOf(st))
	}
	return out, nil
}

// Real implements Side.
func (l *Local) Real(_ context.Context, p string) (string, error) { return filepath.EvalSymlinks(p) }

// Mkdir implements Side.
func (l *Local) Mkdir(_ context.Context, p string, mode fs.FileMode) error {
	r, n, err := l.rel(p)
	if err != nil {
		return err
	}
	return r.Mkdir(n, mode)
}

// Chmod implements Side.
func (l *Local) Chmod(_ context.Context, p string, mode fs.FileMode) error {
	r, n, err := l.rel(p)
	if err != nil {
		return err
	}
	return r.Chmod(n, mode)
}

// Chtimes implements Side.
func (l *Local) Chtimes(_ context.Context, p string, t time.Time) error {
	r, n, err := l.rel(p)
	if err != nil {
		return err
	}
	return r.Chtimes(n, t, t)
}

// Remove implements Side.
func (l *Local) Remove(_ context.Context, p string) error {
	r, n, err := l.rel(p)
	if err != nil {
		return err
	}
	return r.Remove(n)
}

// Place implements Side.
func (l *Local) Place(_ context.Context, part, target string, replace bool, old string) error {
	r, from, err := l.rel(part)
	if err != nil {
		return err
	}
	_, to, err := l.rel(target)
	if err != nil {
		return err
	}
	if replace {
		if old != "" {
			_, o, err := l.rel(old)
			if err != nil {
				return err
			}
			if err := r.Link(to, o); errors.Is(err, fs.ErrExist) {
				return err
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				// The file system has no hard links.
				if err := r.Rename(to, o); err != nil {
					return err
				}
				if err := r.Rename(from, to); err != nil {
					return errors.Join(err, r.Rename(o, to))
				}
				return nil
			}
		}
		return r.Rename(from, to)
	}
	err = r.Link(from, to)
	switch {
	case err == nil:
		return r.Remove(from)
	case errors.Is(err, fs.ErrExist):
		return ErrExists
	}
	if _, err := r.Lstat(to); err == nil {
		return ErrExists
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return r.Rename(from, to)
}

// Free implements Side.
func (l *Local) Free(_ context.Context, p string) (uint64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(p, &st) != nil {
		return 0, false
	}
	return st.Bavail * uint64(st.Frsize), true
}

// Denied implements Side.
func (l *Local) Denied(_ context.Context, paths []string, write bool) []string {
	want := uint32(unix.R_OK)
	if write {
		want = unix.W_OK | unix.X_OK
	}
	var out []string
	for _, p := range paths {
		if errors.Is(unix.Faccessat(unix.AT_FDCWD, p, want, unix.AT_EACCESS), unix.EACCES) || write && errors.Is(unix.Faccessat(unix.AT_FDCWD, p, want, unix.AT_EACCESS), unix.EROFS) {
			out = append(out, p)
		}
	}
	return out
}

// Owned implements Side.
func (l *Local) Owned(ctx context.Context, part string) bool {
	st, err := l.Lstat(ctx, part)
	return err == nil && untouched(st) && st.UID == os.Geteuid()
}

// source opens a file for an upload, without following a link or waiting for
// a pipe.
func (l *Local) source(p string) (*os.File, Info, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, Info{}, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = fmt.Errorf("%s is no longer a regular file", p)
	}
	if err != nil {
		f.Close()
		return nil, Info{}, err
	}
	return f, infoOf(st), nil
}

// part opens the temporary file of a download.
func (l *Local) part(p string, resume bool) (*os.File, error) {
	r, n, err := l.rel(p)
	if err != nil {
		return nil, err
	}
	flag := os.O_RDWR
	if !resume {
		flag |= os.O_CREATE | os.O_EXCL
	}
	return r.OpenFile(n, flag|unix.O_NOFOLLOW, partMode)
}

// plain shortens errors of the operating system: the path is shown anyway.
func plain(err error) string {
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return "no space is left"
	case errors.Is(err, fs.ErrNotExist):
		return "no such file or directory"
	case errors.As(err, &pe):
		return pe.Err.Error()
	case errors.As(err, &le):
		return le.Err.Error()
	}
	return strings.TrimSpace(err.Error())
}

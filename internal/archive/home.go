package archive

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/fsx"
)

// home is a directory that belongs to a user. The user can put links in the
// way at any moment, so everything below it goes through os.Root, which never
// leaves the directory, and what is written there belongs to the user.
type home struct {
	dir      string
	uid, gid int
}

// homeOf returns nil for a path that only root can redirect.
func homeOf(f fsx.FS, p string) (*home, error) {
	dir, _, ok := inHome(p)
	if !ok || dir == "/root" {
		d := path.Dir(p)
		for !f.Exists(d) {
			d = path.Dir(d)
		}
		if f.CheckTrusted(d) == nil {
			return nil, nil
		}
		dir = d
	}
	st, err := f.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the directory %s does not exist", dir)
	}
	if err != nil {
		return nil, err
	}
	x := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || x.Uid == 0 && os.Geteuid() == 0 {
		return nil, fmt.Errorf("%s belongs to root, but is not a place that only root can change", dir)
	}
	return &home{dir, int(x.Uid), int(x.Gid)}, nil
}

// open opens the directory, and makes sure that it is still the one that was
// looked at.
func (h *home) open(f fsx.FS) (*os.Root, error) {
	r, err := os.OpenRoot(f.Host(h.dir))
	if err != nil {
		return nil, err
	}
	st, err := r.Stat(".")
	if err == nil && int(st.Sys().(*syscall.Stat_t).Uid) != h.uid {
		err = fmt.Errorf("%s was exchanged", h.dir)
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (h *home) rel(p string) string { return strings.TrimPrefix(p, h.dir+"/") }

// now reads a file again without following links.
func (h *home) now(r *os.Root, rel string) (s state, err error) {
	g, err := r.OpenFile(rel, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer g.Close()
	st, err := g.Stat()
	if err != nil {
		return s, err
	}
	if !st.Mode().IsRegular() {
		return state{kind: "other"}, nil
	}
	b, err := io.ReadAll(io.LimitReader(g, maxFile+1))
	x := st.Sys().(*syscall.Stat_t)
	return state{kind: File, mode: st.Mode().Perm(), uid: int(x.Uid), gid: int(x.Gid), b: b}, err
}

// put brings a file from one state to another, if it is still in the first.
func (h *home) put(f fsx.FS, p string, from, to state) error {
	r, err := h.open(f)
	if err != nil {
		return err
	}
	defer r.Close()
	rel := h.rel(p)
	if s, err := h.now(r, rel); err != nil {
		return err
	} else if s.print() != from.print() {
		return fmt.Errorf("%s changed in the meantime", p)
	}
	if to.kind == "" {
		return r.Remove(rel)
	}
	dir := path.Dir(rel)
	if dir != "." {
		made := ""
		for _, part := range strings.Split(dir, "/") {
			made = path.Join(made, part)
			if err := r.Mkdir(made, 0o700); errors.Is(err, fs.ErrExist) {
				continue
			} else if err != nil {
				return err
			}
			if os.Geteuid() == 0 {
				if err := r.Lchown(made, h.uid, h.gid); err != nil {
					return err
				}
			}
		}
	}
	tmp := path.Join(dir, ".dast-"+fsx.RandomID(8)+".tmp")
	g, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = g.Write(to.b)
	if err == nil && os.Geteuid() == 0 {
		err = g.Chown(to.uid, to.gid)
	}
	if err == nil {
		err = g.Chmod(to.mode)
	}
	if err = errors.Join(err, g.Sync(), g.Close()); err == nil {
		err = r.Rename(tmp, rel)
	}
	if err != nil {
		r.Remove(tmp)
	}
	return err
}

package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/remote"
)

// ErrNoSFTP reports that a server offers no SFTP, so that SCP may be tried.
var ErrNoSFTP = errors.New("this server offers no SFTP")

// maxListing limits what a server may send as the list of one directory.
const maxListing = 64 << 20

// SFTP is a server that is reached with SFTP.
type SFTP struct {
	shell // for checksums and tests of rights, where the server allows commands
	f     *sftp.Client
	s     *ssh.Session
	in    *metered
	home  string
}

var _ Far = (*SFTP)(nil)

// metered ends a connection on which a server sends without end.
type metered struct {
	r    io.Reader
	on   atomic.Bool
	left atomic.Int64
}

func (m *metered) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if m.on.Load() && m.left.Add(-int64(n)) < 0 {
		return 0, errors.New("the server sent too much")
	}
	return n, err
}

// OpenSFTP starts SFTP on a connection.
func OpenSFTP(ctx context.Context, c *remote.Client) (*SFTP, error) {
	ses, err := c.NewSession()
	if err != nil {
		return nil, err
	}
	in, e1 := ses.StdinPipe()
	out, e2 := ses.StdoutPipe()
	if err := errors.Join(e1, e2); err != nil {
		ses.Close()
		return nil, err
	}
	s := &SFTP{s: ses, in: &metered{r: out}}
	stop := context.AfterFunc(ctx, func() { ses.Close() })
	defer stop()
	if err = ses.RequestSubsystem("sftp"); err == nil {
		s.f, err = sftp.NewClientPipe(s.in, in, sftp.UseConcurrentWrites(true))
	}
	if err != nil {
		ses.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !c.Alive(10 * time.Second) {
			return nil, fmt.Errorf("the connection was lost: %w", err)
		}
		return nil, ErrNoSFTP
	}
	if s.home, err = s.f.Getwd(); err == nil && !path.IsAbs(s.home) {
		err = errors.New("the server sent an invalid home directory")
	}
	if err != nil {
		s.f.Close()
		return nil, err
	}
	s.shell = probeShell(ctx, c)
	return s, nil
}

// Protocol implements Far.
func (s *SFTP) Protocol() string { return "SFTP" }

// Resumes implements Far.
func (s *SFTP) Resumes() bool { return true }

// Home implements Side.
func (s *SFTP) Home() string { return s.home }

// Alive implements Far.
func (s *SFTP) Alive() bool {
	_, err := s.f.Lstat("/")
	var st *sftp.StatusError
	return (err == nil || errors.As(err, &st) || errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist)) && s.c.Alive(10*time.Second)
}

// Close implements Far.
func (s *SFTP) Close() error {
	go s.f.Close() // may wait for a server that does not answer
	return s.c.Close()
}

func info(st fs.FileInfo, err error) (Info, error) {
	if err != nil {
		return Info{}, err
	}
	if st.Size() < 0 {
		return Info{}, errors.New("the server sent an invalid size")
	}
	i := Info{Name: st.Name(), Size: st.Size(), Mode: st.Mode(), Time: st.ModTime(), UID: -1}
	if x, ok := st.Sys().(*sftp.FileStat); ok {
		i.UID = int(x.UID)
	}
	return i, nil
}

// Stat implements Side.
func (s *SFTP) Stat(_ context.Context, p string) (Info, error) { return info(s.f.Stat(p)) }

// Lstat implements Side.
func (s *SFTP) Lstat(_ context.Context, p string) (Info, error) { return info(s.f.Lstat(p)) }

// List implements Side.
func (s *SFTP) List(ctx context.Context, dir string) ([]Info, error) {
	// Lists are read before copying starts, so nothing else is counted.
	s.in.left.Store(maxListing)
	s.in.on.Store(true)
	defer s.in.on.Store(false)
	l, err := s.f.ReadDirContext(ctx, dir)
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(l))
	for _, st := range l {
		i, err := info(st, nil)
		if err == nil {
			err = checkName(i.Name)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, nil
}

// Real implements Side. Not all servers resolve the last link by themselves.
func (s *SFTP) Real(_ context.Context, p string) (string, error) {
	for range 40 {
		r, err := s.f.RealPath(p)
		if err != nil {
			return "", err
		}
		if !path.IsAbs(r) {
			return "", errors.New("the server sent an invalid path")
		}
		st, err := s.f.Lstat(r)
		if err != nil || st.Mode()&fs.ModeSymlink == 0 {
			return r, err
		}
		l, err := s.f.ReadLink(r)
		if err != nil {
			return "", err
		}
		if p = l; !path.IsAbs(l) {
			p = path.Join(path.Dir(r), l)
		}
	}
	return "", errors.New("too many links")
}

// Mkdir implements Side.
func (s *SFTP) Mkdir(_ context.Context, p string, mode fs.FileMode) error {
	if err := s.f.Mkdir(p); err != nil {
		return err
	}
	return s.f.Chmod(p, mode)
}

// Chmod implements Side.
func (s *SFTP) Chmod(_ context.Context, p string, mode fs.FileMode) error {
	return s.f.Chmod(p, mode)
}

// Chtimes implements Side.
func (s *SFTP) Chtimes(_ context.Context, p string, t time.Time) error { return s.f.Chtimes(p, t, t) }

// Remove implements Side.
func (s *SFTP) Remove(_ context.Context, p string) error { return s.f.Remove(p) }

func (s *SFTP) has(ext string) bool { _, ok := s.f.HasExtension(ext); return ok }

func (s *SFTP) exists(p string) bool { _, err := s.f.Lstat(p); return err == nil }

// Place implements Side.
func (s *SFTP) Place(_ context.Context, part, target string, replace bool, old string) error {
	if !replace {
		if s.exists(target) {
			return ErrExists
		}
		// This kind of renaming fails if the name is taken meanwhile.
		err := s.f.Rename(part, target)
		if err != nil && s.exists(target) {
			return ErrExists
		}
		return err
	}
	if old != "" && s.exists(old) {
		return errors.New("the name for the old version is taken")
	}
	if s.has("posix-rename@openssh.com") {
		if old != "" && s.f.Link(target, old) != nil {
			if err := s.f.PosixRename(target, old); err != nil {
				return err
			}
			if err := s.f.PosixRename(part, target); err != nil {
				return errors.Join(err, s.f.PosixRename(old, target))
			}
			return nil
		}
		return s.f.PosixRename(part, target)
	}
	// Other servers cannot replace in one step.
	aside := old
	if aside == "" {
		aside = part + ".old"
	}
	if err := s.f.Rename(target, aside); err != nil {
		return err
	}
	if err := s.f.Rename(part, target); err != nil {
		return errors.Join(err, s.f.Rename(aside, target))
	}
	if old == "" {
		return s.f.Remove(aside)
	}
	return nil
}

// Free implements Side.
func (s *SFTP) Free(_ context.Context, p string) (uint64, bool) {
	if !s.has("statvfs@openssh.com") {
		return 0, false
	}
	st, err := s.f.StatVFS(p)
	if err != nil {
		return 0, false
	}
	return st.Frsize * st.Bavail, true
}

// Denied implements Side.
func (s *SFTP) Denied(ctx context.Context, paths []string, write bool) []string {
	return s.denied(ctx, paths, write)
}

// Owned implements Side. Only the owner can change permissions, except that
// the administrator can do it everywhere.
func (s *SFTP) Owned(_ context.Context, part string) bool {
	st, err := info(s.f.Lstat(part))
	if err != nil || !untouched(st) {
		return false
	}
	switch {
	case s.uid >= 0:
		return st.UID == s.uid
	case s.c.Server.User == "root":
		return st.UID == 0
	}
	return s.f.Chmod(part, partMode) == nil
}

// Hash implements Far.
func (s *SFTP) Hash(ctx context.Context, p string) (string, error) {
	if s.hashes {
		// Commands may see other paths than SFTP on some servers.
		if h, err := s.hash(ctx, p); err == nil || ctx.Err() != nil {
			return h, err
		}
	}
	return readBack(ctx, s, p)
}

// Read implements Far.
func (s *SFTP) Read(_ context.Context, p string, off int64, w io.Writer) error {
	f, err := s.f.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	_, err = f.WriteTo(w)
	return err
}

// Write implements Far.
func (s *SFTP) Write(_ context.Context, p string, off, size int64, r io.Reader) error {
	flag := os.O_WRONLY
	if off == 0 {
		flag |= os.O_CREATE | os.O_EXCL
	}
	f, err := s.f.OpenFile(p, flag)
	if err != nil {
		return err
	}
	defer f.Close()
	if off == 0 {
		// Nobody else may read it before it has its final permissions.
		if err := f.Chmod(partMode); err != nil {
			return err
		}
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	if _, err := f.ReadFrom(io.LimitReader(r, size-off)); err != nil {
		return err
	}
	if s.has("fsync@openssh.com") {
		if err := f.Sync(); err != nil {
			return err
		}
	}
	return f.Close()
}

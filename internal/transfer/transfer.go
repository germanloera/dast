// Package transfer copies files between this computer and servers. It speaks
// SFTP, or SCP where a server offers nothing better, over the connections of
// package remote.
//
// A file is written under a temporary name and gets its final name only when
// it is complete and checked. Names that a server sends are never trusted.
package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"
)

// Exist says what happens with files that are already at the target.
type Exist string

// The policies for existing files.
const (
	Skip    Exist = "skip"
	Keep    Exist = "keep" // replace, but keep the old version next to it
	Replace Exist = "replace"
)

// Options of a transfer. The zero value is the careful choice except for
// Verify, which callers switch on.
type Options struct {
	Exist  Exist `json:"exist"`
	Verify bool  `json:"verify"`          // compare SHA-256 values
	Mode   bool  `json:"mode,omitempty"`  // keep permissions
	Times  bool  `json:"times,omitempty"` // keep dates
	SCP    bool  `json:"scp,omitempty"`   // use SCP even if there is SFTP
}

// Job describes what to copy between this computer and one server.
type Job struct {
	Upload  bool
	Sources []string // absolute paths
	Base    string   // absolute path of the target directory
	Rename  string   // new name, for a single source
	Options Options
}

// Info describes a file on either side.
type Info struct {
	Name string
	Size int64
	Mode fs.FileMode
	Time time.Time
	UID  int
}

func (i Info) same(o Info) bool { return i.Size == o.Size && i.Time.Unix() == o.Time.Unix() }

// Side is the part of a file system that planning and finishing need. Paths
// are absolute.
type Side interface {
	Home() string
	// UID is the number of the user there, or -1 if it is not known.
	UID() int
	Stat(ctx context.Context, p string) (Info, error)
	Lstat(ctx context.Context, p string) (Info, error)
	List(ctx context.Context, dir string) ([]Info, error)
	// Real resolves a link that the user selected.
	Real(ctx context.Context, p string) (string, error)
	Mkdir(ctx context.Context, p string, mode fs.FileMode) error
	Chmod(ctx context.Context, p string, mode fs.FileMode) error
	Chtimes(ctx context.Context, p string, t time.Time) error
	Remove(ctx context.Context, p string) error
	// Place gives a finished file its name. Without replace it fails if the
	// name is taken. If old is set, the replaced file gets that name.
	Place(ctx context.Context, part, target string, replace bool, old string) error
	// Free is the space that this user can fill.
	Free(ctx context.Context, p string) (free uint64, known bool)
	// Denied returns those of the paths that cannot be read, or with write
	// those where nothing can be created. Unknown is reported as allowed.
	Denied(ctx context.Context, paths []string, write bool) []string
	// Owned reports whether an unfinished file is really this user's.
	Owned(ctx context.Context, part string) bool
}

// Far is the side of a server.
type Far interface {
	Side
	Protocol() string
	Resumes() bool
	// Read writes the content from off on to w.
	Read(ctx context.Context, p string, off int64, w io.Writer) error
	// Write stores r, which has size-off bytes, from off on.
	Write(ctx context.Context, p string, off, size int64, r io.Reader) error
	Hash(ctx context.Context, p string) (string, error)
	Alive() bool
	Close() error
}

const (
	maxFiles = 100_000
	maxDepth = 100
	// Data that was sent but not confirmed when a connection broke may have
	// holes. That is at most 2 MiB, so a resumed copy steps back further.
	stepBack = 4 << 20
	partMode = fs.FileMode(0o600)
)

// ErrExists reports that a target appeared after the plan was made.
var ErrExists = errors.New("a file with this name has appeared there meanwhile; it was not replaced")

// untouched reports whether nobody else could have written to a part.
func untouched(i Info) bool { return i.Mode.IsRegular() && i.Mode.Perm()&0o022 == 0 }

// checkName refuses names from a server that are not plain file names.
func checkName(n string) error {
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\x00") {
		return fmt.Errorf("the server sent the unsafe file name %q", n)
	}
	return nil
}

// partName is the same for the same source and target, so that an interrupted
// copy is found again, and different as soon as the source changes.
func partName(salt string, i *Item) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q %q %q %d %d", salt, i.Source, i.Target, i.Size, i.Time.Unix())
	return ".dast-" + hex.EncodeToString(h.Sum(nil)[:12]) + ".part"
}

// modeOf is the mode of a new file. Without the wish to keep permissions it is
// the usual one, but never opens what was closed at the source.
func modeOf(src fs.FileMode, dir, keep bool) fs.FileMode {
	src = src.Perm()
	switch {
	case keep:
		return src
	case dir:
		return 0o700 | src&0o055
	}
	return 0o600 | src&0o044
}

// above lists the directories from the top down to p.
func above(p string) []string {
	var l []string
	for ; p != "/" && p != "."; p = path.Dir(p) {
		l = append([]string{p}, l...)
	}
	return l
}

// mkdirAll creates a directory with those above it.
func mkdirAll(ctx context.Context, s Side, p string) error {
	for _, d := range above(p) {
		st, err := s.Stat(ctx, d)
		if err == nil && !st.Mode.IsDir() {
			return fmt.Errorf("%s is not a directory", d)
		}
		if errors.Is(err, fs.ErrNotExist) {
			err = s.Mkdir(ctx, d, 0o755)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// FolderName makes a directory name from the name of a server.
func FolderName(alias string, taken map[string]bool) string {
	n := strings.Map(func(r rune) rune {
		if r == '/' || r < ' ' || r == 0x7f {
			return '_'
		}
		return r
	}, alias)
	if n == "" || n == "." || n == ".." {
		n = "server"
	}
	for k, b := 2, n; taken[n]; k++ {
		n = b + "-" + strconv.Itoa(k)
	}
	taken[n] = true
	return n
}

// Resolve makes an absolute path of what a user typed.
func Resolve(home, p string) (string, error) {
	switch {
	case p == "":
		return "", errors.New("enter a path")
	case strings.ContainsRune(p, 0):
		return "", errors.New("invalid path")
	case p == "~":
		return home, nil
	case strings.HasPrefix(p, "~/"):
		p = home + "/" + p[2:]
	case strings.HasPrefix(p, "~"):
		return "", errors.New("write the full path instead of ~name")
	case p[0] != '/':
		p = home + "/" + p
	}
	return path.Clean(p), nil
}

package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// Operation IDs.
const (
	ExportID = "archive.export"
	ImportID = "archive.import"
)

// Passphrase never prints itself.
type Passphrase string

// String implements fmt.Stringer.
func (Passphrase) String() string { return "[hidden]" }

// GoString implements fmt.GoStringer.
func (Passphrase) GoString() string { return "[hidden]" }

const shortest = 12

func (p Passphrase) check() error {
	if n := len([]rune(string(p))); n < shortest || n > 500 || strings.ContainsAny(string(p), "\n\r\x00") {
		return fmt.Errorf("the passphrase needs at least %d characters. Several words that do not belong together are good", shortest)
	}
	return nil
}

func absolute(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || !plain(p, 1000) {
		return errors.New("enter the whole path of a file, beginning with /")
	}
	return nil
}

// ExportParams says where a copy goes. Without a passphrase it is readable by
// everybody who gets the file.
type ExportParams struct {
	ID         string     `json:"id"`
	To         string     `json:"to"`
	Passphrase Passphrase `json:"passphrase,omitempty"`
}

// unsure is said of every backup without secrets.
const unsure = "DAST left out the files in which it recognised secrets, but it cannot recognise every one. The copy is not encrypted, and it also describes this computer"

type export struct {
	p        ExportParams
	b        []byte
	uid, gid int
	made     uint64 // inode of the new file
}

func (*export) ID() string             { return ExportID }
func (*export) Level() operation.Level { return operation.Reversible }

// ForTrial implements operation.Discreet.
func (e *export) ForTrial() any { p := e.p; p.Passphrase = ""; return p }

func (e *export) Validate(context.Context, *operation.Env) error {
	if !idRE.MatchString(e.p.ID) {
		return fmt.Errorf("%q is not the name of a backup", clean(e.p.ID))
	}
	if err := absolute(e.p.To); err != nil {
		return err
	}
	want := suffix
	if e.p.Passphrase != "" {
		want += ".age"
		if err := e.p.Passphrase.check(); err != nil {
			return err
		}
	}
	if !strings.HasSuffix(e.p.To, want) {
		return fmt.Errorf("the name of the file must end in %s", want)
	}
	return nil
}

func (e *export) Plan(_ context.Context, env *operation.Env) (p operation.Plan, err error) {
	a, sum, err := load(env, e.p.ID)
	if err != nil {
		return p, err
	}
	if a.Secrets && e.p.Passphrase == "" {
		return p, errors.New("this backup holds secrets, so it leaves the computer only with a passphrase")
	}
	if e.b, err = readWhole(env.FS.Host(place(env, e.p.ID))); err != nil {
		return p, err
	}
	if _, err := env.FS.Lstat(e.p.To); err == nil {
		return p, fmt.Errorf("%s exists already. Choose another name", e.p.To)
	}
	st, err := env.FS.Stat(path.Dir(e.p.To))
	if err != nil || !st.IsDir() {
		return p, fmt.Errorf("the directory %s does not exist", path.Dir(e.p.To))
	}
	if strings.HasPrefix(e.p.To, env.Backups.Dir+"/") {
		return p, errors.New("choose a place outside of the backups of DAST")
	}
	e.uid, e.gid = 0, 0
	if db, err := users.Load(env.FS); err == nil && env.User != "" {
		if u := db.User(env.User); u != nil {
			e.uid, e.gid = u.UID, u.GID
		}
	}
	p.Summary = "Copy the backup of " + a.Created.UTC().Format("2006-01-02 15:04 MST") + " to " + e.p.To
	p.Changes = []operation.Change{{Subject: "File " + e.p.To, Action: "create", Detail: fmt.Sprintf("readable only by %s", orRoot(env.User, e.uid))}}
	if e.p.Passphrase == "" {
		p.Warnings = []string{unsure + ". A passphrase is the better choice"}
	} else {
		p.Warnings = []string{"nobody can open the copy without the passphrase, and DAST does not keep it. Write it down",
			"the program age opens it too: age -d " + path.Base(e.p.To)}
	}
	p.Undo = "the new file is removed"
	p.State = operation.Fingerprint(sum, fmt.Sprint(e.uid, e.gid, e.p.Passphrase != ""))
	return p, nil
}

func orRoot(name string, uid int) string {
	if uid == 0 {
		return "root"
	}
	return name
}

func (e *export) Apply(_ context.Context, env *operation.Env) (err error) {
	b := e.b
	if e.p.Passphrase != "" {
		if b, err = encrypt(b, string(e.p.Passphrase)); err != nil {
			return err
		}
	}
	// The directory can belong to anybody. A new file is never put through a
	// link, and nothing that exists is touched.
	d, err := unix.Open(env.FS.Host(path.Dir(e.p.To)), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(d)
	fd, err := unix.Openat(d, path.Base(e.p.To), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", e.p.To, err)
	}
	h := os.NewFile(uintptr(fd), e.p.To)
	st, err := h.Stat()
	if err != nil {
		h.Close()
		return err
	}
	e.made = st.Sys().(*syscall.Stat_t).Ino
	_, err = h.Write(b)
	if err == nil && os.Geteuid() == 0 {
		// File systems of USB sticks have no owners.
		if cerr := h.Chown(e.uid, e.gid); cerr != nil && !errors.Is(cerr, unix.EPERM) && !errors.Is(cerr, unix.ENOTSUP) {
			err = cerr
		}
	}
	return errors.Join(err, h.Sync(), h.Close())
}

func (e *export) Verify(_ context.Context, env *operation.Env) error {
	b, err := readWhole(env.FS.Host(e.p.To))
	if err != nil {
		return err
	}
	if e.p.Passphrase != "" {
		if b, err = decrypt(b, string(e.p.Passphrase)); err != nil {
			return err
		}
	}
	if !bytes.Equal(b, e.b) {
		return errors.New("the copy is not the same")
	}
	return nil
}

func (e *export) Rollback(_ context.Context, env *operation.Env, _ string) error {
	if !e.ours(env) {
		return nil
	}
	return os.Remove(env.FS.Host(e.p.To))
}

func (e *export) ours(env *operation.Env) bool {
	st, err := env.FS.Lstat(e.p.To)
	return err == nil && e.made != 0 && st.Sys().(*syscall.Stat_t).Ino == e.made
}

// VerifyUndo implements operation.UndoVerifier.
func (e *export) VerifyUndo(_ context.Context, env *operation.Env) error {
	if e.ours(env) {
		return fmt.Errorf("%s is still there", e.p.To)
	}
	return nil
}

// ImportParams names a file that may come from anywhere.
type ImportParams struct {
	Path       string     `json:"path"`
	Passphrase Passphrase `json:"passphrase,omitempty"`
}

type imported struct {
	p    ImportParams
	a    Archive
	done bool
}

func (*imported) ID() string             { return ImportID }
func (*imported) Level() operation.Level { return operation.Reversible }

// ForTrial implements operation.Discreet.
func (i *imported) ForTrial() any { p := i.p; p.Passphrase = ""; return p }
func (i *imported) Result() any   { return NameParams{i.a.ID} }

func (i *imported) Validate(context.Context, *operation.Env) error { return absolute(i.p.Path) }

func (i *imported) Plan(_ context.Context, env *operation.Env) (p operation.Plan, err error) {
	b, err := readWhole(env.FS.Host(i.p.Path))
	if errors.Is(err, fs.ErrNotExist) {
		return p, fmt.Errorf("%s does not exist", i.p.Path)
	}
	if err != nil {
		return p, err
	}
	if encrypted(b) {
		if i.p.Passphrase == "" {
			return p, errors.New("this file is encrypted. Enter its passphrase")
		}
		if b, err = decrypt(b, string(i.p.Passphrase)); err != nil {
			return p, err
		}
	}
	if i.a, err = Read(bytes.NewReader(b)); err != nil {
		return p, err
	}
	a := i.a
	p.Summary = "Add the backup of " + a.Host + " from " + a.Created.UTC().Format("2006-01-02 15:04 MST")
	if _, err := env.FS.Lstat(place(env, a.ID)); err == nil {
		if old, _, err := load(env, a.ID); err == nil && same(old, a) {
			p.Nothing = true
			return p, nil
		}
		return p, fmt.Errorf("there is another backup with the name %s. Delete it first", a.ID)
	}
	p.Artifacts = []string{"the backup " + a.ID + " in " + env.Backups.Dir + ", readable only by root"}
	for _, x := range a.Parts {
		p.Changes = append(p.Changes, operation.Change{Subject: find(x.Area).Label, Action: "add", Detail: fmt.Sprintf("%d files", x.Files)})
	}
	p.Warnings = []string{"the sums show that the file is not damaged, not who made it. Restoring it gives that person control of this computer", "nothing is restored yet"}
	if a.Secrets {
		p.Warnings = append(p.Warnings, "the backup holds secrets. Here it is stored without the passphrase, readable only by root")
	}
	p.State = operation.Fingerprint(sum(b))
	return p, nil
}

func same(a, b Archive) bool {
	var x, y bytes.Buffer
	return a.Write(&x) == nil && b.Write(&y) == nil && bytes.Equal(x.Bytes(), y.Bytes())
}

func (i *imported) Apply(_ context.Context, env *operation.Env) error {
	err := store(env, i.a)
	i.done = err == nil
	return err
}

func (i *imported) Verify(_ context.Context, env *operation.Env) error {
	_, _, err := load(env, i.a.ID)
	return err
}

func (i *imported) Rollback(_ context.Context, env *operation.Env, _ string) error {
	if !i.done {
		return nil
	}
	return env.FS.Remove(place(env, i.a.ID))
}

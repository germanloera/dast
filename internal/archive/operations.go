package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// Operation IDs.
const (
	ListID    = "archive.list"
	CheckID   = "archive.check"
	CreateID  = "archive.create"
	DeleteID  = "archive.delete"
	CompareID = "archive.compare"
	RestoreID = "archive.restore"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ExportID: operation.Build(func(p ExportParams) operation.Operation { return &export{p: p} }),
		ImportID: operation.Build(func(p ImportParams) operation.Operation { return &imported{p: p} }),
		ListID: operation.Build(func(struct{}) operation.Operation {
			return &reading{id: ListID, run: func(_ context.Context, env *operation.Env) (any, error) { return List(env) }}
		}),
		CheckID: operation.Build(func(p NameParams) operation.Operation {
			return &reading{id: CheckID, run: func(_ context.Context, env *operation.Env) (any, error) {
				a, _, err := load(env, p.ID)
				return a.Manifest, err
			}}
		}),
		CompareID: operation.Build(func(p RestoreParams) operation.Operation {
			return &reading{id: CompareID, run: func(ctx context.Context, env *operation.Env) (any, error) { return Compare(ctx, env, p) }}
		}),
		RestoreID: operation.Build(func(p RestoreParams) operation.Operation { return &restore{p: p} }),
		CreateID:  operation.Build(func(p CreateParams) operation.Operation { return &create{p: p} }),
		DeleteID:  operation.Build(func(p DeleteParams) operation.Operation { return &remove{p: p} }),
	}
}

type reading struct {
	id  string
	run func(context.Context, *operation.Env) (any, error)
	out any
}

func (r *reading) ID() string                                   { return r.id }
func (*reading) Level() operation.Level                         { return operation.ReadOnly }
func (*reading) Validate(context.Context, *operation.Env) error { return nil }
func (*reading) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Look at the backups of areas"}, nil
}
func (r *reading) Apply(ctx context.Context, env *operation.Env) (err error) {
	r.out, err = r.run(ctx, env)
	return
}
func (*reading) Verify(context.Context, *operation.Env) error           { return nil }
func (*reading) Rollback(context.Context, *operation.Env, string) error { return nil }
func (r *reading) Result() any                                          { return r.out }

// NameParams names a backup.
type NameParams struct {
	ID string `json:"id"`
}

// --- the store. The archives are beside the older kind of backups, which are
// directories.

const suffix = ".tar.gz"

var fileRE = regexp.MustCompile(`^areas-([0-9]{8}T[0-9]{6}Z-[0-9a-f]{8})\.tar\.gz$`)

func place(env *operation.Env, id string) string {
	return path.Join(env.Backups.Dir, "areas-"+id+suffix)
}

// load reads and checks a backup of the store, and returns its sum.
func load(env *operation.Env, id string) (Archive, string, error) {
	if !idRE.MatchString(id) {
		return Archive{}, "", fmt.Errorf("%q is not the name of a backup", clean(id))
	}
	if err := env.FS.CheckTrusted(env.Backups.Dir); err != nil {
		return Archive{}, "", err
	}
	b, err := readWhole(env.FS.Host(place(env, id)))
	if err != nil {
		return Archive{}, "", err
	}
	a, err := Read(bytes.NewReader(b))
	if err == nil && a.ID != id {
		err = damaged("its name does not fit its contents")
	}
	return a, sum(b), err
}

// readWhole reads an ordinary file of a reasonable size.
func readWhole(host string) ([]byte, error) {
	h, err := os.OpenFile(host, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	st, err := h.Stat()
	switch {
	case err != nil:
		return nil, err
	case !st.Mode().IsRegular():
		return nil, errors.New("this is not an ordinary file")
	case st.Size() > 2*maxTotal:
		return nil, errors.New("this file is too large for a backup of DAST")
	}
	var b bytes.Buffer
	_, err = b.ReadFrom(h)
	return b.Bytes(), err
}

// Info is a line in the list of backups.
type Info struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Reason  string    `json:"reason"`
	Host    string    `json:"host"`
	Other   bool      `json:"other,omitempty"` // of another computer
	Secrets bool      `json:"secrets,omitempty"`
	Areas   []string  `json:"areas"`
	Files   int       `json:"files"`
	Size    int64     `json:"size"` // of the archive
	Damaged string    `json:"damaged,omitempty"`
}

// List reads and checks all backups, the newest first.
func List(env *operation.Env) (out []Info, err error) {
	out = []Info{}
	l, err := env.FS.ReadDir(env.Backups.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	me := machine(env)
	for _, e := range l {
		m := fileRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		i := Info{ID: m[1]}
		i.Created, _ = time.Parse("20060102T150405Z", m[1][:16])
		if st, err := e.Info(); err == nil {
			i.Size = st.Size()
		}
		if a, _, err := load(env, i.ID); err != nil {
			i.Damaged = err.Error()
		} else {
			i.Created, i.Reason, i.Host, i.Secrets, i.Areas, i.Files, i.Other = a.Created, a.Reason, a.Host, a.Secrets, a.Areas(), len(a.Entries), a.Machine != me
		}
		out = append(out, i)
	}
	slices.SortFunc(out, func(a, b Info) int { return strings.Compare(b.ID, a.ID) })
	return out, nil
}

// machine tells computers apart without giving away the number itself.
func machine(env *operation.Env) string {
	id := env.FS.ReadString("/etc/machine-id")
	if id == "" {
		return "unknown"
	}
	return sum([]byte("dast archive " + id))[:16]
}

// distribution is the system as in the manifest.
func distribution(env *operation.Env) string {
	v := map[string]string{}
	for _, l := range strings.Split(env.FS.ReadString("/etc/os-release"), "\n") {
		if k, x, ok := strings.Cut(l, "="); ok {
			v[k] = strings.Trim(x, `"'`)
		}
	}
	return clean(strings.TrimSpace(v["ID"] + " " + v["VERSION_ID"]))
}

// --- making one

// CreateParams says what to save.
type CreateParams struct {
	Areas   []string `json:"areas"`
	Reason  string   `json:"reason,omitempty"`
	Secrets bool     `json:"secrets,omitempty"`
}

type create struct {
	p   CreateParams
	a   Archive
	id  string
	had bool
}

func (*create) ID() string             { return CreateID }
func (*create) Level() operation.Level { return operation.Reversible }
func (c *create) Result() any          { return NameParams{c.id} }

func (c *create) Validate(context.Context, *operation.Env) error {
	if len(c.p.Areas) == 0 {
		return errors.New("choose at least one area")
	}
	for i, x := range c.p.Areas {
		if find(x) == nil || slices.Contains(c.p.Areas[:i], x) {
			return fmt.Errorf("the area %q is not known or chosen twice", clean(x))
		}
	}
	if !plain(c.p.Reason, 200) {
		return errors.New("the description must be at most 200 characters on one line")
	}
	return nil
}

func (c *create) Plan(ctx context.Context, env *operation.Env) (p operation.Plan, err error) {
	if c.a, err = Collect(ctx, env, c.p.Areas, c.p.Secrets); err != nil {
		return p, err
	}
	if len(c.a.Entries) == 0 {
		return p, errors.New("there is nothing to save in these areas")
	}
	p.Summary = fmt.Sprintf("Save %d areas into a new backup", len(c.a.Parts))
	var state []string
	n := 0
	for _, x := range c.a.Parts {
		a := find(x.Area)
		p.Changes = append(p.Changes, operation.Change{Subject: a.Label, Action: "save", Detail: fmt.Sprintf("%d files", x.Files)})
		if len(x.Left) > 0 {
			p.Warnings = append(p.Warnings, a.Label+": left out, because they hold secrets: "+strings.Join(x.Left, ", "))
		}
		for _, s := range x.Notes {
			p.Warnings = append(p.Warnings, a.Label+": "+s)
		}
	}
	var secret []string
	for _, e := range c.a.Entries {
		state = append(state, e.Area, e.Path, e.SHA256, e.Target, e.Owner, e.Group, fmt.Sprint(e.Mode))
		if e.Secret {
			n++
			secret = append(secret, e.Path)
		}
	}
	if n > 0 {
		p.Warnings = append(p.Warnings, "the backup holds secrets, unencrypted and readable only by root: "+strings.Join(secret, ", "))
	}
	if !c.p.Secrets {
		p.Warnings = append(p.Warnings, "DAST cannot recognise every secret. Encrypt a copy that leaves this computer")
	}
	p.Warnings = append(p.Warnings, "it is on the same disk as the system. Export it and keep a copy elsewhere")
	p.Artifacts = []string{"a new backup in " + env.Backups.Dir + ", readable only by root"}
	p.State = operation.Fingerprint(state...)
	if free, err := space(env); err == nil && free < c.a.Size()+(32<<20) {
		return p, fmt.Errorf("there is not enough room in %s: %s are needed", env.Backups.Dir, ui.Bytes(uint64(c.a.Size()+(32<<20))))
	}
	return p, nil
}

func space(env *operation.Env) (int64, error) {
	d := env.Backups.Dir
	for !env.FS.Exists(d) {
		d = path.Dir(d)
	}
	var s unix.Statfs_t
	err := unix.Statfs(env.FS.Host(d), &s)
	return int64(s.Bavail) * s.Bsize, err
}

func (c *create) Apply(_ context.Context, env *operation.Env) error {
	stamp(env, &c.a, c.p.Reason)
	c.id = c.a.ID
	return store(env, c.a)
}

// store writes a backup so that it has its name only when it is complete.
func store(env *operation.Env, a Archive) (err error) {
	if err := env.FS.MkdirAll(env.Backups.Dir, 0o700); err != nil {
		return err
	}
	if err := env.FS.CheckTrusted(env.Backups.Dir); err != nil {
		return err
	}
	// What an interrupted run left. Nobody else works here: DAST has a lock.
	for _, p := range env.FS.Glob(env.Backups.Dir + "/.partial-areas-*") {
		_ = env.FS.Remove(p)
	}
	tmp := env.FS.Host(path.Join(env.Backups.Dir, ".partial-areas-"+a.ID))
	h, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	err = errors.Join(a.Write(h), h.Sync(), h.Close())
	if err != nil {
		return err
	}
	// It counts only if it can be read again.
	b, err := readWhole(tmp)
	if err != nil {
		return err
	}
	if _, err = Read(bytes.NewReader(b)); err != nil {
		return fmt.Errorf("the new backup cannot be read: %w", err)
	}
	if err = unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, env.FS.Host(place(env, a.ID)), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if d, err := os.Open(env.FS.Host(env.Backups.Dir)); err == nil {
		defer d.Close()
		return d.Sync()
	}
	return nil
}

func (c *create) Verify(_ context.Context, env *operation.Env) error {
	a, _, err := load(env, c.id)
	if err == nil && len(a.Entries) != len(c.a.Entries) {
		err = errors.New("files are missing in the new backup")
	}
	return err
}

func (c *create) Rollback(_ context.Context, env *operation.Env, _ string) error {
	if c.id == "" {
		return nil
	}
	return env.FS.Remove(place(env, c.id))
}

// --- deleting

// DeleteParams names backups, or keeps only the newest ones.
type DeleteParams struct {
	IDs  []string `json:"ids,omitempty"`
	Keep int      `json:"keep,omitempty"`
}

type remove struct {
	p    DeleteParams
	gone []string
}

func (*remove) ID() string             { return DeleteID }
func (*remove) Level() operation.Level { return operation.Destructive }

func (r *remove) Validate(context.Context, *operation.Env) error {
	if (len(r.p.IDs) == 0) == (r.p.Keep < 1) {
		return errors.New("name the backups, or say how many to keep")
	}
	for i, x := range r.p.IDs {
		if !idRE.MatchString(x) || slices.Contains(r.p.IDs[:i], x) {
			return fmt.Errorf("%q is not the name of a backup", clean(x))
		}
	}
	return nil
}

func (r *remove) Plan(_ context.Context, env *operation.Env) (p operation.Plan, err error) {
	l, err := List(env)
	if err != nil {
		return p, err
	}
	r.gone = slices.Clone(r.p.IDs)
	if r.p.Keep > 0 {
		good := 0
		for _, i := range l {
			// A damaged backup is no reason to delete a good one, and those of
			// other computers are not counted.
			if i.Damaged != "" || i.Other {
				continue
			}
			if good++; good > r.p.Keep {
				r.gone = append(r.gone, i.ID)
			}
		}
		if p.Nothing = len(r.gone) == 0; p.Nothing {
			return p, nil
		}
	}
	slices.Sort(r.gone)
	for _, id := range r.gone {
		k := slices.IndexFunc(l, func(i Info) bool { return i.ID == id })
		if k < 0 {
			return p, fmt.Errorf("the backup %s does not exist", id)
		}
		d := l[k].Reason
		if l[k].Damaged != "" {
			d = "damaged"
		}
		p.Changes = append(p.Changes, operation.Change{Subject: "Backup " + id, Action: "delete", Detail: d})
	}
	p.Summary = fmt.Sprintf("Delete %d backups", len(r.gone))
	p.NoUndo = "deleted backups cannot be brought back"
	p.Phrase = fmt.Sprintf("DELETE %d BACKUPS", len(r.gone))
	if len(r.gone) == 1 {
		p.Summary, p.Phrase = "Delete 1 backup", "DELETE 1 BACKUP"
	}
	p.State = operation.Fingerprint(r.gone...)
	return p, nil
}

func (r *remove) Apply(_ context.Context, env *operation.Env) error {
	for _, id := range r.gone {
		if err := env.FS.Remove(place(env, id)); err != nil {
			return err
		}
	}
	return nil
}

func (r *remove) Verify(_ context.Context, env *operation.Env) error {
	_, missing, _ := r.Report(nil, env)
	if len(missing) > 0 {
		return fmt.Errorf("still there: %s", strings.Join(missing, ", "))
	}
	return nil
}

func (*remove) Rollback(context.Context, *operation.Env, string) error { return nil }

// Report implements operation.Reporter.
func (r *remove) Report(_ context.Context, env *operation.Env) (done, missing []string, err error) {
	for _, id := range r.gone {
		if env.FS.Exists(place(env, id)) {
			missing = append(missing, id)
		} else {
			done = append(done, id)
		}
	}
	return
}

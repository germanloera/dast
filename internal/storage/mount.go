package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// MountID is the operation that changes /etc/fstab and what is mounted.
const MountID = "storage.mount"

// Change is an action of MountParams. Add and Delete are the others.
const Change = "change"

// MountParams describes a filesystem that is mounted at every start.
type MountParams struct {
	Action string `json:"action"`
	// Device is what to mount, for Add. It is written down by its UUID.
	Device string `json:"device,omitempty"`
	Target string `json:"target,omitempty"`
	// Options are in addition to the usual ones.
	Options string `json:"options,omitempty"`
	// Needed makes the start of the computer wait for it and fail without it.
	Needed bool `json:"needed,omitempty"`
	// Owner is the person who gets the files on FAT, exFAT and NTFS, and the
	// top directory of an empty Linux filesystem.
	Owner string `json:"owner,omitempty"`
	// Was is the target of the entry to change or delete.
	Was string `json:"was,omitempty"`
}

type mount struct {
	base
	p       MountParams
	n       *Node
	old     Entry // for Change and Delete
	has     bool
	entry   Entry
	content string
	before  string
	created bool // the directory
	known   []string
	uid     int
	gid     int
}

func (*mount) ID() string             { return MountID }
func (*mount) Level() operation.Level { return operation.Reversible }

var optionRE = regexp.MustCompile(`^[A-Za-z0-9_.:/=%+@-]+(,[A-Za-z0-9_.:/=%+@-]+)*$`)

// reserved are directories that nothing may be mounted over. Below /mnt,
// /media, /srv, /home and the like everything is possible.
var reserved = []string{"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/tmp", "/var", "/home", "/opt", "/srv", "/mnt", "/media", "/lost+found"}

// closed are those below which nothing may be mounted either.
var closed = []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr", "/tmp"}

// CheckTarget checks where something may be mounted.
func CheckTarget(t string) error {
	if !strings.HasPrefix(t, "/") || path.Clean(t) != t || strings.ContainsAny(t, "\n\t#") {
		return errors.New("the place must be a full path, such as /srv/data")
	}
	bad := slices.Contains(reserved, t)
	for _, c := range closed {
		bad = bad || strings.HasPrefix(t, c+"/")
	}
	if bad {
		return fmt.Errorf("the running system needs %s itself. Choose a directory of its own, such as /srv/data or /mnt/backup", t)
	}
	return nil
}

// Vital reports whether an entry belongs to the running system, which DAST
// does not change here.
func (e Entry) Vital() bool {
	if e.FS == "swap" || !strings.HasPrefix(e.Target, "/") || slices.Contains([]string{"/", "/home", "/var"}, e.Target) {
		return true
	}
	return slices.ContainsFunc(closed, func(c string) bool { return e.Target == c || strings.HasPrefix(e.Target, c+"/") })
}

func (o *mount) Validate(ctx context.Context, env *operation.Env) (err error) {
	dev := o.p.Device
	if o.p.Action != Add {
		dev = ""
	}
	if o.n, err = o.read(ctx, env, dev); err != nil {
		return err
	}
	if o.before, err = readAll(env.FS); err != nil {
		return err
	}
	if o.p.Action == Change || o.p.Action == Delete {
		i := slices.IndexFunc(o.v.Fstab, func(e Entry) bool { return e.Target == o.p.Was })
		if i < 0 {
			return fmt.Errorf("/etc/fstab has no entry for %s any more", o.p.Was)
		}
		if o.old, o.has = o.v.Fstab[i], true; o.old.Vital() {
			return fmt.Errorf("%s belongs to the running system; DAST does not change it", o.old.Target)
		}
		if o.p.Action == Delete {
			return nil
		}
		o.v.Walk(func(n *Node, _ []*Node) {
			if n.named(o.old.Spec) {
				o.n = n
			}
		})
		if o.n == nil {
			return fmt.Errorf("the device %s is not there now, so a change could not be tried", o.old.Spec)
		}
	} else if o.p.Action != Add {
		return fmt.Errorf("unknown action %q", o.p.Action)
	}
	if err := CheckTarget(o.p.Target); err != nil {
		return err
	}
	if o.p.Options != "" && !optionRE.MatchString(o.p.Options) {
		return errors.New("options are words with commas between them and no spaces")
	}
	for _, x := range strings.Split(o.p.Options, ",") {
		k, _, _ := strings.Cut(x, "=")
		if slices.Contains([]string{"bind", "rbind", "move", "remount", "nofail", "fail", "auto"}, k) {
			return fmt.Errorf("the option %s is not possible here", k)
		}
	}
	switch {
	case o.n.FS == "" || o.n.UUID == "":
		return fmt.Errorf("%s has no filesystem; make one first", o.n.Path)
	case slices.Contains([]string{"swap", "LVM2_member", "linux_raid_member", "crypto_LUKS", "zfs_member"}, o.n.FS):
		return fmt.Errorf("%s holds %s, which cannot be mounted", o.n.Path, o.n.FS)
	}
	for _, e := range o.v.Fstab {
		if o.has && e.Line == o.old.Line {
			continue
		}
		if e.Target == o.p.Target {
			return fmt.Errorf("/etc/fstab has another entry for %s already", o.p.Target)
		}
		if o.n.named(e.Spec) && o.n.FS != "btrfs" {
			return fmt.Errorf("/etc/fstab mounts %s at %s already", o.n.Path, e.Target)
		}
	}
	if !o.has || o.old.Target != o.p.Target {
		if at := mounted(env.FS)[o.p.Target]; at != "" {
			return fmt.Errorf("%s is mounted at %s already", at, o.p.Target)
		}
	}
	for _, m := range o.n.Mounts {
		if (!o.has || m != o.old.Target) && o.n.FS != "btrfs" {
			return fmt.Errorf("%s is mounted at %s now; unmount it there first", o.n.Path, m)
		}
	}
	if i, err := env.FS.Lstat(o.p.Target); err == nil && !i.IsDir() {
		return fmt.Errorf("%s is not a directory", o.p.Target)
	}
	// Programs of the system have their data here, also the list of installed
	// packages and the backups of DAST.
	if l, err := env.FS.ReadDir(o.p.Target); err == nil && len(l) > 0 && strings.HasPrefix(o.p.Target, "/var/") && (!o.has || o.old.Target != o.p.Target) {
		return fmt.Errorf("%s holds data of the running system, which would be hidden. Choose an empty directory", o.p.Target)
	}
	if o.p.Owner != "" {
		db, err := users.Load(env.FS)
		if err != nil {
			return err
		}
		u := db.User(o.p.Owner)
		if u == nil {
			return fmt.Errorf("there is no account %s", o.p.Owner)
		}
		o.uid, o.gid = u.UID, u.GID
	}
	o.entry = o.make()
	return nil
}

func readAll(f fsx.FS) (string, error) {
	b, err := f.ReadFile(FstabPath)
	return string(b), notExist(err)
}

// owned are filesystems that know no owners of files.
func owned(fs string) bool { return slices.Contains([]string{"vfat", "exfat", "ntfs"}, fs) }

// make returns the new entry.
func (o *mount) make() Entry {
	e := Entry{Spec: "UUID=" + o.n.UUID, Target: o.p.Target, FS: o.n.FS, Rest: "0 0"}
	opts := []string{"defaults"}
	if strings.HasPrefix(e.FS, "ext") {
		e.Rest = "0 2" // checked after the root filesystem
	}
	if !o.p.Needed {
		opts = append(opts, "nofail")
	}
	if o.p.Owner != "" && owned(e.FS) {
		opts = append(opts, "uid="+strconv.Itoa(o.uid), "gid="+strconv.Itoa(o.gid), "umask=022")
	}
	for _, x := range strings.Split(o.p.Options, ",") {
		k, _, _ := strings.Cut(x, "=")
		// Options from before name the old owner, and the last one counts.
		if x != "" && !(o.p.Owner != "" && owned(e.FS) && slices.Contains([]string{"uid", "gid", "umask"}, k)) {
			opts = append(opts, x)
		}
	}
	e.Options = strings.Join(opts, ",")
	return e
}

func (o *mount) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	lines := strings.Split(strings.TrimSuffix(o.before, "\n"), "\n")
	if o.before == "" {
		lines = nil
	}
	p := operation.Plan{Files: []operation.FileChange{touched(env.FS, FstabPath)}, Undo: "/etc/fstab returns from the backup, and what was mounted is mounted again",
		State: operation.Fingerprint(o.before)}
	switch o.p.Action {
	case Add:
		lines = append(lines, o.entry.line())
		p.Summary = fmt.Sprintf("Mount %s at %s, now and at every start", o.v.identity(o.n), o.p.Target)
	case Change:
		lines[o.old.Line] = o.entry.line()
		p.Summary = fmt.Sprintf("Change how %s is mounted", o.old.Target)
		p.Changes = []operation.Change{{Subject: o.old.line(), Action: "remove"}}
	case Delete:
		lines = slices.Delete(lines, o.old.Line, o.old.Line+1)
		p.Summary = fmt.Sprintf("Stop mounting %s at %s", o.old.Spec, o.old.Target)
		p.Changes = []operation.Change{{Subject: o.old.line(), Action: "remove"}}
		p.Warnings = []string{"the data stays on the device"}
	}
	o.content = strings.Join(lines, "\n") + "\n"
	if o.p.Action != Delete {
		p.Changes = append(p.Changes, operation.Change{Subject: o.entry.line(), Action: "write"})
		p.State = operation.Fingerprint(o.before, o.n.UUID, o.n.Path)
		if l, err := env.FS.ReadDir(o.p.Target); err == nil && len(l) > 0 && !slices.Contains(o.n.Mounts, o.p.Target) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s is not empty: its %d entries are hidden while something is mounted there", o.p.Target, len(l)))
		} else if err != nil {
			p.Changes = append(p.Changes, operation.Change{Subject: o.p.Target, Action: "create directory"})
		}
		if o.p.Needed {
			p.Warnings = append(p.Warnings, "without nofail the computer does not finish its start if this device is missing. It then waits for an administrator at its own keyboard")
		}
		if o.p.Owner != "" && !owned(o.n.FS) {
			p.Changes = append(p.Changes, operation.Change{Subject: "top directory of the filesystem", Action: "give to", Detail: o.p.Owner + ", if it is empty"})
		}
	}
	if o.content == o.before {
		p.Nothing = true
	}
	var err error
	// What was wrong before is not the fault of this change.
	if o.known, err = of(env).complaints(ctx, o.before); err != nil {
		return p, err
	}
	now, err := of(env).complaints(ctx, o.content)
	if err != nil {
		return p, err
	}
	for _, c := range now {
		if !slices.Contains(o.known, c) && !(strings.Contains(c, "target") && strings.Contains(c, "No such file")) { // the directory comes later
			return p, fmt.Errorf("the new entry would be wrong: %s", c)
		}
	}
	return p, nil
}

func touched(f fsx.FS, p string) operation.FileChange {
	if _, err := f.Lstat(p); err != nil {
		return operation.FileChange{Path: p, Action: "create"}
	}
	return operation.FileChange{Path: p, Action: "replace content"}
}

// complaints returns what findmnt finds wrong in the text of a table.
func (s system) complaints(ctx context.Context, text string) (out []string, err error) {
	// Only root may write to this directory.
	tmp, err := os.CreateTemp(s.fs.Host("/run"), "dast-fstab-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(text)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return nil, err
	}
	// The exit status is above 0 if something is wrong.
	r, runErr := s.run.Run(ctx, cmd("findmnt", "--verify", "--verbose", "--tab-file", tmp.Name()))
	target := ""
	for _, l := range strings.Split(r.Stdout, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(l, "/") || l != "" && l[0] != ' ' {
			target = t
		}
		if strings.HasPrefix(t, "[E]") {
			out = append(out, target+": "+strings.TrimSpace(t[3:]))
		}
	}
	if len(out) == 0 && runErr != nil && !strings.Contains(r.Stdout, "Success") && !strings.Contains(r.Stdout, "warning") {
		return nil, runErr
	}
	return out, nil
}

func (o *mount) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	if o.has && o.old.Mounted {
		if err := s.do(ctx, "umount", o.old.Target); err != nil {
			return fmt.Errorf("%s is in use and could not be unmounted: %w", o.old.Target, err)
		}
	}
	m := fsx.Meta{Mode: 0o644}
	if x, err := env.FS.MetaOf(FstabPath); err == nil {
		m = x
	}
	if err := env.FS.WriteAtomic(FstabPath, []byte(o.content), m); err != nil {
		return err
	}
	if err := s.reload(ctx); err != nil || o.p.Action == Delete {
		return err
	}
	if !env.FS.Exists(o.p.Target) {
		if err := env.FS.MkdirAll(o.p.Target, 0o755); err != nil {
			return err
		}
		o.created = true
	}
	if hasOption(o.entry.Options, "noauto") && !(o.has && o.old.Mounted) {
		return nil
	}
	// This uses the new line exactly as the start of the computer does.
	if err := s.do(ctx, "mount", o.p.Target); err != nil {
		return err
	}
	if o.p.Owner != "" && !owned(o.n.FS) {
		l, err := env.FS.ReadDir(o.p.Target)
		if err != nil {
			return err
		}
		if len(l) == 0 || len(l) == 1 && l[0].Name() == "lost+found" {
			return s.do(ctx, "chown", fmt.Sprintf("%d:%d", o.uid, o.gid), o.p.Target)
		}
	}
	return nil
}

// reload tells systemd about the new table. It makes units from it.
func (s system) reload(ctx context.Context) error {
	if !s.fs.Exists("/run/systemd/system") {
		return nil
	}
	return s.do(ctx, "systemctl", "daemon-reload")
}

func (o *mount) Verify(ctx context.Context, env *operation.Env) error {
	s := of(env)
	now, err := readAll(env.FS)
	if err != nil {
		return err
	}
	if now != o.content {
		return errors.New("/etc/fstab is not as intended")
	}
	c, err := s.complaints(ctx, now)
	if err != nil {
		return err
	}
	for _, x := range c {
		if !slices.Contains(o.known, x) {
			return fmt.Errorf("findmnt finds the new entry wrong: %s", x)
		}
	}
	m := mounted(env.FS)
	if o.p.Action == Delete {
		if at := m[o.old.Target]; at != "" {
			return fmt.Errorf("%s is still mounted at %s", at, o.old.Target)
		}
		return nil
	}
	at := m[o.p.Target]
	if hasOption(o.entry.Options, "noauto") && at == "" {
		return nil
	}
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	if n := v.Find(o.n.Path); n == nil || !slices.Contains(n.Mounts, o.p.Target) {
		return fmt.Errorf("%s is not mounted at %s, but %q", o.n.Path, o.p.Target, at)
	}
	return nil
}

func (o *mount) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	s := of(env)
	var errs []error
	m := mounted(env.FS)
	if o.p.Action != Delete && m[o.p.Target] != "" && !(o.has && o.old.Target == o.p.Target && !o.changed(env)) {
		errs = append(errs, s.do(ctx, "umount", o.p.Target))
	}
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err)
	}
	errs = append(errs, s.reload(ctx))
	if o.created {
		errs = append(errs, env.FS.Remove(o.p.Target)) // fails if it is not empty
	}
	if o.has && o.old.Mounted && mounted(env.FS)[o.old.Target] == "" {
		errs = append(errs, s.do(ctx, "mount", o.old.Target))
	}
	return errors.Join(errs...)
}

// changed reports whether the new table was written already.
func (o *mount) changed(env *operation.Env) bool {
	now, err := readAll(env.FS)
	return err != nil || now != o.before
}

// VerifyUndo implements operation.UndoVerifier.
func (o *mount) VerifyUndo(_ context.Context, env *operation.Env) error {
	m := mounted(env.FS)
	if o.has && o.old.Mounted && m[o.old.Target] == "" {
		return fmt.Errorf("%s is not mounted again", o.old.Target)
	}
	if o.p.Action == Add && m[o.p.Target] != "" {
		return fmt.Errorf("%s is still mounted", o.p.Target)
	}
	return nil
}

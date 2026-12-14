package archive

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// use says what else a restore has to do.
type use struct {
	own    bool // only for the computer that made the backup
	same   bool // only for the same version of the system
	trial  bool // can lock somebody out, so it returns by itself
	reload bool // systemd reads its files again
	note   string
	none   string   // why the area cannot be restored here
	keep   []string // patterns of files that are never removed
	// check refuses what the programs do not accept, after the files are
	// written and before anybody uses them.
	check func(context.Context, *operation.Env) error
	apply func(context.Context, *operation.Env) error
}

// RestoreParams names one area of a backup.
type RestoreParams struct {
	ID   string `json:"id"`
	Area string `json:"area"`
	// Exact also removes files that are not in the backup.
	Exact bool `json:"exact,omitempty"`
}

// restore puts one area back.
type restore struct {
	p    RestoreParams
	a    Archive
	sum  string
	area *Area

	steps   []step
	gone    []string
	dirs    []string
	new     []Account
	added   []string // groups
	numbers map[string]int
	defs    []definition
	made    map[string]uint64 // home directories of this run, by inode
	did     []step            // in directories of users
	did2    []definition

	before door
	named  []int // ports that the plan calls closed
}

func (*restore) ID() string             { return RestoreID }
func (*restore) Level() operation.Level { return operation.Reversible }

func (r *restore) Validate(_ context.Context, env *operation.Env) error {
	if r.area = find(r.p.Area); r.area == nil {
		return fmt.Errorf("the area %q is not known", clean(r.p.Area))
	}
	if r.area.use.none != "" {
		return errors.New(r.area.use.none)
	}
	if !idRE.MatchString(r.p.ID) {
		return fmt.Errorf("%q is not the name of a backup", clean(r.p.ID))
	}
	return nil
}

// Compare shows the differences between a backup and this computer.
func Compare(ctx context.Context, env *operation.Env, p RestoreParams) (Comparison, error) {
	r := &restore{p: p}
	if err := r.Validate(ctx, env); err != nil {
		return Comparison{}, err
	}
	var err error
	if r.a, r.sum, err = load(env, p.ID); err != nil {
		return Comparison{}, err
	}
	return r.compare(ctx, env)
}

func (r *restore) other(env *operation.Env) bool {
	return r.a.Machine != machine(env) || r.a.Machine == "unknown"
}

func (r *restore) Plan(ctx context.Context, env *operation.Env) (p operation.Plan, err error) {
	if r.a, r.sum, err = load(env, r.p.ID); err != nil {
		return p, err
	}
	u, sys := r.area.use, distribution(env)
	if r.other(env) {
		if u.own {
			return p, fmt.Errorf("the area %q belongs to the computer %s and does not fit another one. Compare it, and set it up by hand", r.area.Label, r.a.Host)
		}
		p.Warnings = append(p.Warnings, "the backup is of another computer, "+r.a.Host+". Whoever made it decides what this computer will do, so restore it only if you trust that person")
	}
	if r.a.System != sys {
		if u.same {
			return p, fmt.Errorf("the area %q is of %s and does not fit %s", r.area.Label, r.a.System, sys)
		}
		p.Warnings = append(p.Warnings, "the backup was made with "+r.a.System+", and this is "+sys+". The programs may be of other versions")
	}
	r.steps, r.gone, r.new, r.added, r.defs = nil, nil, nil, nil, nil
	c, err := r.compare(ctx, env)
	if err != nil {
		return p, err
	}
	p.Summary = fmt.Sprintf("Restore the area %q from the backup of %s", r.area.Label, r.a.Created.UTC().Format("2006-01-02 15:04 MST"))
	if !r.p.Exact {
		r.gone = nil
	}
	state := []string{r.sum}
	dirs := map[string]bool{}
	users := false
	for _, s := range r.steps {
		act := "create"
		if s.was.kind != "" {
			act = what(s)
		}
		if s.home == nil {
			for _, d := range parents(env.FS, s.path) {
				dirs[d] = true
			}
		} else {
			users = true
		}
		p.Files = append(p.Files, operation.FileChange{Path: s.path, Action: act, Secret: s.home != nil})
		state = append(state, s.path, s.was.print(), s.want.print())
	}
	r.dirs = nil
	for d := range dirs {
		r.dirs = append(r.dirs, d)
	}
	slices.Sort(r.dirs) // a directory comes before those in it
	var first []operation.FileChange
	for _, d := range r.dirs {
		first = append(first, operation.FileChange{Path: d, Action: "create the directory"})
	}
	p.Files = append(first, p.Files...)
	for _, g := range r.gone {
		s, err := look(env.FS, g)
		if err != nil {
			return p, err
		}
		state = append(state, g, s.print())
		p.Files = append(p.Files, operation.FileChange{Path: g, Action: "remove, because it is not in the backup"})
	}
	r.plan(env, &p, &state)
	if len(p.Files)+len(p.Changes) == 0 {
		p.Nothing = true
		return p, nil
	}
	if !r.p.Exact {
		n := 0
		for _, o := range c.Only {
			if o.What == "stays" {
				n++
			}
		}
		if n > 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%d files that are not in the backup stay and still count", n))
		}
	}
	p.Warnings = append(p.Warnings, c.Notes...)
	if u.note != "" {
		p.Warnings = append(p.Warnings, u.note)
	}
	if users || len(r.defs) > 0 {
		p.Artifacts = []string{"a backup of this area as it is now, also with its secrets, in " + env.Backups.Dir}
		p.Undo = "what was there before returns if something fails. Later, restore the backup that is made first"
	}
	if len(r.new) > 0 {
		p.Undo = "the account files return, and the new home directories are removed"
	}
	if err := r.foresee(ctx, env, &p); err != nil {
		return p, err
	}
	if u.trial {
		operation.ReturnByItself(env, &p)
	}
	p.State = operation.Fingerprint(state...)
	return p, nil
}

// keep saves the area as it is now, for what the engine does not back up.
func (r *restore) keep(ctx context.Context, env *operation.Env) error {
	a, err := Collect(ctx, env, []string{r.area.ID}, true)
	if err != nil || len(a.Entries) == 0 {
		return err
	}
	stamp(env, &a, "before restoring "+r.p.ID)
	return store(env, a)
}

// stamp describes a new backup.
func stamp(env *operation.Env, a *Archive, reason string) {
	now := env.Now().UTC().Truncate(time.Second)
	a.Version, a.ID, a.Created = format, now.Format("20060102T150405Z")+"-"+fsx.RandomID(4), now
	a.Reason, a.DAST = reason, buildinfo.Version
	a.Host, a.Machine, a.System = clean(env.FS.ReadString("/proc/sys/kernel/hostname")), machine(env), distribution(env)
}

func (r *restore) Apply(ctx context.Context, env *operation.Env) error {
	if len(r.defs) > 0 || slices.ContainsFunc(r.steps, func(s step) bool { return s.home != nil }) {
		if err := r.keep(ctx, env); err != nil {
			return fmt.Errorf("the present state cannot be saved: %w", err)
		}
	}
	for _, d := range r.dirs {
		if err := env.FS.Mkdir(d, fsx.Meta{Mode: 0o755}); err != nil {
			return err
		}
	}
	for _, s := range r.steps {
		if err := r.write(env, s); err != nil {
			return fmt.Errorf("%s: %w", s.path, err)
		}
	}
	for _, g := range r.gone {
		if err := env.FS.Remove(g); err != nil {
			return err
		}
	}
	if err := r.make(ctx, env); err != nil {
		return err
	}
	if c := r.area.use.check; c != nil {
		if err := c(ctx, env); err != nil {
			return err
		}
	}
	return r.activate(ctx, env)
}

func (r *restore) write(env *operation.Env, s step) error {
	if s.home != nil {
		if err := s.home.put(env.FS, s.path, s.was, s.want); err != nil {
			return err
		}
		r.did = append(r.did, s)
		return nil
	}
	if s.want.kind == Symlink {
		return env.FS.WriteSymlink(s.path, s.want.target, s.want.uid, s.want.gid)
	}
	if s.was.kind == Symlink {
		if err := env.FS.Remove(s.path); err != nil {
			return err
		}
	}
	return env.FS.WriteAtomic(s.path, s.want.b, fsx.Meta{Mode: s.want.mode, UID: s.want.uid, GID: s.want.gid})
}

// activate makes the programs use the files. It also runs after they returned.
func (r *restore) activate(ctx context.Context, env *operation.Env) error {
	if r.area.use.reload && env.FS.Exists("/run/systemd/system") {
		if _, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}}); err != nil {
			return err
		}
	}
	if r.area.use.apply != nil {
		return r.area.use.apply(ctx, env)
	}
	return nil
}

func (r *restore) Verify(ctx context.Context, env *operation.Env) error {
	for _, s := range r.steps {
		now, err := look(env.FS, s.path)
		if err != nil {
			return err
		}
		// Tests do not run as root and cannot give files away.
		if !env.FS.IsHost() {
			now.uid, now.gid = s.want.uid, s.want.gid
		}
		if now.print() != s.want.print() {
			return fmt.Errorf("%s is not as in the backup", s.path)
		}
	}
	for _, g := range r.gone {
		if _, err := env.FS.Lstat(g); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is still there", g)
		}
	}
	if err := r.reachable(ctx, env); err != nil {
		return err
	}
	return r.check(ctx, env)
}

// Rollback also serves the automatic return, where only the parameters and the
// backup of the engine are known.
func (r *restore) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	r.area = find(r.p.Area)
	var errs []error
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err)
	}
	for _, s := range slices.Backward(r.did) {
		want := s.want
		if !env.FS.IsHost() {
			if now, err := look(env.FS, s.path); err == nil {
				want.uid, want.gid = now.uid, now.gid
			}
		}
		errs = append(errs, s.home.put(env.FS, s.path, want, s.was))
	}
	errs = append(errs, r.unmake(ctx, env), r.activate(ctx, env))
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (r *restore) VerifyUndo(ctx context.Context, env *operation.Env) error {
	for _, s := range r.did {
		now, err := look(env.FS, s.path)
		if err != nil {
			return err
		}
		if now.print() != s.was.print() {
			return fmt.Errorf("%s did not return", s.path)
		}
	}
	return r.unmade(ctx, env)
}

// AtStart implements operation.Starter.
func (r *restore) AtStart(ctx context.Context, env *operation.Env) error {
	if r.area = find(r.p.Area); r.area == nil || !env.FS.IsHost() {
		return nil
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}})
	// Newer versions of Netplan do this themselves, right after this step.
	if r.area.ID == "network" && !env.FS.Exists("/usr/lib/systemd/system/netplan-configure.service") {
		err = errors.Join(err, optional(ctx, env, "netplan", "generate"))
	}
	return err
}

// things compares what does not come from files.
func (r *restore) things(ctx context.Context, env *operation.Env, db *users.DB, c *Comparison) error {
	if r.area.ID == "users" {
		return r.people(env, db, c)
	}
	return r.definitions(ctx, env, c)
}

// plan describes what r.things found.
func (r *restore) plan(env *operation.Env, p *operation.Plan, state *[]string) {
	for _, g := range r.added {
		p.Changes = append(p.Changes, operation.Change{Subject: "Group " + g, Action: "create"})
		*state = append(*state, g)
	}
	for _, a := range r.new {
		d := fmt.Sprintf("number %d, home %s, groups %s", a.UID, a.Home, strings.Join(append([]string{a.Group}, a.Groups...), ", "))
		p.Changes = append(p.Changes, operation.Change{Subject: "User " + a.Name, Action: "create", Detail: d})
		*state = append(*state, d, a.Name, a.Shell, a.Info, a.Hash)
		for _, g := range append([]string{a.Group}, a.Groups...) {
			if slices.Contains(users.AdminGroups, g) {
				p.Warnings = append(p.Warnings, a.Name+" becomes an administrator of this computer, by the group "+g)
			} else if why := users.RootGroups[g]; why != "" {
				p.Warnings = append(p.Warnings, a.Name+" can become root by the group "+g+": "+why)
			}
		}
		if a.Hash == "" {
			p.Warnings = append(p.Warnings, a.Name+" has no password and cannot log in with one until you set it")
		} else {
			p.Warnings = append(p.Warnings, a.Name+" gets the password from the backup")
		}
	}
	if len(r.new)+len(r.added) > 0 {
		for _, f := range users.AccountFiles {
			if env.FS.Exists(f) {
				p.Files = append(p.Files, operation.FileChange{Path: f, Action: "update"})
			}
		}
	}
	for _, d := range r.defs {
		act := "define anew"
		if d.old == "" {
			act = "create"
		}
		p.Changes = append(p.Changes, operation.Change{Subject: capital(verbs[d.kind].word) + " " + d.name, Action: act})
		*state = append(*state, d.kind, d.name, d.old, d.xml)
	}
}

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

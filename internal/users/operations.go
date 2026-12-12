package users

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/validation"
)

// Operation IDs.
const (
	ListID        = "users.list"
	CreateID      = "users.create"
	ModifyID      = "users.modify"
	PasswordID    = "users.password"
	ExpiryID      = "users.expiry"
	LockID        = "users.lock"
	DeleteID      = "users.delete"
	GroupCreateID = "groups.create"
	GroupRenameID = "groups.rename"
	GroupDeleteID = "groups.delete"
	GroupMembers  = "groups.members"
)

// MinPassword is the shortest password DAST sets.
const MinPassword = 8

// Password is a secret. Formatting it never shows the value.
type Password string

func (Password) String() string   { return "[hidden]" }
func (Password) GoString() string { return "[hidden]" }

func (p Password) check() error {
	switch {
	case utf8.RuneCountInString(string(p)) < MinPassword:
		return fmt.Errorf("the password must have at least %d characters", MinPassword)
	case len(p) > 500 || !utf8.ValidString(string(p)) || strings.ContainsFunc(string(p), unicode.IsControl):
		return errors.New("the password is too long or contains control characters")
	}
	return nil
}

// CheckPassword tells whether DAST accepts a password.
func CheckPassword(s string) error { return Password(s).check() }

// CreateParams describes a new user. Without a password, only other ways to
// log in, such as SSH keys, work.
type CreateParams struct {
	Name       string   `json:"name"`
	Info       string   `json:"info,omitempty"`
	Home       string   `json:"home"`
	Shell      string   `json:"shell"`
	Groups     []string `json:"groups,omitempty"`
	Password   Password `json:"password,omitempty"`
	MustChange bool     `json:"must_change,omitempty"`
}

// ModifyParams is the wanted state of an existing user.
type ModifyParams struct {
	Name    string   `json:"name"`
	NewName string   `json:"new_name"`
	Info    string   `json:"info"`
	Home    string   `json:"home"` // a new value moves the directory
	Shell   string   `json:"shell"`
	Groups  []string `json:"groups"`
}

// PasswordParams sets a password.
type PasswordParams struct {
	Name       string   `json:"name"`
	Password   Password `json:"password"`
	MustChange bool     `json:"must_change,omitempty"`
}

// ExpiryParams sets dates. An empty Expires means never, MaxDays 0 means that
// the password stays valid.
type ExpiryParams struct {
	Name    string `json:"name"`
	Expires string `json:"expires,omitempty"`
	MaxDays int    `json:"max_days,omitempty"`
}

// LockParams locks or unlocks an account.
type LockParams struct {
	Name   string `json:"name"`
	Locked bool   `json:"locked"`
}

// DeleteParams deletes a user.
type DeleteParams struct {
	Name string `json:"name"`
	Home bool   `json:"home,omitempty"` // also delete the home directory
}

// GroupParams is used for all changes to groups.
type GroupParams struct {
	Name    string   `json:"name"`
	NewName string   `json:"new_name,omitempty"`
	Members []string `json:"members,omitempty"`
	System  bool     `json:"system,omitempty"`
}

// spec is what one kind of change adds to the common procedure.
type spec struct {
	// prepare checks the request against db, fills the plan and returns the
	// expected result.
	prepare func(env *operation.Env, db *DB, p *operation.Plan) (after *DB, err error)
	apply   func(ctx context.Context, env *operation.Env) error
	// verify is an additional check of the new state.
	verify func(env *operation.Env, db *DB) error
	// undo reverses what is not in the account files, such as directories.
	undo     func(env *operation.Env) error
	undone   func(env *operation.Env) error
	destroys bool
}

// account is the operation shared by all changes of users and groups.
type account struct {
	id    string
	s     spec
	after *DB
}

func (a *account) ID() string { return a.id }
func (a *account) Level() operation.Level {
	if a.s.destroys {
		return operation.Destructive
	}
	return operation.Reversible
}

func (a *account) Validate(_ context.Context, env *operation.Env) error {
	for _, t := range []string{"useradd", "usermod", "chpasswd", "chage"} {
		if _, err := env.Run.Look(t); err != nil {
			return err
		}
	}
	return nil
}

func (a *account) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	var p operation.Plan
	db, err := Load(env.FS)
	if err != nil {
		return p, err
	}
	if !db.Shadow && !env.DryRun {
		return p, errors.New("the password database cannot be read")
	}
	if a.after, err = a.s.prepare(env, db, &p); err != nil || p.Nothing {
		return p, err
	}
	if err := db.keepAdmin(a.after, env.Now()); err != nil {
		return p, err
	}
	for _, f := range AccountFiles {
		if env.FS.Exists(f) {
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "update"})
		}
	}
	p.Warnings = append(p.Warnings, "the backup made before this change contains password hashes; only root can read it")
	p.State = operation.Fingerprint(db.state(), p.State)
	return p, nil
}

func (a *account) Apply(ctx context.Context, env *operation.Env) error { return a.s.apply(ctx, env) }

func (a *account) Verify(_ context.Context, env *operation.Env) error {
	db, err := Load(env.FS)
	if err != nil {
		return err
	}
	if err := same(a.after, db); err != nil {
		return err
	}
	if a.s.verify != nil {
		return a.s.verify(env, db)
	}
	return nil
}

// same compares the expected accounts with the real ones.
func same(want, got *DB) error {
	if len(want.Users) != len(got.Users) || len(want.Groups) != len(got.Groups) {
		return fmt.Errorf("expected %d users and %d groups but found %d and %d", len(want.Users), len(want.Groups), len(got.Users), len(got.Groups))
	}
	for _, w := range want.Users {
		g := got.User(w.Name)
		if g == nil {
			return fmt.Errorf("user %s is missing", w.Name)
		}
		if w.UID < 0 { // new, the number was not known before
			w.UID, w.GID, w.Changed, w.MaxDays = g.UID, g.GID, g.Changed, g.MaxDays
		}
		if w.Changed == anyDay {
			w.Changed = g.Changed
		}
		if w != *g {
			return fmt.Errorf("user %s is not as requested", w.Name)
		}
	}
	for _, w := range want.Groups {
		g := got.Group(w.Name)
		if g == nil {
			return fmt.Errorf("group %s is missing", w.Name)
		}
		a, b := slices.Clone(w.Members), slices.Clone(g.Members)
		sort.Strings(a)
		sort.Strings(b)
		if !slices.Equal(a, b) || w.GID >= 0 && w.GID != g.GID {
			return fmt.Errorf("group %s is not as requested", w.Name)
		}
	}
	return nil
}

const anyDay = -2

func (a *account) Rollback(_ context.Context, env *operation.Env, ref string) error {
	// The same lock as used by the account tools.
	unlock, err := lockAccounts(env)
	if err != nil {
		return err
	}
	defer unlock()
	_, err = env.Backups.Restore(ref)
	if a.s.undo != nil {
		err = errors.Join(err, a.s.undo(env))
	}
	return err
}

// VerifyUndo implements operation.UndoVerifier.
func (a *account) VerifyUndo(_ context.Context, env *operation.Env) error {
	if a.s.undone != nil {
		return a.s.undone(env)
	}
	return nil
}

func lockAccounts(env *operation.Env) (func(), error) {
	h, err := os.OpenFile(env.FS.Host("/etc/.pwd.lock"), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for i := 0; ; i++ {
		l := unix.Flock_t{Type: unix.F_WRLCK}
		if err = unix.FcntlFlock(h.Fd(), unix.F_SETLK, &l); err == nil {
			return func() { h.Close() }, nil
		}
		if i == 100 {
			h.Close()
			return nil, errors.New("another program is changing the account files")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func tool(ctx context.Context, env *operation.Env, name string, args ...string) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: 2 * time.Minute})
	return err
}

// setPassword passes the password over standard input, never as an argument.
func setPassword(ctx context.Context, env *operation.Env, name string, p Password, mustChange bool) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "chpasswd", Stdin: []byte(name + ":" + string(p) + "\n")})
	if err != nil {
		// The tool's message is shown, but never the password.
		return errors.New(strings.ReplaceAll(err.Error(), string(p), "[hidden]"))
	}
	if mustChange {
		return tool(ctx, env, "chage", "-d", "0", name)
	}
	return nil
}

func checkInfo(s string) error {
	if strings.ContainsAny(s, ":=") || strings.ContainsFunc(s, unicode.IsControl) || len(s) > 200 || !utf8.ValidString(s) {
		return errors.New("the description must not contain \":\", \"=\" or control characters")
	}
	return nil
}

func (d *DB) checkShell(env *operation.Env, s string) error {
	if !slices.Contains(d.Shells, s) && path.Base(s) != "nologin" {
		return fmt.Errorf("%q is not listed in /etc/shells", s)
	}
	if err := validation.AbsPath(s); err != nil {
		return err
	}
	if !env.FS.Exists(s) {
		return fmt.Errorf("the shell %s is not installed", s)
	}
	return nil
}

// checkNewHome accepts a directory that can be created without touching
// anything that exists.
func (d *DB) checkNewHome(env *operation.Env, home string) error {
	if err := validation.AbsPath(home); err != nil {
		return err
	}
	if strings.ContainsAny(home, ":") {
		return errors.New("a home directory must not contain \":\"")
	}
	for _, sys := range []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr"} {
		if home == sys || strings.HasPrefix(home, sys+"/") {
			return fmt.Errorf("%s belongs to the system", home)
		}
	}
	if _, err := env.FS.Lstat(home); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s exists already; its content could belong to someone else", home)
	}
	if st, err := env.FS.Stat(path.Dir(home)); err != nil || !st.IsDir() {
		return fmt.Errorf("the directory %s does not exist", path.Dir(home))
	}
	return nil
}

func (d *DB) checkGroups(groups []string) error {
	seen := map[string]bool{}
	for _, g := range groups {
		if d.Group(g) == nil {
			return fmt.Errorf("there is no local group %q", g)
		}
		if seen[g] {
			return fmt.Errorf("group %s is named twice", g)
		}
		seen[g] = true
	}
	return nil
}

func groupWarnings(added []string) (out []string) {
	for _, g := range added {
		if slices.Contains(AdminGroups, g) {
			out = append(out, "members of "+g+" are administrators and can change everything on this computer")
		} else if why := RootGroups[g]; why != "" {
			out = append(out, "membership in "+g+" equals administrator rights: "+why)
		}
	}
	return
}

// programs returns how many processes a user runs.
func programs(env *operation.Env, uid int) (n int) {
	for _, p := range env.FS.Glob("/proc/[0-9]*") {
		if st, err := env.FS.Stat(p); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok && int(s.Uid) == uid {
				n++
			}
		}
	}
	return
}

func busy(env *operation.Env, u *User) error {
	if n := programs(env, u.UID); n > 0 {
		return fmt.Errorf("%s is logged in or runs programs (%d); log this user out first", u.Name, n)
	}
	return nil
}

func notSelf(env *operation.Env, name string) error {
	if name == env.User {
		return errors.New("this is your own account; ask another administrator to do this")
	}
	return nil
}

func quoteNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func create(x CreateParams) spec {
	s := spec{}
	s.prepare = func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
		if err := validation.Username(x.Name); err != nil {
			return nil, err
		}
		if db.User(x.Name) != nil || db.Group(x.Name) != nil {
			return nil, fmt.Errorf("a user or group named %s exists already", x.Name)
		}
		if err := errors.Join(checkInfo(x.Info), db.checkShell(env, x.Shell), db.checkNewHome(env, x.Home), db.checkGroups(x.Groups)); err != nil {
			return nil, err
		}
		p.Summary = "Create user " + x.Name
		p.Changes = []operation.Change{{Subject: "user " + x.Name, Action: "create", Detail: x.Info}, {Subject: x.Home, Action: "create", Detail: "home directory"}}
		if len(x.Groups) > 0 {
			p.Changes = append(p.Changes, operation.Change{Subject: "groups", Action: "add to", Detail: strings.Join(x.Groups, ", ")})
		}
		state := PasswordNone
		if x.Password != "" {
			if err := x.Password.check(); err != nil {
				return nil, err
			}
			state = PasswordSet
			p.Changes = append(p.Changes, operation.Change{Subject: "password", Action: "set"})
		} else {
			p.Warnings = append(p.Warnings, "no password is set, so this user cannot log in with one")
		}
		p.Warnings = append(p.Warnings, groupWarnings(x.Groups)...)
		p.Undo = "the account files are restored and the new home directory is removed"
		after := db.clone()
		after.Users = append(after.Users, User{Name: x.Name, UID: -1, Info: x.Info, Home: x.Home, Shell: x.Shell, Password: state, ExpiresOn: -1})
		after.Groups = append(after.Groups, Group{Name: x.Name, GID: -1})
		after.setGroups(x.Name, x.Groups)
		return after, nil
	}
	s.apply = func(ctx context.Context, env *operation.Env) error {
		args := []string{"-m", "-U", "-c", x.Info, "-d", x.Home, "-s", x.Shell}
		if len(x.Groups) > 0 {
			args = append(args, "-G", strings.Join(x.Groups, ","))
		}
		if err := tool(ctx, env, "useradd", append(args, x.Name)...); err != nil {
			return err
		}
		if x.Password != "" {
			return setPassword(ctx, env, x.Name, x.Password, x.MustChange)
		}
		return nil
	}
	s.verify = func(env *operation.Env, db *DB) error {
		st, err := env.FS.Lstat(x.Home)
		if err != nil || !st.IsDir() {
			return fmt.Errorf("the home directory %s was not created", x.Home)
		}
		if s, ok := st.Sys().(*syscall.Stat_t); ok && env.FS.IsHost() && int(s.Uid) != db.User(x.Name).UID {
			return errors.New("the home directory belongs to someone else")
		}
		return nil
	}
	// It did not exist when the plan was made, so nothing else is in it.
	s.undo = func(env *operation.Env) error { return os.RemoveAll(env.FS.Host(x.Home)) }
	s.undone = func(env *operation.Env) error {
		if _, err := env.FS.Lstat(x.Home); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is still there", x.Home)
		}
		return nil
	}
	return s
}

func modify(x ModifyParams) spec {
	s := spec{}
	var args []string
	var oldHome string
	renameGroup := false
	s.prepare = func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
		args = nil
		u, err := db.changeable(x.Name)
		if err != nil {
			return nil, err
		}
		if err := errors.Join(checkInfo(x.Info), db.checkGroups(x.Groups)); err != nil {
			return nil, err
		}
		after := db.clone()
		n := after.User(x.Name)
		change := func(what, from, to string) {
			p.Changes = append(p.Changes, operation.Change{Subject: what, Action: "change", Detail: quoteNone(from) + " -> " + quoteNone(to)})
		}
		if x.Info != u.Info {
			change("description", u.Info, x.Info)
			args = append(args, "-c", x.Info)
			n.Info = x.Info
		}
		if x.Shell != u.Shell {
			if err := db.checkShell(env, x.Shell); err != nil {
				return nil, err
			}
			change("login shell", u.Shell, x.Shell)
			args = append(args, "-s", x.Shell)
			n.Shell = x.Shell
			if NoLogin(x.Shell) {
				if err := notSelf(env, x.Name); err != nil {
					return nil, err
				}
				p.Warnings = append(p.Warnings, "with this shell the user can no longer log in")
			}
		}
		if x.Home != u.Home {
			if err := errors.Join(busy(env, u), db.checkNewHome(env, x.Home), movable(env, u.Home, x.Home)); err != nil {
				return nil, err
			}
			change("home directory", u.Home, x.Home)
			args = append(args, "-d", x.Home, "-m")
			oldHome, n.Home = u.Home, x.Home
			p.Undo = "the account files are restored and the home directory is moved back"
		}
		old := db.GroupsOf(x.Name)
		var added, removed []string
		for _, g := range x.Groups {
			if !slices.Contains(old, g) {
				added = append(added, g)
			}
		}
		for _, g := range old {
			if !slices.Contains(x.Groups, g) {
				removed = append(removed, g)
			}
		}
		if len(added)+len(removed) > 0 {
			if len(added) > 0 {
				p.Changes = append(p.Changes, operation.Change{Subject: "groups", Action: "add to", Detail: strings.Join(added, ", ")})
			}
			if len(removed) > 0 {
				p.Changes = append(p.Changes, operation.Change{Subject: "groups", Action: "remove from", Detail: strings.Join(removed, ", ")})
			}
			args = append(args, "-G", strings.Join(x.Groups, ","))
			after.setGroups(x.Name, x.Groups)
			if db.IsAdmin(x.Name) && !after.IsAdmin(x.Name) {
				if err := notSelf(env, x.Name); err != nil {
					return nil, err
				}
			}
			p.Warnings = append(p.Warnings, groupWarnings(added)...)
			if programs(env, u.UID) > 0 {
				p.Warnings = append(p.Warnings, "new group memberships count from the next login")
			}
		}
		if x.NewName != x.Name {
			if err := errors.Join(validation.Username(x.NewName), notSelf(env, x.Name), busy(env, u)); err != nil {
				return nil, err
			}
			if db.User(x.NewName) != nil || db.Group(x.NewName) != nil {
				return nil, fmt.Errorf("a user or group named %s exists already", x.NewName)
			}
			change("user name", x.Name, x.NewName)
			args = append(args, "-l", x.NewName)
			for _, l := range db.sudoers {
				if strings.Fields(l)[0] == x.Name {
					p.Warnings = append(p.Warnings, "sudo rules name this user; they do not follow the new name")
					break
				}
			}
			if x.Home == u.Home {
				p.Warnings = append(p.Warnings, "the home directory keeps its name "+u.Home)
			}
			groups := after.GroupsOf(x.Name)
			after.setGroups(x.Name, nil)
			n.Name = x.NewName
			after.setGroups(x.NewName, groups)
			if g := after.Group(x.Name); g != nil && g.GID == u.GID {
				renameGroup = true
				g.Name = x.NewName
				change("own group", x.Name, x.NewName)
			}
		}
		p.Summary = "Change user " + x.Name
		p.Nothing = len(args) == 0
		return after, nil
	}
	s.apply = func(ctx context.Context, env *operation.Env) error {
		if err := tool(ctx, env, "usermod", append(slices.Clone(args), x.Name)...); err != nil {
			return err
		}
		if renameGroup {
			return tool(ctx, env, "groupmod", "-n", x.NewName, x.Name)
		}
		return nil
	}
	s.verify = func(env *operation.Env, _ *DB) error {
		if oldHome != "" && !env.FS.Exists(x.Home) {
			return errors.New("the home directory was not moved")
		}
		return nil
	}
	s.undo = func(env *operation.Env) error {
		if oldHome == "" || env.FS.Exists(oldHome) || !env.FS.Exists(x.Home) {
			return nil
		}
		return os.Rename(env.FS.Host(x.Home), env.FS.Host(oldHome))
	}
	s.undone = func(env *operation.Env) error {
		if oldHome != "" && (!env.FS.Exists(oldHome) || env.FS.Exists(x.Home)) {
			return errors.New("the home directory was not moved back")
		}
		return nil
	}
	return s
}

// movable checks that a directory can be renamed, which is safe and can be
// reversed, instead of being copied.
func movable(env *operation.Env, from, to string) error {
	a, err := env.FS.Lstat(from)
	if err != nil || !a.IsDir() {
		return fmt.Errorf("the present home directory %s is not a directory", from)
	}
	b, err := env.FS.Stat(path.Dir(to))
	if err != nil {
		return err
	}
	x, ok1 := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || x.Dev != y.Dev {
		return errors.New("the new home directory is on another file system; DAST does not copy home directories")
	}
	return mountsBelow(env, from)
}

func password(x PasswordParams) spec {
	return spec{
		prepare: func(_ *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			u, err := db.changeable(x.Name)
			if err != nil {
				return nil, err
			}
			if err := x.Password.check(); err != nil {
				return nil, err
			}
			p.Summary = "Set a new password for " + x.Name
			p.Changes = []operation.Change{{Subject: "password of " + x.Name, Action: "set"}}
			if x.MustChange {
				p.Changes = append(p.Changes, operation.Change{Subject: x.Name, Action: "must choose a new password", Detail: "at the next login"})
			}
			if u.Password == PasswordLocked {
				p.Warnings = append(p.Warnings, "this also removes the lock from the password")
			}
			p.Warnings = append(p.Warnings, "keys stored with the old password, such as a desktop key ring, may ask for it again")
			after := db.clone()
			n := after.User(x.Name)
			n.Password, n.Changed = PasswordSet, anyDay
			if x.MustChange {
				n.Changed = 0
			}
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			return setPassword(ctx, env, x.Name, x.Password, x.MustChange)
		},
	}
}

func expiry(x ExpiryParams) spec {
	on := "-1"
	return spec{
		prepare: func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			u, err := db.changeable(x.Name)
			if err != nil {
				return nil, err
			}
			if x.MaxDays < 0 || x.MaxDays > 9999 {
				return nil, errors.New("the number of days must be from 0 to 9999")
			}
			after := db.clone()
			n := after.User(x.Name)
			n.ExpiresOn, n.MaxDays = -1, 99999
			if x.MaxDays > 0 {
				n.MaxDays = x.MaxDays
			}
			if x.Expires != "" {
				t, err := time.Parse(time.DateOnly, x.Expires)
				if err != nil || t.Year() < 1971 || t.Year() > 2200 {
					return nil, errors.New("write the date as year-month-day, for example 2027-01-31")
				}
				if err := notSelf(env, x.Name); err != nil {
					return nil, err
				}
				n.ExpiresOn, on = day(t), strconv.Itoa(day(t))
				if n.Expired(env.Now()) {
					p.Warnings = append(p.Warnings, "this date has been reached, so the user can no longer log in")
				}
				// What happens on that day counts for the administrator check.
				later := *n
				later.ExpiresOn = 0
				check := after.clone()
				*check.User(x.Name) = later
				if err := db.keepAdmin(check, env.Now()); err != nil {
					return nil, err
				}
			}
			p.Nothing = db.Shadow && n.ExpiresOn == u.ExpiresOn && (n.MaxDays == u.MaxDays || n.MaxDays == 99999 && u.MaxDays < 0)
			p.Summary = "Change how long the account " + x.Name + " is valid"
			p.Changes = []operation.Change{{Subject: "account", Action: "expires", Detail: orNever(x.Expires)}}
			if x.MaxDays > 0 {
				p.Changes = append(p.Changes, operation.Change{Subject: "password", Action: "must be renewed", Detail: fmt.Sprintf("every %d days", x.MaxDays)})
				if u.Changed >= 0 && day(env.Now()) > u.Changed+x.MaxDays {
					p.Warnings = append(p.Warnings, "the present password is older than that; it must be changed at the next login")
				}
			} else {
				p.Changes = append(p.Changes, operation.Change{Subject: "password", Action: "stays valid"})
			}
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			days := 99999
			if x.MaxDays > 0 {
				days = x.MaxDays
			}
			return tool(ctx, env, "chage", "-E", on, "-M", strconv.Itoa(days), x.Name)
		},
	}
}

func orNever(s string) string {
	if s == "" {
		return "never"
	}
	return s
}

func lockUser(x LockParams) spec {
	var args []string
	return spec{
		prepare: func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			args = nil
			u, err := db.changeable(x.Name)
			if err != nil {
				return nil, err
			}
			after := db.clone()
			n := after.User(x.Name)
			if x.Locked {
				if err := notSelf(env, x.Name); err != nil {
					return nil, err
				}
				// A locked password alone would leave SSH keys working.
				args = []string{"-L", "-e", "1"}
				n.ExpiresOn = 1
				switch u.Password {
				case PasswordSet:
					n.Password = PasswordLocked
				case PasswordEmpty:
					n.Password = PasswordNone
				}
				p.Nothing = db.Shadow && u.ExpiresOn == 1 && n.Password == u.Password
				p.Summary = "Lock the account " + x.Name
				p.Changes = []operation.Change{{Subject: x.Name, Action: "refuse all logins", Detail: "password and SSH keys"}}
				if n := programs(env, u.UID); n > 0 {
					p.Warnings = append(p.Warnings, fmt.Sprintf("this user is logged in or runs programs (%d); they go on running", n))
				}
				if u.ExpiresOn > 1 {
					p.Warnings = append(p.Warnings, "the present expiry date is replaced; unlocking removes it")
				}
				return after, nil
			}
			args = []string{"-e", ""}
			n.ExpiresOn = -1
			if u.Password == PasswordLocked {
				args = append(args, "-U")
				n.Password = PasswordSet
			} else if db.Shadow && u.Password != PasswordSet {
				p.Warnings = append(p.Warnings, "no password is set, so this user cannot log in with one")
			}
			p.Nothing = db.Shadow && u.ExpiresOn == -1 && n.Password == u.Password
			p.Summary = "Unlock the account " + x.Name
			p.Changes = []operation.Change{{Subject: x.Name, Action: "allow logins again"}}
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			return tool(ctx, env, "usermod", append(slices.Clone(args), x.Name)...)
		},
	}
}

// mountsBelow refuses directories that contain mounted file systems, which a
// recursive deletion or a move would reach.
func mountsBelow(env *operation.Env, dir string) error {
	for _, l := range lines(env.FS.ReadString("/proc/self/mountinfo")) {
		if f := strings.Fields(l); len(f) > 4 {
			m := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`).Replace(f[4])
			if m == dir || strings.HasPrefix(m, dir+"/") {
				return fmt.Errorf("a file system is mounted at %s; unmount it first", m)
			}
		}
	}
	return nil
}

// checkHomeRemoval makes sure that only this user's own directory is deleted.
func (d *DB) checkHomeRemoval(env *operation.Env, u *User) error {
	h := u.Home
	if err := validation.AbsPath(h); err != nil {
		return err
	}
	if strings.Count(h, "/") < 2 {
		return fmt.Errorf("refusing to delete %s", h)
	}
	st, err := env.FS.Lstat(h)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", h)
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || int(s.Uid) != u.UID {
		return fmt.Errorf("%s does not belong to %s", h, u.Name)
	}
	for _, o := range d.Users {
		if o.Name != u.Name && o.Home != "/" && (o.Home == h || strings.HasPrefix(o.Home, h+"/") || strings.HasPrefix(h, o.Home+"/")) {
			return fmt.Errorf("%s is also used by %s", h, o.Name)
		}
	}
	return mountsBelow(env, h)
}

func deleteUser(x DeleteParams) spec {
	s := spec{destroys: x.Home}
	home := ""
	s.prepare = func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
		u, err := db.changeable(x.Name)
		if err != nil {
			return nil, err
		}
		if err := errors.Join(notSelf(env, x.Name), busy(env, u)); err != nil {
			return nil, err
		}
		home = u.Home
		p.Summary = "Delete user " + x.Name
		p.Changes = []operation.Change{{Subject: "user " + x.Name, Action: "delete"}}
		if x.Home {
			if err := db.checkHomeRemoval(env, u); err != nil {
				return nil, err
			}
			p.Changes = append(p.Changes, operation.Change{Subject: home, Action: "delete", Detail: "with everything in it"})
			p.NoUndo = "the files of the user are deleted and are not part of the backup"
			p.Phrase = "DELETE " + x.Name
		} else {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s stays. Its files keep the number %d, which a later user could get", home, u.UID))
		}
		after := db.clone()
		after.drop(x.Name)
		// userdel also removes the user's own group if nobody else is in it.
		if g := after.Group(x.Name); g != nil && len(g.Members) == 0 && g.GID == u.GID &&
			!slices.ContainsFunc(after.Users, func(o User) bool { return o.GID == g.GID }) {
			after.Groups = slices.DeleteFunc(after.Groups, func(o Group) bool { return o.Name == x.Name })
		}
		if f := RuleFile(x.Name); env.FS.Exists(f) {
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "remove"})
		}
		return after, nil
	}
	s.apply = func(ctx context.Context, env *operation.Env) error {
		args := []string{x.Name}
		if x.Home {
			args = []string{"-r", x.Name}
		}
		if err := tool(ctx, env, "userdel", args...); err != nil {
			return err
		}
		if f := RuleFile(x.Name); env.FS.Exists(f) {
			return env.FS.Remove(f)
		}
		return nil
	}
	s.verify = func(env *operation.Env, _ *DB) error {
		if x.Home && env.FS.Exists(home) {
			return fmt.Errorf("%s could not be deleted completely", home)
		}
		return nil
	}
	return s
}

// Report implements operation.Reporter for the one change without undo.
func (a *account) Report(_ context.Context, env *operation.Env) (done, missing []string, err error) {
	db, err := Load(env.FS)
	if err != nil {
		return nil, nil, err
	}
	add := func(ok bool, what string) {
		if ok {
			done = append(done, what)
		} else {
			missing = append(missing, what)
		}
	}
	add(same(a.after, db) == nil, "delete the account")
	add(a.s.verify(env, db) == nil, "delete the home directory")
	return
}

// --- groups

func (d *DB) ownGroup(name string) (*Group, error) {
	g := d.Group(name)
	if g == nil {
		return nil, fmt.Errorf("there is no local group %q", name)
	}
	if g.System {
		return nil, fmt.Errorf("%s is a system group; DAST changes only its members", name)
	}
	return g, nil
}

func createGroup(x GroupParams) spec {
	return spec{
		prepare: func(_ *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			if err := validation.Username(x.Name); err != nil {
				return nil, fmt.Errorf("invalid group name %q", x.Name)
			}
			if db.Group(x.Name) != nil || db.User(x.Name) != nil {
				return nil, fmt.Errorf("a user or group named %s exists already", x.Name)
			}
			p.Summary = "Create group " + x.Name
			p.Changes = []operation.Change{{Subject: "group " + x.Name, Action: "create"}}
			after := db.clone()
			after.Groups = append(after.Groups, Group{Name: x.Name, GID: -1})
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			if x.System {
				return tool(ctx, env, "groupadd", "-r", x.Name)
			}
			return tool(ctx, env, "groupadd", x.Name)
		},
	}
}

func renameGroup(x GroupParams) spec {
	return spec{
		prepare: func(_ *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			if _, err := db.ownGroup(x.Name); err != nil {
				return nil, err
			}
			if err := validation.Username(x.NewName); err != nil {
				return nil, fmt.Errorf("invalid group name %q", x.NewName)
			}
			if db.Group(x.NewName) != nil || db.User(x.NewName) != nil {
				return nil, fmt.Errorf("a user or group named %s exists already", x.NewName)
			}
			p.Summary = "Rename group " + x.Name + " to " + x.NewName
			p.Changes = []operation.Change{{Subject: "group " + x.Name, Action: "rename", Detail: x.NewName}}
			after := db.clone()
			after.Group(x.Name).Name = x.NewName
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			return tool(ctx, env, "groupmod", "-n", x.NewName, x.Name)
		},
	}
}

func deleteGroup(x GroupParams) spec {
	return spec{
		prepare: func(_ *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			g, err := db.ownGroup(x.Name)
			if err != nil {
				return nil, err
			}
			for _, u := range db.Users {
				if u.GID == g.GID {
					return nil, fmt.Errorf("%s is the main group of %s", x.Name, u.Name)
				}
			}
			p.Summary = "Delete group " + x.Name
			p.Changes = []operation.Change{{Subject: "group " + x.Name, Action: "delete", Detail: "members: " + quoteNone(strings.Join(g.Members, ", "))}}
			p.Warnings = append(p.Warnings, fmt.Sprintf("files of this group keep the number %d", g.GID))
			after := db.clone()
			after.Groups = slices.DeleteFunc(after.Groups, func(o Group) bool { return o.Name == x.Name })
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error { return tool(ctx, env, "groupdel", x.Name) },
	}
}

func groupMembers(x GroupParams) spec {
	return spec{
		prepare: func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			g := db.Group(x.Name)
			if g == nil {
				return nil, fmt.Errorf("there is no local group %q", x.Name)
			}
			after := db.clone()
			n := after.Group(x.Name)
			n.Members = nil
			var added, removed []string
			for _, m := range x.Members {
				if slices.Contains(n.Members, m) {
					return nil, fmt.Errorf("%s is named twice", m)
				}
				if !slices.Contains(g.Members, m) {
					if db.User(m) == nil {
						return nil, fmt.Errorf("there is no local user %q", m)
					}
					added = append(added, m)
				}
				n.Members = append(n.Members, m)
			}
			for _, m := range g.Members {
				if !slices.Contains(x.Members, m) {
					removed = append(removed, m)
					if db.IsAdmin(m) && !after.IsAdmin(m) {
						if err := notSelf(env, m); err != nil {
							return nil, err
						}
					}
				}
			}
			p.Nothing = len(added)+len(removed) == 0
			p.Summary = "Change the members of group " + x.Name
			if len(added) > 0 {
				p.Changes = append(p.Changes, operation.Change{Subject: x.Name, Action: "add", Detail: strings.Join(added, ", ")})
				p.Warnings = append(p.Warnings, groupWarnings([]string{x.Name})...)
			}
			if len(removed) > 0 {
				p.Changes = append(p.Changes, operation.Change{Subject: x.Name, Action: "remove", Detail: strings.Join(removed, ", ")})
			}
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			return tool(ctx, env, "gpasswd", "-M", strings.Join(x.Members, ","), x.Name)
		},
	}
}

// --- list

// Listed is what the list operation adds to public information.
type Listed struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Expires  string `json:"expires,omitempty"`
	Locked   bool   `json:"locked"`
	MaxDays  int    `json:"max_days"`
}

// list returns password states, which only root can read. Hashes are never
// returned.
type list struct{ out []Listed }

func (*list) ID() string                                                       { return ListID }
func (*list) Level() operation.Level                                           { return operation.ReadOnly }
func (*list) Validate(context.Context, *operation.Env) error                   { return nil }
func (*list) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*list) Verify(context.Context, *operation.Env) error                     { return nil }
func (*list) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (l *list) Result() any                                                    { return l.out }
func (l *list) Apply(_ context.Context, env *operation.Env) error {
	db, err := Load(env.FS)
	if err != nil {
		return err
	}
	if !db.Shadow {
		return errors.New("the password database can be read only with administrator rights")
	}
	for _, u := range db.Users {
		if u.System {
			continue
		}
		x := Listed{Name: u.Name, Password: u.Password, Locked: u.Expired(env.Now()), MaxDays: u.MaxDays}
		if u.ExpiresOn >= 0 {
			x.Expires = time.Unix(int64(u.ExpiresOn)*86400, 0).UTC().Format(time.DateOnly)
		}
		l.out = append(l.out, x)
	}
	return nil
}

func build[T any](id string, f func(T) spec) func([]byte) (operation.Operation, error) {
	return operation.Build(func(x T) operation.Operation { return &account{id: id, s: f(x)} })
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ListID:         operation.Build(func(struct{}) operation.Operation { return &list{} }),
		CreateID:       build(CreateID, create),
		ModifyID:       build(ModifyID, modify),
		PasswordID:     build(PasswordID, password),
		ExpiryID:       build(ExpiryID, expiry),
		LockID:         build(LockID, lockUser),
		DeleteID:       build(DeleteID, deleteUser),
		GroupCreateID:  build(GroupCreateID, createGroup),
		GroupRenameID:  build(GroupRenameID, renameGroup),
		GroupDeleteID:  build(GroupDeleteID, deleteGroup),
		GroupMembers:   build(GroupMembers, groupMembers),
		RootStatusID:   operation.Build(func(struct{}) operation.Operation { return &rootStatus{} }),
		RootLockID:     build(RootLockID, lockRoot),
		RootPasswordID: build(RootPasswordID, rootPassword),
		RulesID:        operation.Build(func(struct{}) operation.Operation { return &rules{} }),
		RuleID:         operation.Build(func(p RuleParams) operation.Operation { return &rule{p: p} }),
	}
}

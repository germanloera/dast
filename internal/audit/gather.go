package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/germanloera/dast/internal/archive"
	"github.com/germanloera/dast/internal/authlog"
	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/users"
)

// ViewID is the operation that makes a report.
const ViewID = "audit.view"

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{ViewID: operation.Build(func(struct{}) operation.Operation { return &view{} })}
}

type view struct{ r Report }

func (*view) ID() string                                     { return ViewID }
func (*view) Level() operation.Level                         { return operation.ReadOnly }
func (*view) Validate(context.Context, *operation.Env) error { return nil }
func (*view) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Look at the security of this computer"}, nil
}
func (v *view) Apply(ctx context.Context, env *operation.Env) error {
	v.r = Run(ctx, env)
	return nil
}
func (*view) Verify(context.Context, *operation.Env) error           { return nil }
func (*view) Rollback(context.Context, *operation.Env, string) error { return nil }
func (v *view) Result() any                                          { return v.r }

// Run gathers the facts and judges them.
func Run(ctx context.Context, env *operation.Env) Report {
	now := env.Now()
	return Judge(gather(ctx, env, now), env.FS.ReadString("/proc/sys/kernel/hostname"), now)
}

var errRoot = errors.New("this needs the rights of root")

// ask lets another package read what it knows about.
func ask[T any](ctx context.Context, env *operation.Env, r operation.Registry, id string, params any) (k Known[T]) {
	// A defect in one part must not hide the results of all others.
	defer func() {
		if e := recover(); e != nil {
			k.Err = fmt.Errorf("internal error: %v", e)
		}
	}()
	b, err := json.Marshal(params)
	if err != nil {
		return Known[T]{Err: err}
	}
	op, err := r.New(id, b)
	if err != nil {
		return Known[T]{Err: err}
	}
	if op.Level() != operation.ReadOnly {
		return Known[T]{Err: errors.New("not a read-only operation")}
	}
	if err := op.Validate(ctx, env); err != nil {
		return Known[T]{Err: err}
	}
	if err := op.Apply(ctx, env); err != nil {
		return Known[T]{Err: err}
	}
	v, ok := op.(operation.Resulter).Result().(T)
	if !ok {
		return Known[T]{Err: fmt.Errorf("%s gave an unexpected answer", id)}
	}
	return Known[T]{V: v}
}

func gather(ctx context.Context, env *operation.Env, now time.Time) (f Facts) {
	f.Users.V, f.Users.Err = users.Load(env.FS)
	f.Root = f.Users.Err == nil && f.Users.V.Shadow
	f.NoShadow = !f.Root
	root := func(err error) error {
		if err == nil && !f.Root {
			return errRoot
		}
		return err
	}
	if _, err := env.Run.Look("sshd"); execx.IsMissing(err) {
		f.NoSSH = true
	} else if f.Root {
		f.SSH = ask[sshd.Status](ctx, env, sshd.Registry(), sshd.StatusID, nil)
	} else {
		f.SSH.Err = errRoot
	}
	f.Guard = ask[guard.View](ctx, env, guard.Registry(), guard.ViewID, guard.ViewParams{})
	if f.Guard.Err == nil && f.Guard.V.Installed && f.Guard.V.Status == nil {
		f.Guard.Err = root(nil) // only root may ask it for the reason
	}
	f.Failed.V, f.Failed.Err = authlog.Failed(ctx, env.Run, env.FS, now.Add(-24*time.Hour), now)
	f.Failed.Err = root(f.Failed.Err)
	f.Wall.V, f.Wall.Err = firewall.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if f.Wall.Err == nil && !f.Wall.V.Active {
		f.Wall.Err = root(nil) // an active one can look like none
	}
	f.Listen.V, f.Listen.Err = listeners(ctx, env)

	a := packages.APT{Run: env.Run, FS: env.FS}
	f.Update.V = Update{Lists: a.ListsUpdated(), Restart: env.FS.Exists("/run/reboot-required") || env.FS.Exists("/var/run/reboot-required")}
	steps, err := a.Upgradable(ctx)
	if f.Update.Err = err; err == nil {
		for _, s := range steps {
			if s.Action == "upgrade" && s.Security() {
				f.Update.V.Security = append(f.Update.V.Security, s.Name)
			}
		}
		slices.Sort(f.Update.V.Security)
	}
	f.Auto = detection.AutomaticUpdates(env.FS)
	f.Docker = ask[docker.View](ctx, env, docker.Registry(), docker.ViewID, docker.ViewParams{})
	if f.Docker.Err == nil && len(f.Docker.V.Parts) > 0 && f.Docker.V.Trouble == "" && f.Docker.V.Service.Running() && f.Docker.V.Engine == nil {
		f.Docker.Err = root(errors.New("Docker runs, but gives no answer"))
	}
	f.Cockpit = ask[cockpit.View](ctx, env, cockpit.Registry(), cockpit.ViewID, nil)
	f.Open.V, f.Open.Err = open(env, f.Users.V)
	if !f.Root {
		f.Open.Err = errRoot // instead of a long list of files
	}
	f.Backups.V, f.Backups.Err = saved(env)
	if !f.Root {
		f.Backups.Err = errRoot
	}
	return f
}

// --- programs that listen

var programRE = regexp.MustCompile(`^users:\(\("([^"]*)"`)

func listeners(ctx context.Context, env *operation.Env) (out []Listener, err error) {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "ss", Args: []string{"-H", "-l", "-t", "-u", "-n", "-p"}, Timeout: time.Minute})
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(strings.TrimSpace(r.Stdout), "\n") {
		x := strings.Fields(l)
		if len(x) == 0 {
			continue
		}
		if len(x) < 6 {
			return nil, fmt.Errorf("the answer of ss cannot be read: %q", l)
		}
		i := strings.LastIndexByte(x[4], ':')
		if i < 0 {
			return nil, fmt.Errorf("the answer of ss cannot be read: %q", l)
		}
		host, _, _ := strings.Cut(strings.Trim(x[4][:i], "[]"), "%")
		host = strings.Trim(host, "[]")
		s := Listener{Proto: x[0], Addr: netip.IPv6Unspecified()}
		if s.Port, err = strconv.Atoi(x[4][i+1:]); err != nil {
			return nil, fmt.Errorf("the answer of ss cannot be read: %q", l)
		}
		if host != "*" {
			if s.Addr, err = netip.ParseAddr(host); err != nil {
				return nil, fmt.Errorf("the answer of ss cannot be read: %q", l)
			}
			s.Addr = s.Addr.Unmap()
		}
		if len(x) > 6 {
			if m := programRE.FindStringSubmatch(x[6]); m != nil {
				s.Program = m[1]
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Listener) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Proto+a.Addr.String()+a.Program, b.Proto+b.Addr.String()+b.Program)
	})
	return out, nil
}

// --- files

const (
	groupWrite = 0o020
	otherWrite = 0o002
	sticky     = fs.ModeSticky
)

// most ends the search when a directory holds an absurd number of files.
const most = 50000

// open looks for files with rights that they should not have.
func open(env *operation.Env, db *users.DB) (out []Open, err error) {
	var errs []error
	private := map[int]bool{0: true} // groups with at most one user in them
	if db != nil {
		for _, g := range db.Groups {
			mine := 0
			for _, u := range db.Users {
				if u.GID == g.GID {
					mine++
				}
			}
			if len(g.Members) == 0 && mine <= 1 {
				private[g.GID] = true
			}
		}
	}
	// see judges one file. Links have no rights of their own.
	see := func(p string, secret bool, worst Class) {
		st, err := env.FS.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		if err != nil {
			errs = append(errs, err)
			return
		}
		m := st.Mode()
		if m&fs.ModeSymlink != 0 || m&fs.ModeDevice != 0 || m&fs.ModeSocket != 0 {
			return
		}
		x, _ := st.Sys().(*syscall.Stat_t)
		switch {
		case m&otherWrite != 0 && m&sticky == 0:
			out = append(out, Open{p, "can be changed by every user", worst})
		case m&groupWrite != 0 && x != nil && !private[int(x.Gid)]:
			out = append(out, Open{p, fmt.Sprintf("can be changed by a group with members (number %d)", x.Gid), min(worst+1, Warning)})
		case secret && m.Perm()&0o007 != 0:
			out = append(out, Open{p, "can be read by every user", worst})
		}
	}
	for _, p := range []string{"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"} {
		see(p, true, Critical)
	}
	for _, g := range []string{"/etc/ssh/ssh_host_*_key", "/etc/ssl/private/*", "/etc/NetworkManager/system-connections/*", "/etc/wpa_supplicant/*.conf", "/etc/cockpit/ws-certs.d/*.key"} {
		for _, p := range env.FS.Glob(g) {
			see(p, true, High)
		}
	}
	// Whatever root runs or believes.
	for _, root := range []string{"/etc", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/root", "/boot", "/var/spool/cron", "/var/lib/dast"} {
		n := 0
		err := walk(env, root, func(p string) bool {
			see(p, false, Critical)
			n++
			return n < most
		})
		if err != nil {
			errs = append(errs, err)
		}
		if n >= most {
			errs = append(errs, fmt.Errorf("%s holds too many files to look at all of them", root))
		}
	}
	// Directories for everybody need the sticky bit.
	for _, p := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		see(p, false, High)
	}
	if db != nil {
		for _, u := range db.Users {
			if u.System && u.Name != "root" || users.NoLogin(u.Shell) || !path.IsAbs(u.Home) || u.Home == "/" {
				continue
			}
			for _, p := range []string{u.Home, u.Home + "/.ssh", u.Home + "/.ssh/authorized_keys", u.Home + "/.profile", u.Home + "/.bashrc"} {
				see(p, false, High)
			}
			for _, p := range env.FS.Glob(u.Home + "/.ssh/id_*") {
				if !strings.HasSuffix(p, ".pub") {
					see(p, true, High)
				}
			}
		}
	}
	seen := map[string]bool{}
	out = slices.DeleteFunc(out, func(o Open) bool { old := seen[o.Path]; seen[o.Path] = true; return old })
	if len(out) > 50 {
		n := len(out) - 50
		out = append(out[:50], Open{"and", fmt.Sprintf("%d more files have rights that they should not have", n), out[0].Grave})
	}
	return out, errors.Join(errs...)
}

// walk visits a directory and everything below it, without following links.
// It stops when f says so.
func walk(env *operation.Env, p string, f func(string) bool) error {
	st, err := env.FS.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode()&fs.ModeSymlink != 0 || !f(p) || !st.IsDir() {
		return nil
	}
	l, err := env.FS.ReadDir(p)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range l {
		q := path.Join(p, e.Name())
		if e.IsDir() {
			errs = append(errs, walk(env, q, f))
		} else if !f(q) {
			break
		}
	}
	return errors.Join(errs...)
}

// --- backups

func saved(env *operation.Env) (out []Saved, err error) {
	areas, err := archive.List(env)
	if err != nil {
		return nil, err
	}
	for _, a := range areas {
		if a.Damaged == "" && !a.Other && !strings.HasPrefix(a.Reason, "before restoring ") {
			out = append(out, Saved{a.Created, strings.Join(a.Areas, ", ")})
		}
	}
	l, err := env.Backups.List()
	if err != nil {
		return nil, err
	}
	for _, b := range l {
		// Those that DAST makes before a change hold only the files in question.
		if b.Err == nil && !strings.HasPrefix(b.Manifest.Reason, "before ") {
			out = append(out, Saved{b.Manifest.Created, strings.Join(b.Manifest.Roots, ", ")})
		}
	}
	return out, nil
}

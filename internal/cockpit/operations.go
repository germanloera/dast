package cockpit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/virt"
)

// Operation IDs.
const (
	ViewID    = "cockpit.view"
	CheckID   = "cockpit.check"
	InstallID = "cockpit.install"
	SetID     = "cockpit.set"
	ServiceID = "cockpit.service"
	RemoveID  = "cockpit.remove"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID: operation.Build(func(struct{}) operation.Operation {
			return &reading{id: ViewID, run: func(ctx context.Context, env *operation.Env) (any, error) { return Look(ctx, env) }}
		}),
		CheckID: operation.Build(func(struct{}) operation.Operation {
			return &reading{id: CheckID, run: func(ctx context.Context, env *operation.Env) (any, error) { return check(ctx, env) }}
		}),
		InstallID: operation.Build(func(p InstallParams) operation.Operation { return &install{p: p} }),
		SetID:     operation.Build(func(p Settings) operation.Operation { return &set{p: p} }),
		ServiceID: operation.Build(func(p ServiceParams) operation.Operation { return &service{p: p} }),
		RemoveID:  operation.Build(func(struct{}) operation.Operation { return &remove{} }),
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
	return operation.Plan{Summary: "Read the state of Cockpit"}, nil
}
func (r *reading) Apply(ctx context.Context, env *operation.Env) (err error) {
	r.out, err = r.run(ctx, env)
	return
}
func (*reading) Verify(context.Context, *operation.Env) error           { return nil }
func (*reading) Rollback(context.Context, *operation.Env, string) error { return nil }
func (r *reading) Result() any                                          { return r.out }

var (
	errAbsent  = errors.New("Cockpit is not installed")
	errSystemd = errors.New("Cockpit needs systemd, which does not run here")
)

const (
	noEverybody = "DAST never opens Cockpit to everybody. From elsewhere use an SSH tunnel, a VPN, or a reverse proxy with a login of its own"
	loggedOut   = "whoever is logged in to Cockpit now is logged out"
)

// writeDrop puts the file where systemd reads it at the next daemon-reload.
func writeDrop(env *operation.Env, d dropIn) error {
	if err := env.FS.MkdirAll(path.Dir(Drop), 0o755); err != nil {
		return err
	}
	return env.FS.WriteAtomic(Drop, []byte(d.render()), fsx.Meta{Mode: 0o644})
}

// tidy removes the directory if nothing is in it any more.
func tidy(env *operation.Env) {
	if l, err := env.FS.ReadDir(path.Dir(Drop)); err == nil && len(l) == 0 {
		_ = env.FS.Remove(path.Dir(Drop))
	}
}

func fileChange(env *operation.Env, p string) operation.FileChange {
	if env.FS.Exists(p) {
		return operation.FileChange{Path: p, Action: "change"}
	}
	return operation.FileChange{Path: p, Action: "create"}
}

// sound checks the result: where Cockpit listens, and that it answers with
// encryption there.
func sound(ctx context.Context, env *operation.Env, d dropIn) error {
	l, err := listens(ctx, env)
	if err != nil {
		return err
	}
	if err := d.holds(l); err != nil {
		return err
	}
	if err := d.open(env); err != nil {
		return err
	}
	var last error
	for i := range 20 {
		if i > 0 {
			time.Sleep(pause)
		}
		last = nil
		for _, a := range d.addrs {
			c, err := Probe(ctx, netip.AddrPortFrom(a, uint16(d.port)).String())
			if err == nil && c.Status != 200 {
				err = fmt.Errorf("the page has the status %d", c.Status)
			}
			if err != nil {
				last = errors.Join(last, fmt.Errorf("%s: %w", a, err))
			}
		}
		if last == nil {
			return nil
		}
	}
	return fmt.Errorf("Cockpit does not answer over HTTPS: %w", last)
}

var pause = 500 * time.Millisecond

// --- installation

// InstallParams says what to install. Port counts only for the first time.
type InstallParams struct {
	Parts []string `json:"parts,omitempty"` // names of packages
	Port  int      `json:"port,omitempty"`
}

type install struct {
	packages.Transaction
	p     InstallParams
	first bool
	drop  dropIn
	group virt.Newcomers
	noted bool
}

func (*install) ID() string { return InstallID }

func (i *install) Validate(ctx context.Context, env *operation.Env) error {
	v, err := Look(ctx, env)
	switch {
	case err != nil:
		return err
	case !v.Systemd:
		return errSystemd
	}
	var want []string
	if i.first = !v.Installed; i.first {
		if v.Conflict != "" {
			return errors.New(v.Conflict)
		}
		if i.p.Port == 0 {
			i.p.Port = Port
		}
		if err := free(env, i.p.Port, false); err != nil {
			return err
		}
		i.drop = dropIn{port: i.p.Port, addrs: loopbacks(env)}
		want = append(want, "cockpit")
	}
	for _, n := range i.p.Parts {
		k := slices.IndexFunc(v.Parts, func(p Part) bool { return p.Package == n })
		switch {
		case k < 0:
			return fmt.Errorf("%q is not a part of Cockpit that DAST knows", n)
		case v.Parts[k].Installed:
			continue
		case v.Parts[k].Why != "":
			return fmt.Errorf("%s: %s", n, v.Parts[k].Why)
		case !v.Parts[k].Offered:
			return fmt.Errorf("the repositories offer no package %s", n)
		}
		want = append(want, n)
	}
	if len(want) == 0 {
		return errors.New("everything is installed already")
	}
	i.Transaction = packages.NewChange(packages.ChangeParams{Action: packages.Install, Names: want, Missing: true})
	return i.Transaction.Validate(ctx, env)
}

func (i *install) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := i.Transaction.Plan(ctx, env)
	if err != nil || p.Nothing {
		return p, err
	}
	if i.first {
		p.Warnings = slices.DeleteFunc(p.Warnings, func(w string) bool { return w == packages.OpenCockpit })
		// The package starts to listen by itself, so the limit comes first.
		p.Files = append(p.Files, fileChange(env, Drop))
		p.Changes = append(p.Changes, operation.Change{Subject: "Cockpit", Action: "listen", Detail: fmt.Sprintf("on port %d, only for this computer itself", i.p.Port)})
		p.Warnings = append(p.Warnings, "Cockpit starts with the computer. "+noEverybody,
			"whoever may use sudo can change the whole computer with Cockpit. The password of the account is all it takes")
		p.State = operation.Fingerprint(p.State, i.drop.render())
	}
	if slices.Contains(i.p.Parts, "cockpit-machines") {
		p.Warnings = append(p.Warnings, "whoever belongs to the group libvirt controls this computer almost like root. The package of Ubuntu puts every administrator into it; DAST takes those out again who were not in it before. Cockpit asks for administrator rights instead")
	}
	return p, nil
}

func (i *install) Apply(ctx context.Context, env *operation.Env) error {
	if i.first {
		if err := writeDrop(env, i.drop); err != nil {
			return err
		}
		if _, err := systemctl(ctx, env, "daemon-reload"); err != nil {
			return err
		}
	}
	i.group, i.noted = virt.NoteMembers(env), true
	if err := i.Transaction.Apply(ctx, env); err != nil {
		return err
	}
	if err := i.group.TakeOut(ctx, env); err != nil {
		return err
	}
	if !i.first {
		return nil
	}
	_, err := systemctl(ctx, env, "enable", "--now", socket)
	return err
}

func (i *install) Verify(ctx context.Context, env *operation.Env) error {
	if err := i.Transaction.Verify(ctx, env); err != nil {
		return err
	}
	if l := i.group.Names(env); len(l) > 0 {
		return fmt.Errorf("the installation put %s into the group libvirt", strings.Join(l, ", "))
	}
	if !i.first {
		return nil
	}
	if err := sound(ctx, env, i.drop); err != nil {
		return fmt.Errorf("the packages are installed, but %w", err)
	}
	return nil
}

// Rollback removes the packages before the limit, never the other way round.
func (i *install) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	if i.first {
		_, _ = systemctl(ctx, env, "stop", socket, unit) // not there yet, perhaps
	}
	errs = append(errs, i.Transaction.Rollback(ctx, env, ref))
	if i.noted {
		errs = append(errs, i.group.TakeOut(ctx, env))
	}
	if ref != "" && errs[0] == nil {
		_, err := env.Backups.Restore(ref)
		tidy(env)
		_, err2 := systemctl(ctx, env, "daemon-reload")
		errs = append(errs, err, err2)
	}
	return errors.Join(errs...)
}

// --- settings

type set struct {
	p      Settings
	now    Settings
	old    *dropIn
	drop   dropIn
	wall   *firewall.Part
	conf   string // new content, "" if it stays
	access bool
	active bool
}

func (*set) ID() string             { return SetID }
func (*set) Level() operation.Level { return operation.Reversible }

func (s *set) Validate(ctx context.Context, env *operation.Env) error {
	if s.p.Idle < 0 || s.p.Idle > 1440 {
		return errors.New("the time is from 0 to 1440 minutes")
	}
	if len(s.p.Networks) > 10 {
		return errors.New("at most 10 networks")
	}
	for _, n := range s.p.Networks {
		if _, err := ParseNetwork(n); err != nil {
			return err
		}
	}
	return nil
}

func (s *set) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Change Cockpit"}
	v, err := Look(ctx, env)
	switch {
	case err != nil:
		return p, err
	case !v.Systemd:
		return p, errSystemd
	case !v.Installed:
		return p, errAbsent
	case v.Conflict != "":
		return p, errors.New(v.Conflict)
	}
	if s.old, err = managed(env); err != nil {
		return p, err
	}
	s.now, s.active = v.Settings, v.Active
	if err := free(env, s.p.Port, s.active && s.p.Port == s.now.Port); err != nil {
		return p, err
	}
	var links map[string]string
	if s.drop, links, err = compose(ctx, env, s.p); err != nil {
		return p, err
	}
	s.p.Networks = s.drop.networks() // in order, each one once
	if s.wall, err = wall(ctx, env, s.old, &s.drop, links); err != nil {
		return p, err
	}
	change := func(subject, action, f string, a ...any) {
		p.Changes = append(p.Changes, operation.Change{Subject: subject, Action: action, Detail: fmt.Sprintf(f, a...)})
	}
	if s.access = s.old == nil || s.old.render() != s.drop.render(); s.access {
		if s.p.Port != s.now.Port {
			change("Port", "set to "+strconv.Itoa(s.p.Port), "now %d", s.now.Port)
		}
		if w := s.p.words(); s.old == nil || w != s.now.words() {
			change("Who can connect", w, "now %s", map[bool]string{true: s.now.words(), false: v.Reach}[s.old != nil])
		}
		if len(p.Changes) == 0 {
			change("Addresses of Cockpit", "renew", "the addresses of this computer or the rules of the firewall have changed")
		}
		p.Files = append(p.Files, fileChange(env, Drop))
		for _, n := range s.drop.nets {
			if !Private(n) {
				p.Warnings = append(p.Warnings, fmt.Sprintf("%s is a public address. Its data cross the Internet, and other computers may stand behind it. A VPN or an SSH tunnel is safer", n))
			}
		}
		if len(s.drop.nets) > 0 {
			p.Warnings = append(p.Warnings, "everybody in these networks can try passwords. "+noEverybody,
				"if the address of this computer in such a network changes, choose the network here again")
			if !s.wall.Before.Active && !env.FS.Exists("/sys/fs/cgroup/cgroup.controllers") {
				p.Warnings = append(p.Warnings, "no firewall is switched on, and the kernel cannot limit the networks either. Then only the address decides who gets in, and a router could pass on more")
			}
		}
		if s.old == nil && len(s.p.Networks) == 0 && v.Open {
			p.Warnings = append(p.Warnings, "other computers can then no longer reach Cockpit. From there use an SSH tunnel")
		}
	}
	text := ""
	if env.FS.Exists(Conf) {
		b, err := env.FS.ReadFile(Conf)
		if err != nil {
			return p, err
		}
		text = string(b)
	}
	s.conf = text
	if s.p.Idle != s.now.Idle {
		s.conf = with(s.conf, "Session", "IdleTimeout", strconv.Itoa(s.p.Idle))
		change("Log out after a pause", minutes(s.p.Idle), "now %s", minutes(s.now.Idle))
	}
	if s.p.Plain != s.now.Plain {
		s.conf = with(s.conf, "WebService", "AllowUnencrypted", strconv.FormatBool(s.p.Plain))
		change("Connections without encryption", map[bool]string{true: "accept", false: "refuse"}[s.p.Plain], "now %s", map[bool]string{true: "accepted", false: "refused"}[s.now.Plain])
		if s.p.Plain {
			p.Warnings = append(p.Warnings, "without encryption everybody on the way can read the password. This is only for a reverse proxy on this computer")
		}
	}
	if s.conf == text {
		s.conf = ""
	} else {
		p.Files = append(p.Files, fileChange(env, Conf))
	}
	if p.Nothing = len(p.Changes) == 0; p.Nothing {
		return p, nil
	}
	s.wall.Into(env, &p)
	if s.wall.Before.Active && len(s.wall.Before.Foreign) > 0 && len(s.drop.nets) > 0 {
		p.Warnings = append(p.Warnings, "the kernel has firewall rules that DAST does not manage. Check whether they let Cockpit through")
	}
	if s.active {
		p.Commands = append(p.Commands, "systemctl daemon-reload", "systemctl restart "+socket)
		p.Warnings = append(p.Warnings, loggedOut)
	} else {
		p.Warnings = append(p.Warnings, "Cockpit is switched off. The change is tried when it is switched on")
	}
	p.Undo = "the old settings and rules of the firewall return"
	p.State = operation.Fingerprint(p.State, env.FS.ReadString(Drop), text, strings.Join(v.Listen, " "), strconv.FormatBool(v.Active))
	return p, nil
}

func minutes(n int) string {
	if n == 0 {
		return "never"
	}
	return fmt.Sprintf("%d minutes", n)
}

// restart makes a running socket use the files.
func (s *set) restart(ctx context.Context, env *operation.Env) error {
	if _, err := systemctl(ctx, env, "daemon-reload"); err != nil {
		return err
	}
	if !s.active {
		return nil
	}
	_, err := systemctl(ctx, env, "restart", socket)
	return err
}

func (s *set) Apply(ctx context.Context, env *operation.Env) error {
	if s.access {
		if err := writeDrop(env, s.drop); err != nil {
			return err
		}
	}
	if s.conf != "" {
		if err := env.FS.MkdirAll(path.Dir(Conf), 0o755); err != nil {
			return err
		}
		if err := env.FS.WriteAtomic(Conf, []byte(s.conf), fsx.Meta{Mode: 0o644}); err != nil {
			return err
		}
	}
	// The socket is limited before the firewall opens.
	if err := s.restart(ctx, env); err != nil {
		return err
	}
	return s.wall.Apply(ctx, env)
}

func (s *set) Verify(ctx context.Context, env *operation.Env) error {
	d, err := managed(env)
	if err != nil {
		return err
	}
	if d == nil {
		return errors.New("the file of DAST is missing")
	}
	now, err := settings(env, d)
	if err != nil {
		return err
	}
	if fmt.Sprint(now) != fmt.Sprint(s.p) {
		return errors.New("the files do not say what was wanted")
	}
	if err := s.wall.Verify(ctx, env); err != nil {
		return err
	}
	if !s.active {
		return nil
	}
	return sound(ctx, env, *d)
}

func (s *set) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	if _, err := env.Backups.Restore(ref); err != nil {
		return err
	}
	tidy(env)
	return errors.Join(firewall.Undo(ctx, env, ref), s.restart(ctx, env))
}

// VerifyUndo implements operation.UndoVerifier.
func (s *set) VerifyUndo(ctx context.Context, env *operation.Env) error {
	v, err := Look(ctx, env)
	if err == nil && v.Active != s.active {
		err = errors.New("the socket of Cockpit is not as before")
	}
	return err
}

// --- the service

// ServiceParams switches Cockpit on or off, now and for later starts.
type ServiceParams struct {
	On bool `json:"on"`
}

type service struct {
	p       ServiceParams
	active  bool
	enabled bool
	drop    *dropIn
}

func (*service) ID() string                                     { return ServiceID }
func (*service) Level() operation.Level                         { return operation.Reversible }
func (*service) Validate(context.Context, *operation.Env) error { return nil }

func (s *service) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Switch Cockpit on, now and with the computer"}
	v, err := Look(ctx, env)
	switch {
	case err != nil:
		return p, err
	case !v.Systemd:
		return p, errSystemd
	case !v.Installed:
		return p, errAbsent
	}
	s.active, s.enabled = v.Active, v.Startup == "enabled"
	if s.drop, err = managed(env); err != nil && s.p.On {
		return p, err
	}
	if s.p.On && s.drop == nil {
		return p, errors.New("Cockpit would listen for everybody who can reach this computer. Choose first who can connect")
	}
	p.Nothing = s.active == s.p.On && s.enabled == s.p.On
	p.Commands = s.commands()
	what := "switch on"
	if s.p.On {
		if !s.active {
			if err := free(env, s.drop.port, false); err != nil {
				return p, err
			}
		}
	} else {
		p.Summary, what = "Switch Cockpit off, now and with the computer", "switch off"
		p.Warnings = append(p.Warnings, loggedOut)
	}
	p.Changes = []operation.Change{{Subject: "Cockpit", Action: what}}
	p.Undo = "the service returns to its present state"
	p.State = operation.Fingerprint(fmt.Sprint(s.active, v.Startup), env.FS.ReadString(Drop))
	return p, nil
}

func (s *service) commands() []string {
	if s.p.On {
		return []string{"systemctl enable --now " + socket}
	}
	return []string{"systemctl disable --now " + socket, "systemctl stop " + unit}
}

func (s *service) Apply(ctx context.Context, env *operation.Env) error {
	for _, c := range s.commands() {
		if _, err := systemctl(ctx, env, strings.Fields(c)[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func (s *service) is(ctx context.Context, env *operation.Env, active, enabled bool) error {
	v, err := Look(ctx, env)
	if err == nil && (v.Active != active || (v.Startup == "enabled") != enabled) {
		err = fmt.Errorf("the socket of Cockpit is open: %v, at startup: %s", v.Active, v.Startup)
	}
	return err
}

func (s *service) Verify(ctx context.Context, env *operation.Env) error {
	if err := s.is(ctx, env, s.p.On, s.p.On); err != nil || !s.p.On {
		return err
	}
	return sound(ctx, env, *s.drop)
}

func (s *service) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	_, err1 := systemctl(ctx, env, map[bool]string{true: "enable", false: "disable"}[s.enabled], socket)
	_, err2 := systemctl(ctx, env, map[bool]string{true: "start", false: "stop"}[s.active], socket)
	return errors.Join(err1, err2)
}

// VerifyUndo implements operation.UndoVerifier.
func (s *service) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return s.is(ctx, env, s.active, s.enabled)
}

// --- removal

type remove struct {
	packages.Transaction
	old  *dropIn
	wall *firewall.Part
}

func (*remove) ID() string { return RemoveID }

func (r *remove) Validate(ctx context.Context, env *operation.Env) error {
	v, err := Look(ctx, env)
	if err != nil {
		return err
	}
	have, err := packages.APT{Run: env.Run, FS: env.FS}.Installed(ctx)
	if err != nil {
		return err
	}
	if v.Conflict != "" {
		return errors.New(v.Conflict)
	}
	var names []string
	all := append([]string{"cockpit"}, core...)
	for _, p := range parts {
		all = append(all, p.Package)
	}
	for _, n := range all {
		if have[n].Ready() {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errAbsent
	}
	r.Transaction = packages.NewChange(packages.ChangeParams{Action: packages.Remove, Names: names})
	return r.Transaction.Validate(ctx, env)
}

func (r *remove) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := r.Transaction.Plan(ctx, env)
	if err != nil {
		return p, err
	}
	if r.old, err = managed(env); err != nil {
		return p, err
	}
	if r.wall, err = wall(ctx, env, r.old, nil, nil); err != nil {
		return p, err
	}
	if r.old != nil {
		p.Files = append(p.Files, operation.FileChange{Path: Drop, Action: "delete"})
	}
	p.Warnings = append(p.Warnings, loggedOut, "the settings in "+path.Dir(Conf)+" stay. Programs that came with Cockpit, such as libvirt, stay as well; their machines go on")
	p.State = operation.Fingerprint(p.State, env.FS.ReadString(Drop))
	r.wall.Into(env, &p)
	return p, nil
}

func (r *remove) Apply(ctx context.Context, env *operation.Env) error {
	if err := r.Transaction.Apply(ctx, env); err != nil {
		return err
	}
	if r.old != nil {
		if err := env.FS.Remove(Drop); err != nil {
			return err
		}
		tidy(env)
	}
	if systemd(env) {
		if _, err := systemctl(ctx, env, "daemon-reload"); err != nil {
			return err
		}
	}
	return r.wall.Apply(ctx, env)
}

func (r *remove) Verify(ctx context.Context, env *operation.Env) error {
	if err := r.Transaction.Verify(ctx, env); err != nil {
		return err
	}
	return r.wall.Verify(ctx, env)
}

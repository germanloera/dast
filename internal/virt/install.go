package virt

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/services"
)

// InstallParams chooses what comes with libvirt and QEMU.
type InstallParams struct {
	UEFI    bool `json:"uefi,omitempty"`
	TPM     bool `json:"tpm,omitempty"`
	Systems bool `json:"systems,omitempty"`
	LVM     bool `json:"lvm,omitempty"`
}

// Lacks names the parts that are not installed.
func (v View) Lacks() InstallParams {
	return InstallParams{UEFI: len(v.Host.Firmware) == 0, TPM: !v.Host.TPM, Systems: v.Host.Systems == 0, LVM: !v.Host.LVM}
}

// Complete tells whether machines can be made.
func (v View) Complete() bool {
	return v.Daemon.Known() && v.Host.Emulator != "" && v.Has("qemu-utils") && v.Has("libvirt-clients")
}

// Has tells whether a package is installed.
func (v View) Has(name string) bool {
	return slices.ContainsFunc(v.Parts, func(p Part) bool { return p.Package == name })
}

// install adds packages. The package transaction does the work; this picks
// the names and checks that libvirt answers.
type install struct {
	packages.Transaction
	p     InstallParams
	first bool
	taken string
	group Newcomers
}

// members lists who is in a group.
func members(env *operation.Env, group string) []string {
	for _, l := range strings.Split(env.FS.ReadString("/etc/group"), "\n") {
		if f := strings.Split(l, ":"); len(f) > 3 && f[0] == group && f[3] != "" {
			return strings.Split(f[3], ",")
		}
	}
	return nil
}

// Newcomers finds out whom a package put into the group libvirt. The one of
// Ubuntu does so with everybody in the group sudo.
type Newcomers struct {
	before []string // who was in it
}

// NoteMembers is called before the installation.
func NoteMembers(env *operation.Env) Newcomers { return Newcomers{members(env, "libvirt")} }

// Names lists the administrators who are new in the group.
func (n Newcomers) Names(env *operation.Env) []string {
	admins := members(env, "sudo")
	return slices.DeleteFunc(slices.Clone(members(env, "libvirt")), func(u string) bool {
		return slices.Contains(n.before, u) || !slices.Contains(admins, u)
	})
}

// TakeOut removes them again.
func (n Newcomers) TakeOut(ctx context.Context, env *operation.Env) error {
	var errs []error
	for _, u := range n.Names(env) {
		_, err := env.Run.Run(ctx, execx.Cmd{Name: "gpasswd", Args: []string{"--delete", u, "libvirt"}})
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (i *install) Apply(ctx context.Context, env *operation.Env) error {
	i.group = NoteMembers(env)
	if err := i.Transaction.Apply(ctx, env); err != nil {
		return err
	}
	return i.group.TakeOut(ctx, env)
}

func (i *install) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	return errors.Join(i.Transaction.Rollback(ctx, env, ref), i.group.TakeOut(context.WithoutCancel(ctx), env))
}

func (*install) ID() string { return InstallID }

func (i *install) Validate(ctx context.Context, env *operation.Env) error {
	v, err := look(ctx, env, false)
	if err != nil {
		return err
	}
	i.first, i.taken = !v.Daemon.Known(), ""
	if v.Daemon.Known() && !v.Has("libvirt-daemon-system") && !v.Has("libvirt-daemon") {
		return errors.New("there is a libvirt that did not come from a package. DAST does not replace it")
	}
	names := map[string][]string{
		"x86_64":  {"qemu-system-x86", "ovmf"},
		"aarch64": {"qemu-system-arm", "qemu-efi-aarch64"},
	}[v.Host.Arch]
	if names == nil {
		return fmt.Errorf("DAST does not manage virtual machines on %q", clean(v.Host.Arch))
	}
	all := []string{names[0], "qemu-utils", "libvirt-daemon-system", "libvirt-clients", "dnsmasq-base"}
	if i.p.UEFI {
		all = append(all, names[1])
	}
	if i.p.TPM {
		all = append(all, "swtpm", "swtpm-tools")
	}
	if i.p.Systems {
		all = append(all, "osinfo-db")
	}
	const lvm = "libvirt-daemon-driver-storage-logical"
	if i.p.LVM {
		all = append(all, lvm)
	}
	pol, err := packages.APT{Run: env.Run, FS: env.FS}.Policies(ctx, all...)
	if err != nil {
		return err
	}
	var want []string
	for _, n := range all {
		switch {
		case v.Has(n):
		case pol[n].Candidate != "":
			want = append(want, n)
		case n != lvm: // older releases have it in libvirt itself
			return fmt.Errorf("the repositories offer no package %s", n)
		}
	}
	if len(want) == 0 {
		return errors.New("everything is installed already")
	}
	if i.first {
		used, err := docker.Used(ctx, env)
		if err != nil {
			i.taken = err.Error()
		} else if err := busy(used, netip.MustParsePrefix("192.168.122.0/24"), ""); err != nil {
			i.taken = err.Error()
		}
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
		p.Warnings = append(p.Warnings,
			"whoever belongs to the group libvirt controls this computer almost like root. DAST adds nobody to the groups libvirt and kvm",
			"the package of Ubuntu puts every administrator into the group libvirt. DAST takes those out again who were not in it before",
			"libvirt brings a network called default, which adds an address (192.168.122.1) and rules of the firewall to this computer while it runs")
		if h := lookHost(ctx, env); h.Trouble() != "" {
			p.Warnings = append(p.Warnings, clean(h.Trouble()+". Machines would be extremely slow"))
		}
	}
	if i.taken != "" {
		p.Warnings = append(p.Warnings, clean("the network default may not start: "+i.taken))
	}
	return p, nil
}

func (i *install) Verify(ctx context.Context, env *operation.Env) error {
	if err := i.Transaction.Verify(ctx, env); err != nil {
		return err
	}
	if _, err := wait(ctx, env); err != nil {
		return fmt.Errorf("the packages are installed, but %w", err)
	}
	if l := i.group.Names(env); len(l) > 0 {
		return fmt.Errorf("the installation put %s into the group libvirt", strings.Join(l, ", "))
	}
	return nil
}

// --- the service

// ServiceParams says what to do with libvirt.
type ServiceParams struct {
	Action string `json:"action"` // as in package services
}

// units lists the services and sockets that exist.
func (d Daemon) units(ctx context.Context, env *operation.Env) ([]services.Service, error) {
	m := services.New(env.Run, env.FS)
	if !env.FS.Exists("/run/systemd/system") {
		return m.Get(ctx, d.Units...)
	}
	var names []string
	for _, u := range d.Units {
		names = append(names, u+".service", u+".socket", u+"-ro.socket", u+"-admin.socket")
	}
	l, err := m.Get(ctx, names...)
	return slices.DeleteFunc(l, func(s services.Service) bool { return !s.Known() || s.Startup == "masked" }), err
}

func serve(ctx context.Context, env *operation.Env, t *task, p ServiceParams) error {
	v, err := look(ctx, env, false)
	if err != nil {
		return err
	}
	d := v.Daemon
	switch {
	case !d.Known():
		return errAbsent
	case d.Startup == "masked":
		return errors.New("libvirt is masked, which means an administrator blocked it on purpose")
	}
	l, err := d.units(ctx, env)
	if err != nil {
		return err
	}
	m := services.New(env.Run, env.FS)
	var all []string
	on, auto := false, false
	for _, s := range l {
		all = append(all, s.Name)
		on, auto = on || s.Running(), auto || s.Enabled()
		t.state(s.Name, s.Active, s.Startup)
	}
	var running, waiting []string
	for _, x := range v.Machines {
		if x.Active() {
			running = append(running, x.Name)
		}
		if x.Autostart {
			waiting = append(waiting, x.Name)
		}
	}
	t.plan.Commands = []string{m.Command(p.Action, all...)}
	t.plan.Undo = "every part returns to its present state"
	back := func(ctx context.Context) error {
		now, err := m.Get(ctx, all...)
		if err != nil {
			return err
		}
		var errs []error
		for i, s := range now {
			if i >= len(l) {
				break
			}
			if s.Running() != l[i].Running() {
				errs = append(errs, m.Do(ctx, map[bool]string{true: services.Start, false: services.Stop}[l[i].Running()], s.Name))
			}
			if s.Enabled() != l[i].Enabled() {
				errs = append(errs, m.Do(ctx, map[bool]string{true: services.Enable, false: services.Disable}[l[i].Enabled()], s.Name))
			}
		}
		return errors.Join(errs...)
	}
	do := func(ctx context.Context) error {
		if env.FS.Exists("/run/systemd/system") && (p.Action == services.Start || p.Action == services.Restart) {
			_ = m.Do(ctx, "reset-failed", all...)
		}
		return m.Do(ctx, p.Action, all...)
	}
	look := func(f func(services.Service) bool) func(context.Context) error {
		return func(ctx context.Context) error {
			now, err := m.Get(ctx, all...)
			for _, s := range now {
				if err == nil && !f(s) {
					err = fmt.Errorf("%s is %s and %s", s.Name, s.Active, s.Startup)
				}
			}
			return err
		}
	}
	// The service ends by itself while nobody asks, so only the sockets count.
	t.same = func(ctx context.Context) error {
		i := -1
		return look(func(s services.Service) bool {
			i++
			return s.Enabled() == l[i].Enabled() && (s.Running() == l[i].Running() || strings.HasSuffix(s.Name, ".service"))
		})(ctx)
	}
	answers := func(ctx context.Context) error { _, err := wait(ctx, env); return err }
	switch p.Action {
	case services.Start:
		t.plan.Summary, t.plan.Nothing = "Start libvirt", on
		t.change("libvirt", "start", "")
		if len(waiting) > 0 {
			t.warn("these machines start with it, unless it ran before since the start of the computer: %s", strings.Join(waiting, ", "))
		}
		t.verify = answers
	case services.Stop:
		t.plan.Summary, t.plan.Nothing = "Stop libvirt", !on
		t.change("libvirt", "stop", "")
		if len(running) > 0 {
			t.warn("these machines go on, but nobody can control them until libvirt starts again: %s", strings.Join(running, ", "))
		}
		t.verify = look(func(s services.Service) bool { return !s.Running() })
	case services.Restart:
		t.plan.Summary = "Restart libvirt"
		t.change("libvirt", "restart", "running machines go on")
		if !on {
			return errStopped
		}
		t.plan.Undo, t.plan.NoUndo = "", "work that libvirt does at the moment, such as a backup, is interrupted"
		t.verify = answers
	case services.Enable, services.Disable:
		b := p.Action == services.Enable
		t.plan.Nothing = auto == b
		t.plan.Summary = map[bool]string{true: "Start libvirt with the computer", false: "No longer start libvirt with the computer"}[b]
		t.change("libvirt", p.Action, "now %s", d.Startup)
		if !b && len(waiting) > 0 {
			t.warn("these machines then no longer start with the computer: %s", strings.Join(waiting, ", "))
		}
		t.verify = look(func(s services.Service) bool {
			return s.Startup == "static" || s.Startup == "indirect" || s.Enabled() == b
		})
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	t.step(p.Action+" libvirt", do, back)
	return nil
}

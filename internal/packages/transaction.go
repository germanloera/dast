package packages

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// ChangeID is the operation that runs package transactions.
const ChangeID = "packages.change"

// Actions of ChangeParams.
const (
	Install     = "install"
	Remove      = "remove"
	Purge       = "purge"
	UpgradeOnly = "upgrade-packages"
	Upgrade     = "upgrade"
	FullUpgrade = "full-upgrade"
	Autoremove  = "autoremove"
	Repair      = "repair"
)

// ChangeParams describes a transaction.
type ChangeParams struct {
	Action     string   `json:"action"`
	Names      []string `json:"names,omitempty"`
	Recommends bool     `json:"recommends,omitempty"`
	// Missing limits Install to names that are not installed yet. The others
	// are not upgraded in passing.
	Missing bool `json:"missing,omitempty"`
	// Unused makes Remove and Purge also take packages that nothing needs any
	// more. Keep lists the ones to leave even then.
	Unused bool `json:"unused,omitempty"`
	// Recommended counts packages as unused that are only recommended.
	Recommended bool     `json:"recommended,omitempty"`
	Keep        []string `json:"keep,omitempty"`
}

// args returns the apt-get arguments.
func (p ChangeParams) args() []string {
	rec := "--no-install-recommends"
	if p.Recommends {
		rec = "--install-recommends"
	}
	switch p.Action {
	case Install:
		if p.Missing {
			rec += " --no-upgrade"
		}
		return append(append(strings.Fields(rec), "install", "--"), p.Names...)
	case UpgradeOnly:
		return append([]string{rec, "--only-upgrade", "install", "--"}, p.Names...)
	case Remove, Purge:
		if !p.Unused {
			return append([]string{p.Action, "--"}, p.Names...)
		}
		var a []string
		if p.Recommended {
			a = append(a, "-o", "APT::AutoRemove::RecommendsImportant=false", "-o", "APT::AutoRemove::SuggestsImportant=false")
		}
		for _, n := range p.Keep {
			a = append(a, "-o", "APT::NeverAutoRemove::=^"+regexp.QuoteMeta(n)+"$")
		}
		return append(append(a, "--auto-remove", p.Action, "--"), p.Names...)
	case Upgrade:
		return []string{rec, "--with-new-pkgs", "upgrade"}
	case FullUpgrade:
		return []string{rec, "dist-upgrade"}
	case Autoremove:
		return []string{"autoremove"}
	case Repair:
		return []string{"--fix-broken", "install"}
	}
	return nil
}

// shown returns the arguments without the list of packages to keep.
func (p ChangeParams) shown() []string {
	p.Keep = nil
	return p.args()
}

func (p ChangeParams) named() bool {
	return slices.Contains([]string{Install, Remove, Purge, UpgradeOnly}, p.Action)
}

// vital packages keep the machine reachable or able to start. Removing one
// needs a typed confirmation even though dpkg would allow it.
var vital = []string{"openssh-server", "sudo", "sudo-rs", "network-manager", "netplan.io", "ifupdown", "systemd-resolved", "isc-dhcp-client",
	"dhcpcd-base", "systemd", "sysvinit-core", "dbus", "dbus-daemon", "dbus-broker", "initramfs-tools", "dracut", "apt", "passwd", "login", "cryptsetup", "lvm2", "mdadm"}

// Vital reports whether a package keeps the machine reachable or able to start.
func Vital(i Installed) bool {
	n, _, _ := strings.Cut(i.Name, ":")
	return slices.Contains(vital, n) || i.Priority == "required" || i.Priority == "important" ||
		strings.HasPrefix(n, "linux-image") || strings.HasPrefix(n, "grub-") || strings.HasPrefix(n, "shim-signed")
}

type change struct {
	p      ChangeParams
	level  operation.Level
	before map[string]Installed
	steps  []Step
}

// Transaction is a package change that other operations can build on.
type Transaction interface {
	operation.Operation
	operation.UndoVerifier
	operation.Reporter
	// Steps returns what will happen to each package. It is set by Plan.
	Steps() []Step
}

// NewChange returns the operation for p.
func NewChange(p ChangeParams) Transaction { return &change{p: p, level: operation.Reversible} }

func (*change) ID() string               { return ChangeID }
func (c *change) Steps() []Step          { return c.steps }
func (c *change) Level() operation.Level { return c.level }

func (c *change) Validate(ctx context.Context, env *operation.Env) error {
	if c.p.args() == nil {
		return fmt.Errorf("unknown action %q", c.p.Action)
	}
	if c.p.named() != (len(c.p.Names) > 0) || len(c.p.Names) > 500 {
		return errors.New("wrong number of package names")
	}
	if !c.p.named() {
		return nil
	}
	for _, n := range c.p.Keep {
		if err := ValidName(n); err != nil {
			return err
		}
	}
	a := APT{env.Run, env.FS}
	pol, err := a.Policies(ctx, c.p.Names...)
	if err != nil {
		return err
	}
	for _, n := range c.p.Names {
		p, ok := pol[n]
		if !ok || (c.p.Action == Install || c.p.Action == UpgradeOnly) && p.Candidate == "" {
			return fmt.Errorf("package %s is not available from the configured repositories", n)
		}
	}
	return nil
}

// OpenCockpit warns about the package cockpit-ws.
const OpenCockpit = "Cockpit listens for everybody who can reach this computer as soon as it is installed. Install it under Cockpit in the main menu instead: there it is limited first"

func (c *change) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	var p operation.Plan
	a := APT{env.Run, env.FS}
	var err error
	if c.before, err = a.Installed(ctx); err != nil {
		return p, err
	}
	if c.steps, err = a.Simulate(ctx, c.p.args()...); err != nil {
		return p, err
	}
	var broken []string
	for _, n := range sortedNames(c.before) {
		if c.before[n].Broken() {
			broken = append(broken, n)
		}
	}
	if len(broken) > 0 && c.p.Action != Repair {
		return p, fmt.Errorf("an earlier installation was interrupted (%s); run \"Repair\" first", strings.Join(broken, ", "))
	}

	count := map[string]int{}
	var vitals, state, kept []string
	for _, s := range c.steps {
		count[s.Action]++
		ch := operation.Change{Subject: s.Name, Action: s.Action, Detail: s.New}
		if s.Action == "upgrade" {
			ch.Detail = s.Old + " -> " + s.New
		} else if s.Action == "remove" || s.Action == "purge" {
			ch.Detail = s.Old
			i := c.before[s.Name]
			if i.Essential {
				return p, fmt.Errorf("this would remove %s, which the system cannot work without", s.Name)
			}
			// Cleaning up old kernels is the normal job of autoremove.
			if Vital(i) && c.p.Action != Autoremove {
				vitals = append(vitals, s.Name)
			}
		}
		if s.Security() {
			ch.Detail += " (security)"
		}
		if s.Action == "install" && s.Name == "cockpit-ws" && !env.FS.Exists("/etc/systemd/system/cockpit.socket.d/90-dast.conf") {
			p.Warnings = append(p.Warnings, OpenCockpit)
		}
		p.Changes = append(p.Changes, ch)
		state = append(state, s.Action, s.Name, s.Old, s.New)
	}
	for _, n := range broken {
		p.Changes = append(p.Changes, operation.Change{Subject: n, Action: "finish installation"})
		state = append(state, "configure", n)
	}
	if c.p.Action == Install {
		for _, n := range c.p.Names {
			if !slices.ContainsFunc(c.steps, func(s Step) bool { return s.Name == n }) {
				kept = append(kept, n)
			}
		}
	}
	p.State = operation.Fingerprint(state...)
	if len(p.Changes) == 0 {
		p.Nothing = true
		return p, nil
	}
	var sum []string
	for _, x := range []string{"install", "upgrade", "remove", "purge"} {
		if count[x] > 0 {
			sum = append(sum, fmt.Sprintf("%s %d", x, count[x]))
		}
	}
	if len(broken) > 0 {
		sum = append(sum, fmt.Sprintf("finish %d", len(broken)))
	}
	p.Summary = "Packages: " + strings.Join(sum, ", ")
	if n := a.downloadSize(ctx, c.p.args()...); n > 0 {
		p.Summary += "; download " + ui.Bytes(n)
	}
	p.Commands = []string{"apt-get " + strings.Join(c.p.shown(), " ")}
	if len(kept) > 0 {
		p.Warnings = append(p.Warnings, "already installed: "+strings.Join(kept, ", "))
	}
	if n := count["remove"] + count["purge"]; n > 0 && slices.Contains([]string{Install, UpgradeOnly, FullUpgrade, Repair}, c.p.Action) {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%d installed packages are removed to make this possible", n))
	}

	gone := count["remove"] + count["purge"]
	switch {
	case count["upgrade"] > 0:
		p.NoUndo = "repositories usually no longer offer the old versions"
	case gone > 0:
		p.NoUndo = "removed packages have to be installed again"
	case c.p.Action == Repair:
		p.NoUndo = "the state before was incomplete"
	default:
		p.Undo = "the newly installed packages are removed again; their configuration and data files stay"
	}
	if count["purge"] > 0 || len(vitals) > 0 {
		c.level = operation.Destructive
		p.Phrase = fmt.Sprintf("REMOVE %d PACKAGES", gone)
		if gone == 1 {
			p.Phrase = "REMOVE 1 PACKAGE"
		}
	}
	if count["purge"] > 0 {
		p.Warnings = append(p.Warnings, "purging also deletes the system-wide configuration and may delete data of these packages")
	}
	if len(vitals) > 0 {
		p.Warnings = append(p.Warnings, "IMPORTANT for starting or reaching this computer: "+strings.Join(vitals, ", "))
	}
	return p, nil
}

// transaction runs apt-get or dpkg without questions. Configuration files the
// administrator changed are kept.
func transaction(ctx context.Context, env *operation.Env, name string, args ...string) error {
	if name == "apt-get" {
		args = append([]string{"-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
			"-o", "APT::Get::AllowUnauthenticated=false", "-o", "APT::Get::allow-remove-essential=false", "-o", "APT::Get::allow-downgrades=false",
			"-o", "APT::Get::allow-change-held-packages=false", "-o", "DPkg::Lock::Timeout=30"}, args...)
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Transaction: true, Progress: env.Progress,
		Env: []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none"}})
	return aptError(err)
}

func (c *change) Apply(ctx context.Context, env *operation.Env) error {
	if c.p.Action == Repair {
		if err := transaction(ctx, env, "dpkg", "--force-confdef", "--force-confold", "--configure", "-a"); err != nil {
			// Missing dependencies make this fail; the next step adds them.
			env.Log.Warn("dpkg --configure failed, continuing with apt-get", "error", err)
		}
	}
	return transaction(ctx, env, "apt-get", c.p.args()...)
}

// missing returns the steps that are not reflected in the dpkg database.
func (c *change) missing(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	now, err := APT{env.Run, env.FS}.Installed(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range c.steps {
		i, known := now[s.Name]
		ok := false
		switch s.Action {
		case "remove":
			ok = !known || i.State == "c" || i.State == "n"
		case "purge":
			ok = !known || i.State == "n"
		default:
			ok = i.Ready() && i.Version == s.New
		}
		if ok {
			done = append(done, s.Action+" "+s.Name)
		} else {
			missing = append(missing, s.Action+" "+s.Name)
		}
	}
	for _, n := range sortedNames(now) {
		if now[n].Broken() && !slices.ContainsFunc(c.steps, func(s Step) bool { return s.Name == n }) {
			missing = append(missing, "finish installation of "+n)
		}
	}
	return done, missing, nil
}

func (c *change) Verify(ctx context.Context, env *operation.Env) error {
	_, missing, err := c.missing(ctx, env)
	if err == nil && len(missing) > 0 {
		err = fmt.Errorf("not completed: %s", strings.Join(missing[:min(len(missing), 5)], ", "))
	}
	return err
}

// Report implements operation.Reporter.
func (c *change) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	return c.missing(ctx, env)
}

// added lists packages of this transaction that were not there before.
func (c *change) added(ctx context.Context, env *operation.Env) ([]string, error) {
	now, err := APT{env.Run, env.FS}.Installed(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range c.steps {
		old, was := c.before[s.Name]
		if i, is := now[s.Name]; s.Action == "install" && is && i.State != "n" && i.State != "c" && (!was || old.State != i.State) {
			out = append(out, s.Name)
		}
	}
	return out, nil
}

// Rollback removes what a failed installation added.
func (c *change) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	names, err := c.added(ctx, env)
	if err != nil || len(names) == 0 {
		return err
	}
	// dpkg is used because APT refuses to work while packages are broken. The
	// list is exactly what was added, so nothing else can be affected; dpkg
	// fails if another package needs one of them. Never purge here: purging
	// docker.io or a database also deletes data that was there before.
	return transaction(ctx, env, "dpkg", append([]string{"--remove", "--"}, names...)...)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *change) VerifyUndo(ctx context.Context, env *operation.Env) error {
	names, err := c.added(ctx, env)
	if err == nil && len(names) > 0 {
		err = fmt.Errorf("still installed: %s", strings.Join(names, ", "))
	}
	return err
}

// --- refresh

// RefreshID is the operation that downloads the package lists.
const RefreshID = "packages.refresh"

type refresh struct{}

func (refresh) ID() string                                     { return RefreshID }
func (refresh) Level() operation.Level                         { return operation.Reversible }
func (refresh) Validate(context.Context, *operation.Env) error { return nil }
func (refresh) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Download the current package lists from all enabled repositories",
		Commands: []string{"apt-get update"}, NoUndo: "the old lists are replaced; installed software is not affected"}, nil
}
func (refresh) Apply(ctx context.Context, env *operation.Env) error {
	return transaction(ctx, env, "apt-get", "--error-on=any", "update")
}
func (refresh) Verify(ctx context.Context, env *operation.Env) error {
	_, err := APT{env.Run, env.FS}.out(ctx, "apt-cache", "stats")
	return err
}
func (refresh) Rollback(context.Context, *operation.Env, string) error { return nil }

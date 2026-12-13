package desktop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Operation IDs.
const (
	InstallID = "desktop.install"
	RemoveID  = "desktop.remove"
	ManagerID = "desktop.manager"
	StartID   = "desktop.start"
	DefaultID = "desktop.default"
	OnceID    = "desktop.once"
	PartsID   = "desktop.parts"
)

// How the computer starts.
const (
	Graphical = "graphical"
	Text      = "text"
)

// InstallParams describes an installation. At least one of ID and Manager is
// set. Components are packages in addition to the required ones.
type InstallParams struct {
	ID         string   `json:"id,omitempty"`
	Components []string `json:"components,omitempty"`
	// Manager is a login manager to install. It becomes the default only if
	// there is none.
	Manager string `json:"manager,omitempty"`
	// Start is Graphical, Text or "" to leave it as it is.
	Start string `json:"start,omitempty"`
}

type install struct {
	packages.Transaction
	p       InstallParams
	view    View
	names   []string
	desktop string // name for people
	key     string
	other   string // key for the packages of the login manager
	first   bool   // the login manager becomes the default
	routes  bool
	nothing bool   // no package is missing
	preset  string // login manager that gets the desktop as default session
	state   []byte // of SDDM
	rec     record
}

func newInstall(p InstallParams) operation.Operation {
	return &install{Transaction: packages.NewChange(packages.ChangeParams{}), p: p}
}

func (*install) ID() string { return InstallID }

func (o *install) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.p.ID == "" && o.p.Manager == "" {
		return errors.New("choose a desktop or a login manager")
	}
	if o.p.Start != "" && o.p.Start != Graphical && o.p.Start != Text {
		return fmt.Errorf("unknown way to start %q", o.p.Start)
	}
	if o.view, err = Read(ctx, env.Run, env.FS); err != nil {
		return err
	}
	if o.rec, err = readRecord(env.FS); err != nil {
		return err
	}
	o.names = nil
	add := func(l []Choice) error {
		if m := missing(l); len(m) > 0 {
			return fmt.Errorf("not available from the configured repositories: %s", strings.Join(m, ", "))
		}
		for _, c := range l {
			if c.Level == Required {
				o.names = append(o.names, c.Package)
			}
		}
		return nil
	}
	if o.p.ID != "" {
		s, err := o.view.Get(o.p.ID)
		if err != nil {
			return err
		}
		if err := add(s.Choices); err != nil {
			return err
		}
		for _, n := range o.p.Components {
			if !slices.ContainsFunc(s.Choices, func(c Choice) bool { return c.Package == n }) {
				return fmt.Errorf("%s is not a part of %s that is available here", n, s.Name)
			}
			o.names = append(o.names, n)
		}
		o.desktop, o.key = s.Name, s.ID
	} else if len(o.p.Components) > 0 {
		return errors.New("components belong to a desktop")
	}
	_, has := o.view.Default()
	if o.p.Manager != "" {
		m, err := o.view.Manager(o.p.Manager)
		if err != nil {
			return err
		}
		if err := add(m.Choices); err != nil {
			return err
		}
		o.other = managerKey(m.Name)
		if o.first = !has; o.first && o.p.Start == "" {
			return errors.New("choose whether the login screen starts with the computer")
		}
	} else if o.p.Start == Graphical && !has {
		return errors.New("starting with a login screen needs a login manager")
	}
	slices.Sort(o.names)
	o.names = slices.Compact(o.names)
	o.Transaction = packages.NewChange(packages.ChangeParams{Action: packages.Install, Names: o.names, Missing: true})
	return o.Transaction.Validate(ctx, env)
}

// newcomers returns the packages of the transaction that were not there.
func (o *install) newcomers() []string {
	var out []string
	for _, s := range o.Steps() {
		if s.Action == "install" {
			out = append(out, s.Name)
		}
	}
	return out
}

func (o *install) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := o.Transaction.Plan(ctx, env)
	if err != nil {
		return p, err
	}
	o.nothing = p.Nothing
	graphical, err := starts(ctx, env)
	if err != nil {
		return p, err
	}
	what := []string{}
	if o.desktop != "" {
		what = append(what, o.desktop)
	}
	if o.p.Manager != "" {
		m, _ := managerByName(o.p.Manager)
		what = append(what, "the login manager "+m.Label)
	}
	for _, s := range o.Steps() {
		if s.Action == "remove" || s.Action == "purge" {
			// A package of one desktop must not push out another desktop.
			if n := o.usedBy(s.Name); len(n) > 0 {
				return p, fmt.Errorf("this would remove %s, which %s needs", s.Name, strings.Join(n, " and "))
			}
		}
	}
	added := o.newcomers()
	managerComes := slices.ContainsFunc(added, func(n string) bool { _, ok := managerByName(n); return ok })
	if _, has := o.view.Default(); managerComes && !has && o.p.Manager == "" {
		return p, errors.New("this selection brings a login manager with it; choose one in addition, so that it is clear how the computer starts")
	}
	if managerComes || o.first {
		p.Files = append(p.Files, managerFiles(env, "check")...)
	}
	change := o.p.Start != "" && (o.p.Start == Graphical) != graphical
	if change {
		p.Files = append(p.Files, startFiles(env)...)
	}
	if o.nothing && !change {
		return p, nil
	}
	p.Nothing = false
	if o.preset = o.chooses(); o.preset != "" {
		o.state = readState(env)
		p.Files = append(p.Files, defaultFiles(env, o.preset)...)
		p.Changes = append(p.Changes, operation.Change{Subject: "default session", Action: "choose", Detail: o.desktop + ", the only desktop"})
	}
	if len(added) > 0 {
		p.Artifacts = append(p.Artifacts, RecordPath+" (list of the added packages)")
	}
	sum := "Install " + strings.Join(what, " and ") + ". " + p.Summary
	if o.nothing {
		sum = "All packages are installed"
	}
	var kib int
	if !o.nothing {
		if kib, err = o.size(ctx, env, added); err != nil {
			return p, err
		}
		if kib > 0 {
			sum += fmt.Sprintf("; needs about %d MiB on disk", kib/1024)
		}
	}
	p.Summary = sum
	switch {
	case o.p.Start == Text:
		p.Changes = append(p.Changes, operation.Change{Subject: "start of the computer", Action: "text console", Detail: "a desktop is started by hand"})
	case o.p.Start == Graphical:
		p.Changes = append(p.Changes, operation.Change{Subject: "start of the computer", Action: "login screen", Detail: "from the next start on"})
	}
	if dm, ok := o.view.Default(); ok && managerComes {
		p.Changes = append(p.Changes, operation.Change{Subject: "default login manager", Action: "keep", Detail: dm.Label})
	}
	if slices.Contains(added, "network-manager") {
		p.Warnings = append(p.Warnings, "this brings NetworkManager, which can take over network connections that another program manages now. DAST checks afterwards that the connection still works")
	}
	p.State = operation.Fingerprint(p.State, fmt.Sprint(graphical), env.FS.ReadString(defaultFile))
	if p.NoUndo == "" {
		p.Undo = "the newly installed packages are removed again and the settings return from the backup"
	}
	return p, nil
}

// chooses returns the login manager that gets the new desktop as its default
// session: only if no session can be started now. Without that, LightDM would
// start a generic X session, in which Budgie, for example, does not work.
func (o *install) chooses() string {
	name := o.p.Manager
	if dm, ok := o.view.Default(); ok {
		name = dm.Name
	}
	m, _ := managerByName(name)
	if o.nothing || o.p.ID == "" || !m.Sessions {
		return ""
	}
	for _, x := range o.view.Sessions {
		if x.Usable && x.ID != aliasSession {
			return ""
		}
	}
	return name
}

// size adds up what the packages say they need.
func (o *install) size(ctx context.Context, env *operation.Env, names []string) (int, error) {
	return packages.APT{Run: env.Run, FS: env.FS}.InstalledSize(ctx, names...)
}

// usedBy names the installed desktops and login managers that list a package,
// except those with the given keys.
func (o *install) usedBy(pkg string, except ...string) []string {
	return usedBy(o.view, pkg, except...)
}

func usedBy(v View, pkg string, except ...string) []string {
	var out []string
	uses := func(l []Choice) bool {
		return slices.ContainsFunc(l, func(c Choice) bool { return c.Installed && c.Package == pkg && c.Level != Optional })
	}
	for _, s := range v.All {
		if !slices.Contains(except, s.ID) && s.State == Installed && uses(s.Choices) {
			out = append(out, s.Name)
		}
	}
	for _, m := range v.Managers {
		if !slices.Contains(except, managerKey(m.Name)) && m.Installed && uses(m.Choices) {
			out = append(out, m.Label)
		}
	}
	return out
}

func (o *install) Apply(ctx context.Context, env *operation.Env) error {
	o.routes = routed(env.FS)
	old, had := o.view.Default()
	if !o.nothing {
		// Recorded first: the list must exist even if the installation breaks.
		rec, err := readRecord(env.FS)
		if err != nil {
			return err
		}
		o.distribute(rec)
		if err := rec.write(env.FS); err != nil {
			return err
		}
		if err := o.Transaction.Apply(ctx, env); err != nil {
			return err
		}
	}
	// Packages decide by themselves which login manager is the default; set
	// it again, so that it is certain.
	name := o.p.Manager
	if had {
		name = old.Name
	}
	if name != "" && slices.ContainsFunc(o.newcomers(), func(n string) bool { _, ok := managerByName(n); return ok }) || o.first {
		if err := setManager(ctx, env, name); err != nil {
			return err
		}
	}
	if o.preset != "" {
		v, err := Read(ctx, env.Run, env.FS)
		if err != nil {
			return err
		}
		s, _ := v.Get(o.p.ID)
		x, ok := s.first()
		if !ok {
			return fmt.Errorf("%s has no session that can be started: %s", s.Name, strings.Join(s.Problems, "; "))
		}
		if err := setDefault(ctx, env, o.preset, x.ID, x.Type); err != nil {
			return err
		}
	}
	if o.p.Start != "" {
		return setStart(ctx, env, o.p.Start == Graphical)
	}
	return nil
}

// distribute notes every added package under the desktop, and those of the
// login manager under that one.
func (o *install) distribute(r record) {
	var of []string
	if m, err := o.view.Manager(o.p.Manager); err == nil {
		for _, c := range m.Choices {
			of = append(of, c.Package)
		}
	}
	for _, n := range o.newcomers() {
		if o.key == "" || o.other != "" && slices.Contains(of, n) {
			r.add(o.other, n)
		}
		if o.key != "" && !slices.ContainsFunc(managers, func(m Manager) bool { return m.Name == n }) {
			r.add(o.key, n)
		}
	}
}

func (o *install) Verify(ctx context.Context, env *operation.Env) error {
	if !o.nothing {
		if err := o.Transaction.Verify(ctx, env); err != nil {
			return err
		}
	}
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	if o.p.ID != "" {
		if s, err := v.Get(o.p.ID); err != nil || s.State != Installed {
			return errors.Join(err, fmt.Errorf("the packages are installed, but %s is not complete: %s", s.Name, strings.Join(s.Problems, "; ")))
		}
	}
	if o.p.Manager != "" {
		if m, err := v.Manager(o.p.Manager); err != nil || !m.Installed {
			return errors.Join(err, fmt.Errorf("%s is not installed", m.Label))
		}
	}
	for _, s := range o.view.All {
		if now, err := v.Get(s.ID); s.State == Installed && (err != nil || now.State != Installed) {
			return errors.Join(err, fmt.Errorf("%s is no longer complete: %s", s.Name, strings.Join(now.Problems, "; ")))
		}
	}
	want := o.p.Manager
	if dm, ok := o.view.Default(); ok {
		want = dm.Name
	}
	if want != "" {
		if err := checkManager(ctx, env, want); err != nil {
			return err
		}
	}
	if o.p.Start != "" {
		if g, err := starts(ctx, env); err != nil || g != (o.p.Start == Graphical) {
			return errors.Join(err, errors.New("the way the computer starts did not change"))
		}
	}
	return o.checkRoute(env)
}

func (o *install) checkRoute(env *operation.Env) error {
	for i := 0; o.routes && !routed(env.FS); i++ {
		if i == routeTries {
			return errors.New("the network connection was lost")
		}
		time.Sleep(time.Second)
	}
	return nil
}

var routeTries = 30

// routed reports whether the computer has a default route.
func routed(f fsx.FS) bool {
	for _, l := range strings.Split(f.ReadString("/proc/net/route"), "\n") {
		if x := strings.Fields(l); len(x) > 7 && x[1] == "00000000" && x[7] == "00000000" {
			return true
		}
	}
	for _, l := range strings.Split(f.ReadString("/proc/net/ipv6_route"), "\n") {
		if x := strings.Fields(l); len(x) > 9 && x[0] == strings.Repeat("0", 32) && x[1] == "00" && x[9] != "lo" {
			return true
		}
	}
	return false
}

func (o *install) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	if !o.nothing {
		errs = append(errs, o.Transaction.Rollback(ctx, env, ""))
	}
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err, restoreManager(ctx, env))
	}
	if o.preset == "sddm" && !bytes.Equal(o.state, readState(env)) {
		if o.state != nil {
			errs = append(errs, writeState(ctx, env, o.state))
		} else {
			errs = append(errs, env.FS.Remove(sddmState))
		}
	}
	errs = append(errs, o.rec.write(env.FS))
	if o.p.Start != "" && !env.FS.Exists("/run/systemd/system") {
		if _, ok := o.view.Default(); ok {
			errs = append(errs, setStart(ctx, env, o.view.Graphical))
		}
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (o *install) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if o.nothing {
		return nil
	}
	return o.Transaction.VerifyUndo(ctx, env)
}

// Report implements operation.Reporter.
func (o *install) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	if o.nothing {
		return nil, nil, nil
	}
	return o.Transaction.Report(ctx, env)
}

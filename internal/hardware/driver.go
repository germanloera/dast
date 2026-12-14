package hardware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/users"
)

// What the check after the next start needs. The units go away when the driver
// works; the record stays, because the way back needs it.
const (
	RecordPath   = "/var/lib/dast/driver.json"
	checkProgram = "/usr/local/lib/dast/dast-driver"
	unitDir      = "/etc/systemd/system/"
	checkUnit    = unitDir + "dast-driver.service"
	checkWants   = unitDir + "multi-user.target.wants/dast-driver.service"
	screenUnit   = unitDir + "dast-screen.service"
	screenWants  = unitDir + "graphical.target.wants/dast-screen.service"
	issueFile    = "/etc/issue.d/dast-driver.issue"
	motdFile     = "/etc/motd.d/dast-driver"
	targetFile   = unitDir + "default.target"
	textTarget   = "multi-user.target"
	screenTarget = "graphical.target"
	// CheckArg and ScreenArg start the two parts of the check.
	CheckArg  = "__driver"
	ScreenArg = "__screen"
)

const checkText = `# Written by DAST with a graphics driver and removed when that works.
[Unit]
Description=DAST: check that the graphics driver works
ConditionPathExists=` + checkProgram + `
RequiresMountsFor=/var/lib /usr/local/lib
After=systemd-modules-load.service
Before=display-manager.service
IgnoreOnIsolate=yes

[Service]
Type=oneshot
ExecStart=` + checkProgram + ` ` + CheckArg + `
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
`

const screenText = `# Written by DAST with a graphics driver and removed when that works.
[Unit]
Description=DAST: check that the login screen appears
ConditionPathExists=` + checkProgram + `
After=display-manager.service dast-driver.service
IgnoreOnIsolate=yes

[Service]
Type=exec
ExecStart=` + checkProgram + ` ` + ScreenArg + `

[Install]
WantedBy=graphical.target
`

// States of a Record.
const (
	Waiting = "waiting" // for the next start
	Works   = "works"
	Failed  = "failed"
)

// Record is what DAST knows about a driver it installed.
type Record struct {
	Driver   string   `json:"driver"`
	Slots    []string `json:"slots"`
	Packages []string `json:"packages,omitempty"` // that came with it
	Target   string   `json:"target"`             // how the computer started before
	Before   string   `json:"before,omitempty"`   // driver of the card until then
	State    string   `json:"state"`
	Why      string   `json:"why,omitempty"`
	Tries    int      `json:"tries,omitempty"`
}

func readRecord(f fsx.FS) (r Record, ok bool, err error) {
	b, err := f.ReadFile(RecordPath)
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err == nil {
		if err = json.Unmarshal(b, &r); err != nil {
			err = fmt.Errorf("%s: %w", RecordPath, err)
		}
	}
	return r, err == nil, err
}

func (r Record) write(f fsx.FS) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := f.MkdirAll(path.Dir(RecordPath), 0o700); err != nil {
		return err
	}
	return f.WriteAtomic(RecordPath, append(b, '\n'), fsx.Meta{Mode: 0o600})
}

// touched describes a file that is written or replaced.
func touched(f fsx.FS, p, action string) operation.FileChange {
	if _, err := f.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		action = "create"
	}
	return operation.FileChange{Path: p, Action: action}
}

// arm writes everything for the check after the next start.
func arm(env *operation.Env, r Record) error {
	if env.Self == nil {
		return errors.New("DAST cannot read its own program")
	}
	self, err := env.Self()
	if err != nil {
		return err
	}
	for _, d := range []string{path.Dir(checkProgram), path.Dir(checkWants), path.Dir(screenWants)} {
		if err := env.FS.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return errors.Join(
		env.FS.WriteAtomic(checkProgram, self, fsx.Meta{Mode: 0o755}),
		env.FS.WriteAtomic(checkUnit, []byte(checkText), fsx.Meta{Mode: 0o644}),
		env.FS.WriteAtomic(screenUnit, []byte(screenText), fsx.Meta{Mode: 0o644}),
		env.FS.WriteSymlink(checkWants, checkUnit, 0, 0),
		env.FS.WriteSymlink(screenWants, screenUnit, 0, 0),
		r.write(env.FS))
}

// disarm removes the check and its messages, but not the record.
func disarm(f fsx.FS) error {
	var errs []error
	for _, p := range []string{checkWants, screenWants, checkUnit, screenUnit, checkProgram, issueFile, motdFile} {
		if err := f.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// checkFiles lists what arm and disarm change.
func checkFiles(f fsx.FS, action string) (out []operation.FileChange) {
	for _, p := range []string{RecordPath, checkProgram, checkUnit, screenUnit, checkWants, screenWants} {
		if x := touched(f, p, action); action != "remove" || x.Action == action {
			out = append(out, x)
		}
	}
	for _, p := range []string{issueFile, motdFile} {
		if x := touched(f, p, "remove"); x.Action == "remove" {
			out = append(out, x)
		}
	}
	return
}

func defaultTarget(ctx context.Context, run execx.Runner) (string, error) {
	r, err := run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"get-default"}})
	return strings.TrimSpace(r.Stdout), err
}

func setTarget(ctx context.Context, run execx.Runner, t string) error {
	_, err := run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"set-default", t}, Timeout: time.Minute})
	return err
}

// textConsole checks that somebody could repair the computer at a text
// console if the screen stays black.
func textConsole(ctx context.Context, env *operation.Env) error {
	if !env.FS.Exists("/run/systemd/system") {
		return errors.New("without systemd DAST cannot check the driver at the next start, so it does not install it")
	}
	// An exit status above 0 is normal here.
	r, _ := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"is-enabled", "getty@tty1.service"}})
	if s := strings.TrimSpace(r.Stdout); s == "masked" || s == "disabled" {
		return errors.New("the text console of this computer is switched off (getty@tty1.service). Switch it on first: it is the way back if the screen stays black")
	}
	db, err := users.Load(env.FS)
	if err != nil {
		return err
	}
	for _, u := range db.Users {
		if u.Password == users.PasswordSet && (u.Name == "root" || db.CanAdminister(u, env.Now())) {
			return nil
		}
	}
	return errors.New("no administrator has a password, so nobody could log in at the text console if the screen stays black. Set one first")
}

// DriverID is the operation that changes the driver of a graphics card.
const DriverID = "hardware.driver"

// Actions of DriverParams.
const (
	Install = "install"
	Remove  = "remove" // back to the free driver
	Again   = "again"  // check once more at the next start
)

// DriverParams names the driver to install.
type DriverParams struct {
	Action  string `json:"action"`
	Package string `json:"package,omitempty"`
}

type driver struct {
	packages.Transaction
	p      DriverParams
	view   GraphicsView
	target string
	rec    Record
	has    bool // rec was there before
}

func newDriver(p DriverParams) operation.Operation {
	return &driver{Transaction: packages.NewChange(packages.ChangeParams{}), p: p}
}

func (*driver) ID() string { return DriverID }

// Level implements operation.Operation.
func (o *driver) Level() operation.Level {
	if o.p.Action == Again {
		return operation.Reversible
	}
	return o.Transaction.Level()
}

func (o *driver) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.view, err = ReadGraphics(ctx, env.Run, env.FS); err != nil {
		return err
	}
	if o.rec, o.has, err = readRecord(env.FS); err != nil {
		return err
	}
	if o.view.Foreign != "" {
		return fmt.Errorf("the installed driver is from %s. DAST leaves it alone: change it with the program or repository it came from", o.view.Foreign)
	}
	if env.FS.Exists("/run/systemd/system") {
		if o.target, err = defaultTarget(ctx, env.Run); err != nil {
			return err
		}
	}
	change := packages.ChangeParams{Action: packages.Install, Missing: true}
	switch o.p.Action {
	case Install:
		c := o.view.Choice
		switch {
		case o.view.Installed != "":
			return fmt.Errorf("%s is installed already", o.view.Installed)
		case o.view.Problem != "":
			return errors.New(o.view.Problem)
		case o.view.Needs == NeedsKey:
			return errors.New("Secure Boot is on, and the module of this driver is built on this computer. Its key must be confirmed first; see \"Key for Secure Boot\"")
		case c == nil:
			return fmt.Errorf("first needed: %s", orNothing(o.view.Needs))
		case o.p.Package != c.Package:
			return fmt.Errorf("%s is not the driver that fits; %s is", o.p.Package, c.Package)
		}
		if err := textConsole(ctx, env); err != nil {
			return err
		}
		change.Names = append([]string{c.Package}, c.With...)
		pol, err := packages.APT{Run: env.Run, FS: env.FS}.Policies(ctx, change.Names...)
		if err != nil {
			return err
		}
		for _, n := range change.Names {
			if pol[n].Candidate != "" {
				continue
			}
			if strings.HasPrefix(n, "linux-headers-") {
				return fmt.Errorf("the repositories no longer offer %s, which is needed to build the module. Update the system, restart the computer and try again", n)
			}
			return fmt.Errorf("the repositories do not offer %s; refresh the package lists", n)
		}
	case Remove:
		if o.view.Installed == "" {
			return errors.New("no driver of NVIDIA is installed")
		}
		if change, err = o.removal(ctx, env); err != nil {
			return err
		}
	case Again:
		if !o.has || o.view.Installed == "" {
			return errors.New("DAST has not installed a driver of NVIDIA here")
		}
		return textConsole(ctx, env)
	default:
		return fmt.Errorf("unknown action %q", o.p.Action)
	}
	o.Transaction = packages.NewChange(change)
	return o.Transaction.Validate(ctx, env)
}

func orNothing(s string) string {
	if s == "" {
		return "nothing"
	}
	return s
}

// removal finds the packages of the driver: those that came with it, or all
// of NVIDIA if DAST did not install it.
func (o *driver) removal(ctx context.Context, env *operation.Env) (packages.ChangeParams, error) {
	a := packages.APT{Run: env.Run, FS: env.FS}
	p := packages.ChangeParams{Action: packages.Purge, Unused: true}
	have, err := a.Installed(ctx)
	if err != nil {
		return p, err
	}
	for n := range have {
		// The firmware of the free driver has "nvidia" in its name too.
		if strings.Contains(n, "nvidia") && have[n].State != "n" && !strings.HasPrefix(n, "firmware-nvidia-graphics") && !strings.HasPrefix(n, "linux-firmware") &&
			(len(o.rec.Packages) == 0 || slices.Contains(o.rec.Packages, n) || driverRE.MatchString(n)) {
			p.Names = append(p.Names, n)
		}
	}
	slices.Sort(p.Names)
	// What was unused before is not part of this.
	old, err := a.Unused(ctx)
	for _, s := range old {
		p.Keep = append(p.Keep, s.Name)
	}
	return p, err
}

func (o *driver) Plan(ctx context.Context, env *operation.Env) (p operation.Plan, err error) {
	if o.p.Action != Again {
		if p, err = o.Transaction.Plan(ctx, env); err != nil || p.Nothing {
			return p, err
		}
	}
	card, _ := o.view.Nvidia()
	switch o.p.Action {
	case Install:
		for _, s := range o.Steps() {
			if s.Action == "install" && strings.Contains(s.Name, "nvidia") && !strings.HasPrefix(s.Origin, "Debian") && !strings.HasPrefix(s.Origin, "Ubuntu") {
				return p, fmt.Errorf("%s would come from %q. DAST installs this driver only from the distribution", s.Name, s.Origin)
			}
		}
		p.Summary = "Install the driver " + o.p.Package + " for " + card.Title() + ". " + p.Summary
		p.Files = append(p.Files, checkFiles(env.FS, "replace")...)
		p.Files = append(p.Files, touched(env.FS, targetFile, "check"))
		p.Changes = append(p.Changes, operation.Change{Subject: "next start", Action: "check", Detail: "that the driver runs and the login screen appears; if not, the computer starts in text mode with a message"})
		p.Warnings = append(p.Warnings, "the driver works from the next start of the computer on",
			"this driver is not free software; only NVIDIA can correct its faults")
		if o.view.Choice.Built {
			p.Warnings = append(p.Warnings, "the module is built now and again with every new kernel, which takes some minutes")
		}
		p.Warnings = append(p.Warnings, "if the computer freezes at the next start, switch it off and on once: it then starts in text mode")
	case Remove:
		p.Summary = "Remove the driver " + o.view.Installed + ", so that the free driver nouveau operates " + card.Title() + " again. " + p.Summary
		p.Files = append(p.Files, checkFiles(env.FS, "remove")...)
		if o.backTo() != "" {
			p.Files = append(p.Files, touched(env.FS, targetFile, "replace"))
			p.Changes = append(p.Changes, operation.Change{Subject: "start of the computer", Action: "as before", Detail: o.backTo()})
		}
		p.Warnings = append(p.Warnings, "the free driver takes over at the next start of the computer")
	case Again:
		p.Summary = "Check the driver " + o.view.Installed + " again at the next start"
		p.Files = append(checkFiles(env.FS, "replace"), touched(env.FS, targetFile, "replace"))
		p.Changes = []operation.Change{{Subject: "start of the computer", Action: "as before", Detail: o.rec.Target}}
		p.Undo = "the files return from the backup"
	}
	p.State = operation.Fingerprint(p.State, o.target, fmt.Sprint(o.rec))
	return p, nil
}

// backTo returns the kind of start to restore, "" if it is still the same.
func (o *driver) backTo() string {
	if o.has && o.rec.Target != "" && o.rec.Target != o.target {
		return o.rec.Target
	}
	return ""
}

func (o *driver) Apply(ctx context.Context, env *operation.Env) error {
	switch o.p.Action {
	case Again:
		r := o.rec
		r.State, r.Why, r.Tries = Waiting, "", 0
		if err := errors.Join(disarm(env.FS), arm(env, r)); err != nil {
			return err
		}
		return errors.Join(setTarget(ctx, env.Run, r.Target), reload(ctx, env))
	case Remove:
		if err := o.Transaction.Apply(ctx, env); err != nil {
			return err
		}
		errs := []error{disarm(env.FS)}
		if err := env.FS.Remove(RecordPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		if t := o.backTo(); t != "" {
			errs = append(errs, setTarget(ctx, env.Run, t))
		}
		return errors.Join(append(errs, reload(ctx, env), initramfs(ctx, env))...)
	}
	r := Record{Driver: o.p.Package, Target: o.target, State: Waiting}
	for _, c := range o.view.Cards {
		if c.Nvidia {
			r.Slots, r.Before = append(r.Slots, c.Slot), c.Driver
		}
	}
	for _, s := range o.Steps() {
		if s.Action == "install" {
			r.Packages = append(r.Packages, s.Name)
		}
	}
	// The check comes first: it must be there even if the installation breaks
	// in the middle and cannot be taken back.
	if err := errors.Join(arm(env, r), reload(ctx, env)); err != nil {
		return err
	}
	return o.Transaction.Apply(ctx, env)
}

func reload(ctx context.Context, env *operation.Env) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}, Timeout: time.Minute})
	return err
}

// initramfs makes the early start forget that the free driver was forbidden.
func initramfs(ctx context.Context, env *operation.Env) error {
	if _, err := env.Run.Look("update-initramfs"); err != nil {
		return nil // dracut includes no drivers for screens by itself
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "update-initramfs", Args: []string{"-u", "-k", "all"}, Timeout: 15 * time.Minute, Progress: env.Progress})
	return err
}

func (o *driver) Verify(ctx context.Context, env *operation.Env) error {
	if o.p.Action != Again {
		if err := o.Transaction.Verify(ctx, env); err != nil {
			return err
		}
	}
	switch o.p.Action {
	case Remove:
		if f := blocked(env.FS, "nouveau"); f != "" {
			return fmt.Errorf("the driver is removed, but %s still forbids the free driver", f)
		}
		if t := o.backTo(); t != "" {
			if now, err := defaultTarget(ctx, env.Run); err != nil || now != t {
				return errors.Join(err, errors.New("the way the computer starts did not change"))
			}
		}
		return nil
	case Install:
		for _, k := range startable(env.FS, o.view.Kernel) {
			if err := hasModule(ctx, env.Run, env.FS, k); err != nil {
				return err
			}
		}
	}
	for _, u := range []string{"dast-driver.service", "dast-screen.service"} {
		r, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"is-enabled", u}})
		if strings.TrimSpace(r.Stdout) != "enabled" {
			return errors.Join(err, errors.New("the check at the next start is not ready: "+u))
		}
	}
	return nil
}

func (o *driver) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	if o.p.Action != Again {
		errs = append(errs, o.Transaction.Rollback(ctx, env, ""))
	}
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err, reload(ctx, env))
	}
	if o.p.Action != Again {
		errs = append(errs, initramfs(ctx, env))
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (o *driver) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if o.p.Action == Again {
		return nil // the engine compares the files
	}
	return o.Transaction.VerifyUndo(ctx, env)
}

// Report implements operation.Reporter.
func (o *driver) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	if o.p.Action == Again {
		return nil, nil, nil
	}
	return o.Transaction.Report(ctx, env)
}

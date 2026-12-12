package services

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
)

// Operation IDs.
const (
	ChangeID = "services.change"
	LogID    = "services.log"
)

// Actions.
const (
	Start   = "start"
	Stop    = "stop"
	Restart = "restart"
	Enable  = "enable"
	Disable = "disable"
)

// Params names a service and what to do with it. Now makes Enable also start
// and Disable also stop the service.
type Params struct {
	Name   string `json:"name"`
	Action string `json:"action"`
	Now    bool   `json:"now,omitempty"`
}

// critical services keep the person connected or logged in.
var critical = map[string]string{
	"ssh": "remote logins", "sshd": "remote logins", "dropbear": "remote logins",
	"NetworkManager": "the network", "systemd-networkd": "the network", "networking": "the network", "network-manager": "the network",
	"dhcpcd": "the network", "wpa_supplicant": "wireless networks", "iwd": "wireless networks", "tailscaled": "remote access", "openvpn": "remote access",
	"systemd-resolved": "finding computers by name",
	"systemd-logind":   "logins", "dbus": "communication between almost all services", "dbus-broker": "communication between almost all services", "polkit": "administrator dialogs",
	"gdm": "the graphical session", "gdm3": "the graphical session", "sddm": "the graphical session", "lightdm": "the graphical session",
	"lxdm": "the graphical session", "xdm": "the graphical session", "display-manager": "the graphical session", "plasmalogin": "the graphical session", "greetd": "the graphical session",
}

func criticalFor(name string) string {
	if w := critical[name]; w != "" {
		return w
	}
	for _, p := range []string{"getty@", "serial-getty@", "user@", "openvpn@", "wg-quick@", "wpa_supplicant@"} {
		if strings.HasPrefix(name, p) {
			return "logins or the network"
		}
	}
	return ""
}

// checks test the configuration before a service is started again, because a
// faulty one would leave it stopped.
var checks = map[string][]string{"ssh": {"sshd", "-t"}, "sshd": {"sshd", "-t"}, "nginx": {"nginx", "-t", "-q"}, "apache2": {"apache2ctl", "configtest"}}

type change struct {
	p      Params
	level  operation.Level
	before Service
	// stopped lists running services that stop together with this one.
	stopped []string
}

func newChange(p Params) operation.Operation { return &change{p: p, level: operation.Reversible} }

func (*change) ID() string               { return ChangeID }
func (c *change) Level() operation.Level { return c.level }

func (c *change) starts() bool {
	return c.p.Action == Start || c.p.Action == Restart || c.p.Action == Enable && c.p.Now
}
func (c *change) stops() bool {
	return c.p.Action == Stop || c.p.Action == Restart || c.p.Action == Disable && c.p.Now
}

func (c *change) Validate(ctx context.Context, env *operation.Env) error {
	if !slices.Contains([]string{Start, Stop, Restart, Enable, Disable}, c.p.Action) {
		return fmt.Errorf("unknown action %q", c.p.Action)
	}
	s, err := one(ctx, env, c.p.Name)
	if err != nil {
		return err
	}
	switch {
	case !s.exists:
		return fmt.Errorf("there is no service %q", c.p.Name)
	case s.Name != c.p.Name:
		return fmt.Errorf("%s is another name of %s; use that one", c.p.Name, s.Name)
	case s.Startup == "masked":
		return fmt.Errorf("%s is masked, which means an administrator blocked it on purpose", s.Name)
	case c.starts() && s.NoStart, c.stops() && s.NoStop && s.Running():
		return fmt.Errorf("%s may not be started or stopped by hand", s.Name)
	case (c.p.Action == Enable || c.p.Action == Disable) && s.Startup != "enabled" && s.Startup != "disabled" && s.Startup != "enabled-runtime" && s.Startup != "indirect":
		return fmt.Errorf("%s cannot be switched on or off for the system start (%s); other services start it when needed", s.Name, orUnknown(s.Startup))
	}
	c.before = s
	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func one(ctx context.Context, env *operation.Env, name string) (Service, error) {
	l, err := New(env.Run, env.FS).Get(ctx, name)
	if err != nil {
		return Service{}, err
	}
	return l[0], nil
}

func (c *change) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	m, s := New(env.Run, env.FS), c.before
	p := operation.Plan{State: operation.Fingerprint(s.Name, s.Active, s.Startup)}
	p.Summary = map[string]string{Start: "Start", Stop: "Stop", Restart: "Restart", Enable: "Start with the system:", Disable: "No longer start with the system:"}[c.p.Action] + " " + s.Name
	add := func(action string) {
		p.Changes = append(p.Changes, operation.Change{Subject: s.Name, Action: action, Detail: "now " + s.Active + ", " + orUnknown(s.Startup)})
		p.Commands = append(p.Commands, m.Command(action, s.Name))
	}
	for _, a := range c.actions() {
		add(a)
	}
	if len(p.Changes) == 0 {
		p.Nothing = true
		return p, nil
	}
	c.stopped = nil
	if c.stops() && s.Running() && len(s.Dependents) > 0 {
		deps, err := m.Get(ctx, s.Dependents...)
		if err != nil {
			return p, err
		}
		for _, d := range deps {
			if d.Running() {
				c.stopped = append(c.stopped, d.Name)
				p.Changes = append(p.Changes, operation.Change{Subject: d.Name, Action: c.p.Action, Detail: "needs " + s.Name})
				p.State = operation.Fingerprint(p.State, d.Name)
			}
		}
	}
	why := criticalFor(s.Name)
	for _, d := range c.stopped {
		if w := criticalFor(d); w != "" && why == "" {
			why = w + " (through " + d + ")"
		}
	}
	switch {
	case why != "" && c.stops() && c.p.Action != Restart && s.Running():
		c.level, p.Phrase = operation.Destructive, "STOP "+s.Name
		p.Warnings = append(p.Warnings, "this service is responsible for "+why+". You may lose the connection or session you are using and be unable to come back without direct access to the computer")
	case why != "" && c.p.Action == Restart:
		p.Warnings = append(p.Warnings, "this service is responsible for "+why+". Your connection or session may be interrupted; DAST finishes the restart anyway")
	case why != "" && c.p.Action == Disable:
		p.Warnings = append(p.Warnings, "this service is responsible for "+why+", which will be missing after the next start of the computer")
	}
	if (c.stops() || c.p.Action == Disable) && c.p.Action != Restart && slices.Contains([]string{"ufw", "nftables", "firewalld", "apparmor", "fail2ban"}, s.Name) {
		p.Warnings = append(p.Warnings, "this service protects the computer; without it, programs that were blocked may become reachable")
	}
	if c.stops() && len(s.TriggeredBy) > 0 && c.p.Action != Restart {
		p.Warnings = append(p.Warnings, "it can be started again at any time by "+strings.Join(s.TriggeredBy, ", "))
	}
	if c.p.Action == Restart {
		p.NoUndo = "a restart interrupts what the service is doing"
	} else {
		p.Undo = "the service returns to its present state: " + s.Active + ", " + orUnknown(s.Startup)
	}
	return p, nil
}

// actions returns the steps that are still needed.
func (c *change) actions() (out []string) {
	s := c.before
	switch c.p.Action {
	case Start:
		if !s.Running() {
			out = append(out, Start)
		}
	case Stop:
		if s.Running() || s.Active == "activating" {
			out = append(out, Stop)
		}
	case Restart:
		out = append(out, Restart)
	case Enable, Disable:
		if s.Enabled() != (c.p.Action == Enable) {
			out = append(out, c.p.Action)
		}
		if c.p.Now && c.p.Action == Enable && !s.Running() {
			out = append(out, Start)
		}
		if c.p.Now && c.p.Action == Disable && s.Running() {
			out = append(out, Stop)
		}
	}
	return
}

func (c *change) Apply(ctx context.Context, env *operation.Env) error {
	if t := checks[c.p.Name]; t != nil && c.starts() {
		if _, err := env.Run.Run(ctx, execx.Cmd{Name: t[0], Args: t[1:]}); err != nil && !execx.IsMissing(err) {
			return fmt.Errorf("the configuration of %s has errors, so it was not touched: %w", c.p.Name, err)
		}
	}
	m := New(env.Run, env.FS)
	for _, a := range c.actions() {
		if err := m.Do(ctx, a, c.p.Name); err != nil {
			return err
		}
	}
	return nil
}

// settle waits until a service is no longer changing its state.
func settle(ctx context.Context, env *operation.Env, name string) (Service, error) {
	for i := 0; ; i++ {
		s, err := one(ctx, env, name)
		if err != nil || i == 60 || !slices.Contains([]string{"activating", "deactivating", "reloading"}, s.Active) {
			return s, err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// pause gives a faulty service the time to fail after it was started.
var pause = 2 * time.Second

func (c *change) Verify(ctx context.Context, env *operation.Env) error {
	if c.starts() {
		time.Sleep(pause)
	}
	s, err := settle(ctx, env, c.p.Name)
	if err != nil {
		return err
	}
	if c.starts() && !s.Running() && !(s.OneShot && s.Active == "inactive" && s.Result == "success") {
		return fmt.Errorf("%s did not stay active: it is %s (%s); see its log", s.Name, s.Active, orUnknown(s.Result))
	}
	if c.stops() && !c.starts() && s.Running() {
		if len(s.TriggeredBy) == 0 {
			return fmt.Errorf("%s is still active", s.Name)
		}
		return fmt.Errorf("%s was started again by %s", s.Name, strings.Join(s.TriggeredBy, ", "))
	}
	if c.p.Action == Enable && !s.Enabled() || c.p.Action == Disable && s.Enabled() {
		return fmt.Errorf("%s is still %s", s.Name, s.Startup)
	}
	return nil
}

// Report implements operation.Reporter. It is used for a failed restart.
func (c *change) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	s, err := settle(ctx, env, c.p.Name)
	if err == nil && s.Running() {
		return []string{s.Name + " is active"}, nil, nil
	}
	return nil, []string{c.p.Name + " is " + orUnknown(s.Active)}, err
}

func (c *change) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	m := New(env.Run, env.FS)
	s, err := settle(ctx, env, c.p.Name)
	if err != nil {
		return err
	}
	var errs []error
	if s.Enabled() != c.before.Enabled() {
		a := Disable
		if c.before.Enabled() {
			a = Enable
		}
		errs = append(errs, m.Do(ctx, a, c.p.Name))
	}
	if c.before.Running() && !s.Running() {
		errs = append(errs, m.Do(ctx, Start, c.p.Name))
		for _, d := range c.stopped {
			errs = append(errs, m.Do(ctx, Start, d))
		}
	} else if !c.before.Running() && s.Active != c.before.Active && s.Active != "failed" {
		errs = append(errs, m.Do(ctx, Stop, c.p.Name))
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *change) VerifyUndo(ctx context.Context, env *operation.Env) error {
	for i, n := range append([]string{c.p.Name}, c.stopped...) {
		s, err := settle(ctx, env, n)
		if err != nil {
			return err
		}
		if want := i > 0 || c.before.Running(); s.Running() != want || i == 0 && s.Enabled() != c.before.Enabled() {
			return fmt.Errorf("%s is %s, %s", s.Name, s.Active, orUnknown(s.Startup))
		}
	}
	return nil
}

// LogParams names a service.
type LogParams struct {
	Name string `json:"name"`
}

// readLog returns recent messages, which often only root may read.
type readLog struct {
	p   LogParams
	out []string
}

func (*readLog) ID() string                                                       { return LogID }
func (*readLog) Level() operation.Level                                           { return operation.ReadOnly }
func (l *readLog) Validate(context.Context, *operation.Env) error                 { return ValidName(l.p.Name) }
func (*readLog) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*readLog) Verify(context.Context, *operation.Env) error                     { return nil }
func (*readLog) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (l *readLog) Result() any                                                    { return l.out }
func (l *readLog) Apply(ctx context.Context, env *operation.Env) (err error) {
	l.out, _, err = New(env.Run, env.FS).Log(ctx, l.p.Name)
	return err
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ChangeID: operation.Build(newChange),
		LogID:    operation.Build(func(p LogParams) operation.Operation { return &readLog{p: p} }),
	}
}

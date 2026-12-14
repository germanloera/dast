package desktop

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

// ManagerParams makes an installed login manager the default. Now also
// replaces the running one at once.
type ManagerParams struct {
	Name string `json:"name"`
	Now  bool   `json:"now,omitempty"`
}

type manage struct {
	p       ManagerParams
	level   operation.Level
	view    View
	old     ManagerStatus
	had     bool
	running []string // login managers that run now
}

func (*manage) ID() string               { return ManagerID }
func (o *manage) Level() operation.Level { return o.level }

func (o *manage) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.view, err = Read(ctx, env.Run, env.FS); err != nil {
		return err
	}
	m, err := o.view.Manager(o.p.Name)
	if err != nil {
		return err
	}
	if !m.Installed {
		return fmt.Errorf("%s is not installed", m.Label)
	}
	if l := missing(m.Choices); len(l) > 0 {
		return fmt.Errorf("%s needs %s", m.Label, strings.Join(l, ", "))
	}
	for _, c := range m.Choices {
		if c.Level == Required && !c.Installed && !slices.Contains([]string{"icons", "session", "bus"}, c.Kind) {
			return fmt.Errorf("%s cannot show its screen without %s; install it first", m.Label, c.Package)
		}
	}
	usable := false
	for _, s := range o.view.Sessions {
		usable = usable || s.Usable
	}
	if !usable {
		return errors.New("no installed session can be started, so a login screen would be a dead end; install a desktop first")
	}
	o.old, o.had = o.view.Default()
	o.running = nil
	for _, x := range o.view.Managers {
		if x.Running {
			o.running = append(o.running, x.Name)
		}
	}
	return nil
}

func (o *manage) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	m, _ := managerByName(o.p.Name)
	p := operation.Plan{Summary: "Use " + m.Label + " as the login manager from the next start on", State: operation.Fingerprint(env.FS.ReadString(defaultFile), strings.Join(o.running, " "), strings.Join(o.view.Graphics(), " "))}
	from := "nothing"
	if o.had {
		from = o.old.Label
	}
	same := o.had && o.old.Name == m.Name && checkManager(ctx, env, m.Name) == nil
	runs := len(o.running) == 1 && o.running[0] == m.Name
	if same && (!o.p.Now || runs) {
		p.Nothing = true
		return p, nil
	}
	p.Files = managerFiles(env, "change")
	p.Changes = []operation.Change{{Subject: "default login manager", Action: "change", Detail: from + " -> " + m.Label}}
	if !o.view.Graphical {
		p.Warnings = append(p.Warnings, "this computer starts with a text console at the moment; that stays so")
	}
	if !m.Sessions {
		p.Warnings = append(p.Warnings, "DAST cannot set the default session for "+m.Label+"; it is chosen on the login screen")
	}
	p.Warnings = append(p.Warnings, "each login manager remembers sessions in its own way, so people may have to choose their desktop again once")
	p.Undo = "the present login manager returns"
	if o.p.Now {
		p.Summary = "Switch to the login manager " + m.Label + " now"
		for _, r := range o.running {
			p.Changes = append(p.Changes, operation.Change{Subject: r, Action: "stop", Detail: "now"})
		}
		p.Changes = append(p.Changes, operation.Change{Subject: m.Name, Action: "start", Detail: "now"})
		if who := o.atSeat(); len(who) > 0 {
			o.level, p.Phrase = operation.Destructive, "END SESSIONS"
			p.Warnings = append(p.Warnings, "people work at this computer: "+strings.Join(who, ", ")+". Their sessions at the screen end at once and unsaved work is lost")
		}
	}
	return p, nil
}

// atSeat lists people whose session at the screen would be interrupted.
func (o *manage) atSeat() []string {
	out := o.view.Graphics()
	for _, l := range o.view.Logins {
		if l.Seat != "" && !l.Remote {
			out = append(out, l.User+" ("+orNothing(l.Type)+")")
		}
	}
	return out
}

func (o *manage) Apply(ctx context.Context, env *operation.Env) error {
	if err := setManager(ctx, env, o.p.Name); err != nil || !o.p.Now {
		return err
	}
	return o.exchange(ctx, env, o.p.Name)
}

// exchange stops all login managers except name and starts that one.
func (o *manage) exchange(ctx context.Context, env *operation.Env, name string) error {
	m := services.New(env.Run, env.FS)
	for _, x := range managers {
		if l, err := m.Get(ctx, x.Name); x.Name != name && err == nil && (l[0].Running() || l[0].Active == "activating") {
			if err := m.Do(ctx, services.Stop, x.Name); err != nil {
				return err
			}
		}
	}
	time.Sleep(time.Second) // the old one gives the screen back
	if name == "" {
		return nil
	}
	return m.Do(ctx, services.Start, name)
}

func (o *manage) Verify(ctx context.Context, env *operation.Env) error {
	if err := checkManager(ctx, env, o.p.Name); err != nil || !o.p.Now {
		return err
	}
	return waitScreen(ctx, env, o.p.Name)
}

func (o *manage) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	err = errors.Join(err, restoreManager(ctx, env))
	if o.p.Now {
		name := ""
		if len(o.running) > 0 {
			name = o.running[0]
		}
		err = errors.Join(err, o.exchange(ctx, env, name))
	}
	return err
}

// VerifyUndo implements operation.UndoVerifier.
func (o *manage) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if o.p.Now && len(o.running) > 0 {
		return waitScreen(ctx, env, o.running[0])
	}
	return nil
}

// --- start of the computer

// StartParams decides whether the login screen starts with the computer.
type StartParams struct {
	Graphical bool `json:"graphical"`
}

type start struct {
	p      StartParams
	before bool
	view   View
}

func (*start) ID() string             { return StartID }
func (*start) Level() operation.Level { return operation.Reversible }

func (o *start) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.view, err = Read(ctx, env.Run, env.FS); err != nil {
		return err
	}
	if _, ok := o.view.Default(); !ok && (o.p.Graphical || !o.view.Systemd) {
		return errors.New("there is no login manager that could be started; install one first")
	}
	o.before, err = starts(ctx, env)
	return err
}

func (o *start) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Start this computer with a text console", State: operation.Fingerprint(fmt.Sprint(o.before)), Nothing: o.before == o.p.Graphical, Files: startFiles(env)}
	c := operation.Change{Subject: "start of the computer", Action: "text console", Detail: "from the next start on"}
	if o.p.Graphical {
		p.Summary, c.Action = "Start this computer with the graphical login screen", "login screen"
	} else {
		p.Warnings = []string{"desktops and the login manager stay installed. A desktop can be started by hand with \"Launch Desktop for This Session\""}
		if len(o.view.Graphics()) > 0 || o.view.Greeter {
			p.Warnings = append(p.Warnings, "what is on the screen now goes on until the next start")
		}
	}
	p.Changes = []operation.Change{c}
	if len(p.Files) == 0 {
		p.Undo = "the present way to start returns"
	}
	return p, nil
}

func (o *start) Apply(ctx context.Context, env *operation.Env) error {
	return setStart(ctx, env, o.p.Graphical)
}

func (o *start) Verify(ctx context.Context, env *operation.Env) error {
	if g, err := starts(ctx, env); err != nil || g != o.p.Graphical {
		return errors.Join(err, errors.New("the setting did not change"))
	}
	return nil
}

func (o *start) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		return errors.Join(err, reload(ctx, env))
	}
	return setStart(ctx, env, o.before)
}

// VerifyUndo implements operation.UndoVerifier.
func (o *start) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if g, err := starts(ctx, env); err != nil || g != o.before {
		return errors.Join(err, errors.New("the setting did not return"))
	}
	return nil
}

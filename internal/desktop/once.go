package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

// OnceTime is how long a session chosen for one login stays chosen.
const OnceTime = 15 * time.Minute

// oncePath remembers what to put back. Like the trial it ends with the system.
const oncePath = "/run/dast/desktop-once.json"

// OnceParams selects the session of the next graphical login of one person.
type OnceParams struct {
	User    string `json:"user"`
	Session string `json:"session"`
	Type    string `json:"type"`
}

// saved is the state before. Login managers have no choice for one login: they
// remember the last one, so DAST puts the old one back.
type saved struct {
	Manager string     `json:"manager"`
	Choice  userChoice `json:"choice"`
	State   []byte     `json:"state,omitempty"`
	// Greeter is the memory of the login screen of LightDM.
	Greeter []byte `json:"greeter,omitempty"`
	// Logins were there before and do not count as the awaited one.
	Logins []string `json:"logins"`
}

type once struct {
	p      OnceParams
	view   View
	dm     ManagerStatus
	before saved
	seen   int
}

func (*once) ID() string             { return OnceID }
func (*once) Level() operation.Level { return operation.Reversible }

func (o *once) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.view, err = Read(ctx, env.Run, env.FS); err != nil {
		return err
	}
	var ok bool
	if o.dm, ok = o.view.Default(); !ok || !o.dm.Running {
		return errors.New("no graphical login screen is running. Log in at a text console of this computer and start the desktop from there")
	}
	if err := knownUser(env, o.p.User); err != nil {
		return err
	}
	if err := selectable(o.view, o.dm, o.p.Session, o.p.Type); err != nil {
		return err
	}
	o.before = saved{Manager: o.dm.Name}
	for _, l := range o.view.Logins {
		o.before.Logins = append(o.before.Logins, l.ID)
	}
	if o.dm.Name == "sddm" {
		o.before.State = readState(env)
		return nil
	}
	if o.before.Choice, err = getChoice(ctx, env.Run, o.p.User); err != nil {
		return err
	}
	if o.dm.Name == "lightdm" {
		o.before.Greeter, _ = env.FS.ReadFile(greeterState)
	}
	return nil
}

func (o *once) Plan(_ context.Context, _ *operation.Env) (operation.Plan, error) {
	x, _ := o.view.Session(o.p.Session, o.p.Type)
	p := operation.Plan{Summary: fmt.Sprintf("Start %s (%s) at the next graphical login of %s, once", x.Name, x.Type, o.p.User), Trial: OnceTime, Once: true,
		State:   operation.Fingerprint(o.dm.Name, fmt.Sprint(o.before.Choice), string(o.before.State), strings.Join(o.view.Graphics(), " ")),
		Changes: []operation.Change{{Subject: "next session of " + o.p.User, Action: "choose", Detail: orNothing(o.before.Choice.name()) + " -> " + o.p.Session}},
		Undo:    "the present choice returns"}
	p.Warnings = []string{fmt.Sprintf("log in within %d minutes. After that login, or when the time is over, the present choice returns. All defaults stay as they are", int(OnceTime.Minutes()))}
	if who := o.view.Graphics(); len(who) > 0 {
		p.Warnings = append(p.Warnings, "a graphical session is running ("+strings.Join(who, ", ")+"). Log out of it or switch the user there to reach the login screen")
	} else {
		p.Changes = append(p.Changes, operation.Change{Subject: o.dm.Name, Action: "restart", Detail: "shows the choice on the login screen"})
	}
	if o.dm.Name == "sddm" {
		p.Warnings = append(p.Warnings, "SDDM offers the session to everybody, so the next person who logs in gets it")
	}
	return p, nil
}

func (o *once) Apply(ctx context.Context, env *operation.Env) error {
	b, err := json.Marshal(o.before)
	if err != nil {
		return err
	}
	if err := env.FS.MkdirAll("/run/dast", 0o755); err != nil {
		return err
	}
	if err := env.FS.WriteAtomic(oncePath, b, fsx.Meta{Mode: 0o600}); err != nil {
		return err
	}
	if o.dm.Name == "sddm" {
		s := setKey(o.before.State, "Last", "Session", sessionFile(o.p.Session, o.p.Type))
		err = writeState(ctx, env, setKey(s, "Last", "User", o.p.User))
	} else {
		err = setChoice(ctx, env.Run, o.p.User, userChoice{Session: o.p.Session, Type: o.p.Type, XSession: o.p.Session})
		if err == nil && o.dm.Name == "lightdm" {
			err = greeterSession(ctx, env, o.p.Session)
		}
	}
	if err != nil || len(o.view.Graphics()) > 0 {
		return err
	}
	// The login screen is already there and may have read the old choice.
	if err := services.New(env.Run, env.FS).Do(ctx, services.Restart, o.dm.Name); err != nil {
		return err
	}
	return WaitScreen(ctx, env, o.dm.Name)
}

func (o *once) Verify(ctx context.Context, env *operation.Env) error {
	if o.dm.Name == "sddm" {
		if !strings.Contains(string(readState(env)), sessionFile(o.p.Session, o.p.Type)) {
			return errors.New("SDDM did not take the choice")
		}
		return nil
	}
	c, err := getChoice(ctx, env.Run, o.p.User)
	if err == nil && c.name() != o.p.Session {
		err = errors.New("the login manager did not take the choice")
	}
	return err
}

// Ended implements operation.Ender: the awaited login took place. A short delay
// lets the login manager finish storing it.
func (o *once) Ended(ctx context.Context, env *operation.Env) bool {
	if o.seen > 0 {
		o.seen++
		return o.seen > 8
	}
	s, err := o.load(env)
	if err != nil || s == nil {
		return false
	}
	d, _ := detection.ReadDesktop(ctx, &detection.Host{FS: env.FS, Run: env.Run})
	for _, l := range d.Logins {
		if l.Seat != "" && !l.Remote && l.Type != "tty" && !slices.Contains(s.Logins, l.ID) && (l.User == o.p.User || s.Manager == "sddm") {
			o.seen = 1
		}
	}
	return false
}

func (o *once) load(env *operation.Env) (*saved, error) {
	b, err := env.FS.ReadFile(oncePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s saved
	return &s, json.Unmarshal(b, &s)
}

// Rollback works on a new operation as well, because the process that waits
// for the login is another one.
func (o *once) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	s, err := o.load(env)
	if err != nil || s == nil {
		return err // nothing was changed yet
	}
	o.before = *s
	if s.Manager == "sddm" {
		err = writeState(ctx, env, s.State)
	} else {
		err = setChoice(ctx, env.Run, o.p.User, s.Choice)
	}
	if s.Manager == "lightdm" && env.FS.Exists(greeterState) {
		err = errors.Join(err, writeGreeter(ctx, env, s.Greeter))
	}
	return err
}

// VerifyUndo implements operation.UndoVerifier.
func (o *once) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if o.before.Manager == "" {
		return nil
	}
	if o.before.Manager == "sddm" {
		if string(readState(env)) != string(o.before.State) {
			return errors.New("the state of SDDM did not return")
		}
	} else if c, err := getChoice(ctx, env.Run, o.p.User); err != nil || c != o.before.Choice {
		return errors.Join(err, errors.New("the choice did not return"))
	}
	return env.FS.Remove(oncePath)
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		InstallID: operation.Build(newInstall),
		RemoveID:  operation.Build(newRemove),
		ManagerID: operation.Build(func(p ManagerParams) operation.Operation { return &manage{p: p, level: operation.Reversible} }),
		StartID:   operation.Build(func(p StartParams) operation.Operation { return &start{p: p} }),
		DefaultID: operation.Build(func(p DefaultParams) operation.Operation { return &setting{p: p} }),
		OnceID:    operation.Build(func(p OnceParams) operation.Operation { return &once{p: p} }),
		PartsID:   operation.Build(func(p PartsParams) operation.Operation { return &listParts{p: p} }),
	}
}

package sshd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/authlog"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

// Operation IDs.
const (
	StatusID = "sshd.status"
	ChangeID = "sshd.change"
	LoginsID = "sshd.logins"
)

// Params are the wanted settings. Those not named stay as they are. Reset
// removes everything that DAST has set.
type Params struct {
	Set   map[string]string `json:"set,omitempty"`
	Reset bool              `json:"reset,omitempty"`
}

type change struct {
	p       Params
	set     map[string]string // what really changes, including Keyboard
	content string            // of DAST's file, "" to remove it
	before  int               // administrators with access
}

func newChange(p Params) operation.Operation { return &change{p: p} }

func (*change) ID() string             { return ChangeID }
func (*change) Level() operation.Level { return operation.Reversible }

func (c *change) Validate(_ context.Context, env *operation.Env) error {
	if _, err := env.Run.Look("sshd"); err != nil {
		return errors.New("the SSH server is not installed (package openssh-server)")
	}
	if c.p.Reset == (len(c.p.Set) > 0) {
		return errors.New("no settings were given")
	}
	for k, v := range c.p.Set {
		o := option(k)
		if o == nil {
			return fmt.Errorf("unknown setting %q", k)
		}
		if o.Values != nil && !slices.Contains(o.Values, v) {
			return fmt.Errorf("%s: %q is not possible", o.Label, v)
		}
		if o.Check != nil {
			if err := o.Check(v); err != nil {
				return fmt.Errorf("%s: %w", o.Label, err)
			}
		}
	}
	if !included(env) {
		return fmt.Errorf("the SSH server does not read %s. Add the line \"Include %s/*.conf\" at the top of %s first", Dir, Dir, Main)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "(empty)"
	}
	return s
}

func (c *change) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Change the rules of the SSH server"}
	have, err := managed(env)
	if err != nil {
		return p, err
	}
	s, err := look(ctx, env)
	if err != nil {
		return p, err
	}
	now := env.Now()
	before, after := s.list(), s.list()
	c.before, c.set, c.content = admins(before), map[string]string{}, ""
	if c.p.Reset {
		p.Summary = "Remove all rules that DAST has set for the SSH server"
		if p.Nothing = !env.FS.Exists(File); p.Nothing {
			return p, nil
		}
		for _, o := range Options {
			if v, ok := have[o.Key]; ok {
				p.Changes = append(p.Changes, operation.Change{Subject: o.Label, Action: "reset", Detail: "now " + orNone(v) + ", then as set elsewhere"})
			}
		}
		p.Files = []operation.FileChange{{Path: File, Action: "delete"}}
	} else {
		for _, o := range Options {
			v, ok := c.p.Set[o.Key]
			if !ok {
				continue
			}
			v = strings.Join(strings.Fields(v), " ")
			old := s.all.Value(o.Key)
			if old == "" && o.Key == IdleTimeout {
				return p, errors.New("this version of the SSH server has no idle timeout")
			}
			if v == old && (o.Key != PasswordAuth || v == "yes" || s.all.Value(Keyboard) == "no") {
				continue
			}
			c.set[o.Key] = v
			if v == "" && have[o.Key] == "" {
				return p, fmt.Errorf("%s is set in %s; remove it there", o.Label, setBy(env, o.Key))
			}
			have[o.Key] = v
			p.Changes = append(p.Changes, operation.Change{Subject: o.Label, Action: "set to " + orNone(v), Detail: "now " + orNone(old)})
		}
		if p.Nothing = len(c.set) == 0; p.Nothing {
			return p, nil
		}
		if c.set[PasswordAuth] == "no" {
			c.set[Keyboard] = "no"
			if s.all.Value(Keyboard) == "yes" {
				p.Changes = append(p.Changes, operation.Change{Subject: "Login by questions", Action: "set to no", Detail: "now yes; it would still accept passwords"})
				p.Warnings = append(p.Warnings, "one-time codes or other questions at the login (keyboard-interactive) no longer work either")
			}
		}
		c.content = render(have)
		p.Files = []operation.FileChange{{Path: File, Action: "write"}}
		after = s.with(c.set, now)
		if err := c.refuse(before, after); err != nil {
			return p, err
		}
	}
	p.Warnings = append(p.Warnings, warnings(env, c.set, before, after)...)
	p.Commands = []string{"sshd -t"}
	srv, err := server(ctx, env)
	if err != nil {
		return p, err
	}
	if srv.active() {
		p.Trial = operation.DefaultTrial
		p.Warnings = append(p.Warnings, fmt.Sprintf("the old rules return by themselves after %.0f minutes unless you confirm that you can still log in. A restart of the computer in that time keeps the new rules", p.Trial.Minutes()))
		if srv.unit.Running() {
			p.Commands = append(p.Commands, services.New(env.Run, env.FS).Command("reload", srv.unit.Name))
		}
	}
	p.Undo = "the old file returns and the server reads it again; open sessions are not affected"
	for i := range before {
		before[i].Proof = time.Time{} // another login must not invalidate the plan
	}
	p.State = operation.Fingerprint(fmt.Sprint(before), configText(env), fmt.Sprint(srv.active()))
	return p, nil
}

func configText(env *operation.Env) string {
	var b strings.Builder
	for _, f := range files(env) {
		b.WriteString(operation.Fingerprint(f, env.FS.ReadString(f)))
	}
	return b.String()
}

// refuse stops changes that would lock every administrator out.
func (c *change) refuse(before, after []Access) error {
	if admins(before) > 0 && admins(after) == 0 {
		return errors.New("with these rules no administrator could log in through SSH any more")
	}
	if c.set[PasswordAuth] != "no" || !slices.ContainsFunc(before, func(a Access) bool { return a.Password }) {
		return nil
	}
	for _, a := range after {
		if a.Admin && a.Key && !a.Proof.IsZero() {
			return nil
		}
	}
	return errors.New("password login can be switched off only after a login with a key has worked. " +
		"Set up a key for an administrator, log in with it once through SSH, and try again")
}

func warnings(env *operation.Env, set map[string]string, before, after []Access) (out []string) {
	var lost []string
	for i, a := range after {
		if !before[i].Any() || a.Any() {
			continue
		}
		if a.User == env.User {
			out = append(out, "you ("+a.User+") can no longer log in through SSH: "+a.Why)
		} else {
			lost = append(lost, a.User)
		}
	}
	if len(lost) > 0 {
		out = append(out, "these accounts can no longer log in through SSH: "+strings.Join(lost, ", "))
	}
	if set[RootLogin] == "yes" {
		out = append(out, "root is the account that attackers try first; use your own account with sudo instead")
	}
	if set[PasswordAuth] == "yes" {
		out = append(out, "anyone who can reach this computer can try to guess passwords")
	}
	if set[KeyAuth] == "no" {
		out = append(out, "keys are the safest way to log in and no longer work")
	}
	return
}

// state is the present state of the server.
type state struct {
	unit   services.Service
	socket bool // systemd starts the server when somebody connects
}

func (s state) active() bool { return s.unit.Running() || s.socket }

func server(ctx context.Context, env *operation.Env) (s state, err error) {
	m := services.New(env.Run, env.FS)
	l, err := m.Get(ctx, "ssh")
	if err != nil {
		return s, err
	}
	s.unit = l[0]
	if env.FS.Exists("/run/systemd/system") {
		if l, err = m.Get(ctx, "ssh.socket"); err != nil {
			return s, err
		}
		s.socket = l[0].Active == "active"
	}
	return s, nil
}

func (c *change) Apply(ctx context.Context, env *operation.Env) error {
	var err error
	if c.content == "" {
		err = env.FS.Remove(File)
	} else {
		err = env.FS.WriteAtomic(File, []byte(c.content), fsx.Meta{Mode: 0o644})
	}
	if err != nil {
		return err
	}
	// Everything is checked before the running server reads the new file.
	if err := c.check(ctx, env); err != nil {
		return err
	}
	return reload(ctx, env)
}

// check compares the files with what was wanted.
func (c *change) check(ctx context.Context, env *operation.Env) error {
	if _, err := tool(ctx, env, "-t"); err != nil {
		return fmt.Errorf("the SSH server does not accept the configuration: %w", err)
	}
	s, err := look(ctx, env)
	if err != nil {
		return err
	}
	for k, want := range c.set {
		if got := s.all.Value(k); got != want {
			name := k
			if o := option(k); o != nil {
				name = o.Label
			}
			return fmt.Errorf("%s is %s instead of %s because it is also set in %s", name, orNone(got), orNone(want), setBy(env, k))
		}
	}
	if c.before > 0 && admins(s.list()) == 0 {
		return errors.New("with these rules no administrator could log in through SSH any more")
	}
	return nil
}

func reload(ctx context.Context, env *operation.Env) error {
	s, err := server(ctx, env)
	if err != nil || !s.unit.Running() {
		return err // a stopped server reads the file when it starts
	}
	return services.New(env.Run, env.FS).Do(ctx, "reload", s.unit.Name)
}

func (c *change) Verify(ctx context.Context, env *operation.Env) error {
	if err := c.check(ctx, env); err != nil {
		return err
	}
	return answers(ctx, env)
}

// Probe connects to an address and returns the greeting. Tests replace it.
var Probe = func(addr string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return bufio.NewReader(c).ReadString('\n')
}

// answers makes sure that the server still accepts connections.
func answers(ctx context.Context, env *operation.Env) error {
	s, err := server(ctx, env)
	if err != nil || !s.active() {
		return err
	}
	c, err := Effective(ctx, env, "")
	if err != nil {
		return err
	}
	var last error
	for range 10 {
		time.Sleep(wait)
		for _, l := range c["listenaddress"] {
			a, err := netip.ParseAddrPort(l)
			if err != nil {
				continue
			}
			a = local(a)
			text, err := Probe(a.String())
			if err == nil && strings.HasPrefix(text, "SSH-") {
				return nil
			}
			last = errors.Join(err, errors.New("no SSH greeting from "+a.String()))
		}
	}
	return fmt.Errorf("the SSH server does not answer: %w", last)
}

var wait = 500 * time.Millisecond

// Rollback also serves the automatic return, so it uses only the backup.
func (c *change) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	if _, err := env.Backups.Restore(ref); err != nil {
		return err
	}
	if _, err := tool(ctx, env, "-t"); err != nil {
		return err
	}
	return reload(ctx, env)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *change) VerifyUndo(ctx context.Context, env *operation.Env) error { return answers(ctx, env) }

// Status is what the screens show.
type Status struct {
	Running   bool              `json:"running"`
	OnDemand  bool              `json:"on_demand"`
	Values    map[string]string `json:"values"`
	Managed   map[string]string `json:"managed"`
	Conflict  string            `json:"conflict,omitempty"` // why DAST cannot change anything
	Addresses []string          `json:"addresses"`
	Ports     []int             `json:"ports"`
	Methods   string            `json:"methods,omitempty"`
	Access    []Access          `json:"access"`
}

type status struct{ s Status }

func (*status) ID() string             { return StatusID }
func (*status) Level() operation.Level { return operation.ReadOnly }
func (*status) Validate(_ context.Context, env *operation.Env) error {
	if _, err := env.Run.Look("sshd"); execx.IsMissing(err) {
		return errors.New("the SSH server is not installed (package openssh-server)")
	}
	return nil
}
func (*status) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*status) Verify(context.Context, *operation.Env) error                     { return nil }
func (*status) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (s *status) Result() any                                                    { return s.s }
func (s *status) Apply(ctx context.Context, env *operation.Env) error {
	srv, err := server(ctx, env)
	if err != nil {
		return err
	}
	l, err := look(ctx, env)
	if err != nil {
		return err
	}
	s.s = Status{Running: srv.unit.Running(), OnDemand: srv.socket, Values: map[string]string{}, Addresses: l.all["listenaddress"], Ports: l.all.Ports(), Access: l.list()}
	for _, o := range Options {
		if _, ok := l.all[o.Key]; ok || o.Key == AllowUsers || o.Key == AllowGroups {
			s.s.Values[o.Key] = l.all.Value(o.Key)
		}
	}
	if m := l.all["authenticationmethods"]; len(m) > 0 && m[0] != "any" {
		s.s.Methods = strings.Join(m, " ")
	}
	if s.s.Managed, err = managed(env); err != nil {
		s.s.Conflict = err.Error()
	} else if !included(env) {
		s.s.Conflict = Main + " does not include " + Dir
	}
	return nil
}

// LoginsParams asks for logins after a time.
type LoginsParams struct {
	Since time.Time `json:"since"`
}

// LoginSeen is a login, and whether it is still open.
type LoginSeen struct {
	authlog.Login
	Open int `json:"open,omitempty"` // the port of this computer, while the session lasts
}

type logins struct {
	p   LoginsParams
	out []LoginSeen
}

func (*logins) ID() string                                                       { return LoginsID }
func (*logins) Level() operation.Level                                           { return operation.ReadOnly }
func (*logins) Validate(context.Context, *operation.Env) error                   { return nil }
func (*logins) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*logins) Verify(context.Context, *operation.Env) error                     { return nil }
func (*logins) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (l *logins) Result() any                                                    { return l.out }
func (l *logins) Apply(ctx context.Context, env *operation.Env) (err error) {
	all, err := authlog.Accepted(ctx, env.Run, env.FS, l.p.Since, env.Now())
	if err != nil {
		return err
	}
	now, _ := Open(ctx, env, l.p.Since) // only adds the port
	for _, x := range all {
		s := LoginSeen{Login: x}
		if i := slices.IndexFunc(now, func(o Session) bool { return o.Login == x }); i >= 0 {
			s.Open = now[i].Port
		}
		l.out = append(l.out, s)
	}
	return nil
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ChangeID: operation.Build(newChange),
		PortID:   operation.Build(func(p PortParams) operation.Operation { return &port{p: p} }),
		LoginsID: operation.Build(func(p LoginsParams) operation.Operation { return &logins{p: p} }),
		StatusID: operation.Build(func(struct{}) operation.Operation { return &status{} }),
	}
}

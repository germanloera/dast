package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/guard"
	netlinks "github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
)

// Operation IDs.
const (
	ViewID   = "firewall.view"
	ChangeID = "firewall.change"
	PowerID  = "firewall.power"
	LogID    = "firewall.log"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID:   operation.Build(func(struct{}) operation.Operation { return &look{} }),
		LogID:    operation.Build(func(struct{}) operation.Operation { return &history{} }),
		ChangeID: operation.Build(func(p Params) operation.Operation { return &change{p: p} }),
		PowerID:  operation.Build(func(p Power) operation.Operation { return &power{p: p} }),
	}
}

func system(env *operation.Env) System { return System{env.FS, env.Run} }

// look reads the state, which only root may.
type look struct{ out View }

func (*look) ID() string                                             { return ViewID }
func (*look) Level() operation.Level                                 { return operation.ReadOnly }
func (*look) Validate(context.Context, *operation.Env) error         { return nil }
func (*look) Verify(context.Context, *operation.Env) error           { return nil }
func (*look) Rollback(context.Context, *operation.Env, string) error { return nil }
func (l *look) Result() any                                          { return l.out }
func (*look) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read the firewall"}, nil
}
func (l *look) Apply(ctx context.Context, env *operation.Env) (err error) {
	l.out, err = system(env).Look(ctx)
	return
}

// Refused is a connection that the firewall noted.
type Refused struct {
	Time  string `json:"time"`
	From  string `json:"from"`
	Port  string `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`
	Link  string `json:"link,omitempty"`
	Count int    `json:"count"` // how often in a row
}

type history struct{ out []Refused }

func (*history) ID() string                                             { return LogID }
func (*history) Level() operation.Level                                 { return operation.ReadOnly }
func (*history) Validate(context.Context, *operation.Env) error         { return nil }
func (*history) Verify(context.Context, *operation.Env) error           { return nil }
func (*history) Rollback(context.Context, *operation.Env, string) error { return nil }
func (h *history) Result() any                                          { return h.out }
func (*history) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read what the firewall refused"}, nil
}

func (h *history) Apply(ctx context.Context, env *operation.Env) error {
	s := system(env)
	if s.has("journalctl") && env.FS.Exists("/run/systemd/system") {
		out, err := s.out(ctx, "journalctl", "--dmesg", "--no-pager", "--quiet", "--output", "short-iso", "--lines", "20000")
		if err != nil {
			return err
		}
		h.out = parseLog(out)
		return nil
	}
	h.out = parseLog(env.FS.ReadString("/var/log/ufw.log") + "\n" + env.FS.ReadString("/var/log/kern.log"))
	return nil
}

var (
	refusedRE = regexp.MustCompile(`\[UFW (BLOCK|LIMIT BLOCK)\]|_(REJECT|DROP): `)
	fieldRE   = regexp.MustCompile(`\b(IN|SRC|PROTO|DPT)=(\S*)`)
)

// parseLog returns the newest entries first, at most 200.
func parseLog(text string) (out []Refused) {
	for _, l := range strings.Split(text, "\n") {
		if !refusedRE.MatchString(l) {
			continue
		}
		t, _, _ := strings.Cut(l, " ")
		r := Refused{Time: t, Count: 1}
		for _, m := range fieldRE.FindAllStringSubmatch(l, -1) {
			switch m[1] {
			case "IN":
				r.Link = m[2]
			case "SRC":
				r.From = m[2]
			case "PROTO":
				r.Proto = strings.ToLower(m[2])
			case "DPT":
				r.Port = m[2]
			}
		}
		if n := len(out); n > 0 && out[n-1].From == r.From && out[n-1].Port == r.Port && out[n-1].Proto == r.Proto {
			out[n-1].Time, out[n-1].Count = r.Time, out[n-1].Count+1
			continue
		}
		out = append(out, r)
	}
	slices.Reverse(out)
	return out[:min(len(out), 200)]
}

// Params are changes of the rules, made together.
type Params struct {
	Edits []Edit `json:"edits"`
	// Was tells whether the firewall was active. DAST fills it in.
	Was bool `json:"was,omitempty"`
}

type change struct {
	p    Params
	t    tool
	cmds [][]string
}

func (*change) ID() string             { return ChangeID }
func (*change) Level() operation.Level { return operation.Reversible }
func (c *change) ForTrial() any        { return c.p }

func (r Rule) validate() error {
	if !slices.Contains([]string{Allow, Deny, Limit}, r.Action) || !slices.Contains([]string{"", "tcp", "udp"}, r.Proto) {
		return errors.New("unknown kind of rule")
	}
	if len(r.Ports) == 0 && r.From == "" && r.Service == "" {
		return errors.New("a rule needs a port or an address")
	}
	if len(r.Ports) > 15 {
		return errors.New("a rule can have at most 15 ports")
	}
	for _, p := range r.Ports {
		if err := ValidPort(p); err != nil {
			return err
		}
		if r.Proto == "" && (strings.Contains(p, ":") || len(r.Ports) > 1) {
			return errors.New("several ports need either TCP or UDP")
		}
	}
	if r.From != "" {
		if err := ValidFrom(r.From); err != nil {
			return err
		}
	}
	if !nameRE.MatchString(r.Service) || !nameRE.MatchString(r.Zone) {
		return errors.New("invalid name")
	}
	if len(r.Comment) > 100 || strings.ContainsFunc(r.Comment, func(x rune) bool { return x < ' ' || x == '\'' }) {
		return errors.New("a comment has at most 100 characters and no single quotes")
	}
	return nil
}

// The first letter keeps names from being taken for options.
var nameRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.+-]{0,60})?$`)

func (c *change) Validate(context.Context, *operation.Env) error {
	if len(c.p.Edits) == 0 || len(c.p.Edits) > 50 {
		return errors.New("there is nothing to change")
	}
	for _, e := range c.p.Edits {
		if err := e.Rule.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (c *change) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	s := system(env)
	p := operation.Plan{Summary: "Change the firewall rules"}
	v, err := s.Look(ctx)
	if err != nil {
		return p, err
	}
	if c.t = s.tool(ctx); c.t == nil {
		return p, errors.New("neither UFW nor firewalld is installed")
	}
	for i := range c.p.Edits {
		e := &c.p.Edits[i]
		if err := v.fits(*e); err != nil {
			return p, err
		}
		what := map[string]string{Allow: "allow", Deny: "block", Limit: "allow, but limit attempts"}[e.Rule.Action]
		if e.Remove {
			what = "remove rule (" + what + ")"
		}
		detail := ""
		if len(v.Zones) > 1 {
			detail = "zone " + e.Rule.Zone
		}
		p.Changes = append(p.Changes, operation.Change{Subject: e.Rule.String(), Action: what, Detail: detail})
	}
	after := v.with(c.p.Edits)
	if err := after.keepsSSH(ctx, env, v, &p); err != nil {
		return p, err
	}
	c.p.Was = v.Active
	c.cmds = c.t.commands(c.p.Edits, v.Active)
	finish(env, &p, c.t, v, c.cmds, c.p.Edits)
	if !v.Active {
		p.Warnings = append(p.Warnings, "the firewall is switched off, so the rules have no effect until it is switched on")
		return p, nil
	}
	operation.ReturnByItself(env, &p)
	return p, nil
}

// finish fills in what all plans have.
func finish(env *operation.Env, p *operation.Plan, t tool, v View, cmds [][]string, e []Edit) {
	files := t.files()
	for _, x := range e {
		for _, end := range []string{".xml", ".xml.old"} { // firewalld keeps the last version
			if z := zoneDir + x.Rule.Zone + end; x.Rule.Zone != "" && !slices.Contains(files, z) {
				files = append(files, z)
			}
		}
	}
	state := []string{t.name(), strconv.FormatBool(v.Active)}
	for _, f := range files {
		action := "change"
		if !env.FS.Exists(f) {
			action = "create"
		}
		p.Files = append(p.Files, operation.FileChange{Path: f, Action: action})
		state = append(state, f, env.FS.ReadString(f))
	}
	for _, c := range cmds {
		p.Commands = append(p.Commands, strings.Join(c, " "))
	}
	p.State = operation.Fingerprint(state...)
	p.Undo = "the old rules return, and the firewall is switched on or off as before"
	if v.Docker {
		p.Warnings = append(p.Warnings, "ports that Docker publishes for containers stay reachable whatever these rules say, because Docker has its own rules before them. Publish such a port on 127.0.0.1 to keep it private")
	}
}

// fits checks an edit against the present rules.
func (v View) fits(e Edit) error {
	r := e.Rule
	i := slices.IndexFunc(v.Rules, func(x Rule) bool { return x.same(r) && x.Action == r.Action && x.Family == "" && x.Special == "" })
	if v.Tool == Firewalld {
		if !slices.Contains(v.Zones, r.Zone) {
			return fmt.Errorf("the zone %q is not in use", r.Zone)
		}
		if r.Action == Limit || r.Service != "" && !e.Remove {
			return errors.New("DAST does not make this kind of rule with firewalld")
		}
	} else if r.Zone != "" || r.Service != "" {
		return errors.New("UFW has no zones and services")
	}
	switch {
	case e.Remove && i < 0:
		return fmt.Errorf("there is no such rule: %s", r)
	case !e.Remove && i >= 0:
		return fmt.Errorf("this rule is already there: %s", r)
	}
	return nil
}

// with is the view after some edits.
func (v View) with(e []Edit) View {
	v.Rules = slices.Clone(v.Rules)
	for _, x := range e {
		switch {
		case x.Remove:
			v.Rules = slices.DeleteFunc(v.Rules, func(r Rule) bool {
				return r.same(x.Rule) && r.Action == x.Rule.Action && r.Special == "" && r.Family == ""
			})
		case x.Rule.Action == Deny:
			v.Rules = slices.Insert(v.Rules, 0, x.Rule)
		default:
			v.Rules = append(v.Rules, x.Rule)
		}
	}
	return v
}

// keepsSSH refuses what would lock out the people who are logged in now.
func (v View) keepsSSH(ctx context.Context, env *operation.Env, before View, p *operation.Plan) error {
	o, err := netlinks.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return err
	}
	for _, l := range o.Links {
		for _, s := range l.Sessions {
			a, err := netip.ParseAddr(s)
			if err == nil && !a.IsLoopback() && !v.sshOpen(env.FS, a) && (before.sshOpen(env.FS, a) || !before.Active) {
				return fmt.Errorf("this would lock out the SSH connection from %s. Allow that address first", s)
			}
		}
	}
	for _, port := range guard.SSHPorts(env.FS) {
		if v.Public(port, "tcp") != "everybody" && before.Public(port, "tcp") == "everybody" {
			p.Warnings = append(p.Warnings, fmt.Sprintf("SSH on port %d will be reachable only for: %s", port, v.Public(port, "tcp")))
		}
	}
	return nil
}

func (c *change) Apply(ctx context.Context, env *operation.Env) error {
	for _, x := range c.cmds {
		if err := run(ctx, system(env), x); err != nil {
			return err
		}
	}
	return nil
}

func (c *change) Verify(ctx context.Context, env *operation.Env) error {
	v, err := system(env).Look(ctx)
	if err != nil {
		return err
	}
	if v.Active != c.p.Was || v.Tool != c.t.name() {
		return errors.New("the firewall changed its state")
	}
	return v.holds(c.p.Edits)
}

// holds checks that the rules are as wanted.
func (v View) holds(e []Edit) error {
	for _, x := range e {
		want := []Rule{x.Rule}
		if v.Tool == Firewalld && x.Rule.Service == "" {
			want = single(x.Rule)
		}
		for _, w := range want {
			there := slices.ContainsFunc(v.Rules, func(r Rule) bool { return r.same(w) && r.Action == w.Action && r.Special == "" })
			if there == x.Remove {
				return fmt.Errorf("the rule was not changed: %s", w)
			}
		}
	}
	return nil
}

func (c *change) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	return restore(ctx, env, ref, c.p.Was)
}

// restore brings the old files back and has the program use them. It may run
// in another process, so it finds out from the backup which program it was.
func restore(ctx context.Context, env *operation.Env, ref string, was bool) error {
	m, err := env.Backups.Load(ref)
	if err != nil {
		return err
	}
	t := system(env).toolOf(m.Roots)
	if t == nil {
		return errors.New("the backup holds no firewall rules")
	}
	if _, err := env.Backups.Restore(ref); err != nil {
		return err
	}
	if env.FS.Exists("/run/systemd/system") {
		if err := run(ctx, system(env), []string{"systemctl", "daemon-reload"}); err != nil {
			return err
		}
	}
	return t.reload(ctx, was)
}

func (s System) toolOf(files []string) tool {
	for _, f := range files {
		switch {
		case strings.HasPrefix(f, "/etc/ufw/"):
			return ufw{s}
		case strings.HasPrefix(f, "/etc/firewalld/"):
			return firewalld{s}
		}
	}
	return nil
}

func (c *change) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return undone(ctx, env, c.p.Was)
}

func undone(ctx context.Context, env *operation.Env, was bool) error {
	v, err := system(env).Look(ctx)
	if err == nil && v.Active != was {
		err = errors.New("the firewall was not switched back")
	}
	return err
}

// AtStart has nothing to do: both programs read the restored files later.
func (*change) AtStart(context.Context, *operation.Env) error { return nil }

// Power switches a firewall on or off.
type Power struct {
	Tool string `json:"tool"`
	On   bool   `json:"on"`
}

type power struct {
	p     Power
	t     tool
	edits []Edit
}

func (*power) ID() string             { return PowerID }
func (*power) Level() operation.Level { return operation.Reversible }
func (w *power) Validate(context.Context, *operation.Env) error {
	if w.p.Tool != UFW && w.p.Tool != Firewalld {
		return fmt.Errorf("unknown firewall %q", w.p.Tool)
	}
	return nil
}

func (w *power) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	s := system(env)
	p := operation.Plan{Summary: fmt.Sprintf("Switch the firewall on (%s)", w.p.Tool)}
	if !w.p.On {
		p.Summary = fmt.Sprintf("Switch the firewall off (%s)", w.p.Tool)
	}
	v, err := s.Look(ctx)
	if err != nil {
		return p, err
	}
	on := false
	for _, t := range s.tools() {
		if t.name() == w.p.Tool {
			w.t, on = t, t.active(ctx)
		} else if w.p.On && t.active(ctx) {
			return p, fmt.Errorf("%s is active already. Two firewalls at once get in each other's way; switch that one off first", t.name())
		}
	}
	if w.t == nil {
		return p, fmt.Errorf("%s is not installed", w.p.Tool)
	}
	if p.Nothing = on == w.p.On; p.Nothing {
		return p, nil
	}
	var cmds [][]string
	if w.p.On {
		if len(v.Foreign) > 0 {
			return p, errors.New("this computer already has firewall rules that somebody wrote by hand. DAST does not mix them with others; remove them first, or keep using them")
		}
		v = View{Docker: v.Docker, Beside: v.Beside, Tool: w.p.Tool}
		if err := w.t.read(ctx, &v); err != nil {
			return p, err
		}
		next := v
		next.Active = true
		w.edits = next.openSSH(guard.SSHPorts(env.FS))
		next = next.with(w.edits)
		if err := next.keepsSSH(ctx, env, v, &p); err != nil {
			return p, err
		}
		for _, e := range w.edits {
			p.Changes = append(p.Changes, operation.Change{Subject: e.Rule.String(), Action: "allow", Detail: "so that SSH stays reachable"})
		}
		l, err := s.listening(ctx)
		if err != nil {
			return p, err
		}
		var lost []string
		for _, x := range l {
			if next.Public(x.port, x.proto) == "nobody" {
				lost = append(lost, x.String())
			}
		}
		if len(lost) > 0 {
			p.Warnings = append(p.Warnings, "other computers can no longer reach: "+strings.Join(lost, ", ")+". Allow what they need")
		}
		cmds = w.t.commands(w.edits, false)
	} else {
		p.Warnings = append(p.Warnings, "every service of this computer that listens can then be reached from outside")
	}
	p.Changes = append(p.Changes, operation.Change{Subject: w.p.Tool, Action: "switch " + map[bool]string{true: "on", false: "off"}[w.p.On], Detail: "now and at every start"})
	finish(env, &p, w.t, v, cmds, w.edits)
	for _, l := range w.links() {
		a := "delete"
		if w.p.On {
			a = "create"
		}
		p.Files = append(p.Files, operation.FileChange{Path: l, Action: a})
	}
	operation.ReturnByItself(env, &p)
	return p, nil
}

// links say that the service starts with the computer.
func (w *power) links() []string {
	if w.p.Tool == UFW && !w.p.On {
		return nil // its service stays and looks into a file
	}
	if w.p.Tool == UFW {
		return []string{"/etc/systemd/system/multi-user.target.wants/ufw.service"}
	}
	return []string{"/etc/systemd/system/multi-user.target.wants/firewalld.service", "/etc/systemd/system/dbus-org.fedoraproject.FirewallD1.service"}
}

// openSSH returns the rules that are missing for the SSH server.
func (v View) openSSH(list []int) (out []Edit) {
	for _, p := range list {
		if v.Public(p, "tcp") == "everybody" {
			continue
		}
		r := Rule{Action: Allow, Proto: "tcp", Ports: []string{strconv.Itoa(p)}}
		if v.Tool == Firewalld {
			r.Zone = v.Zones[0]
		} else {
			r.Comment = "SSH, added by DAST"
		}
		out = append(out, Edit{Rule: r})
	}
	return
}

type listener struct {
	port  int
	proto string
}

func (l listener) String() string { return fmt.Sprintf("%d/%s", l.port, l.proto) }

// listening finds the ports that programs offer to others.
func (s System) listening(ctx context.Context) (out []listener, err error) {
	t, err := s.out(ctx, "ss", "--no-header", "--listening", "--tcp", "--udp", "--numeric")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(t, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		i := strings.LastIndex(f[4], ":")
		if i < 0 {
			continue
		}
		host, _, _ := strings.Cut(strings.Trim(f[4][:i], "[]"), "%")
		p, err := strconv.Atoi(f[4][i+1:])
		if a, aerr := netip.ParseAddr(host); err != nil || aerr == nil && a.IsLoopback() {
			continue
		}
		// DHCP clients get their answers without a rule.
		if x := (listener{p, f[0]}); !slices.Contains(out, x) && !(x.proto == "udp" && (p == 68 || p == 546)) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b listener) int { return a.port - b.port })
	return out, nil
}

func (w *power) Apply(ctx context.Context, env *operation.Env) error {
	for _, c := range w.t.commands(w.edits, false) {
		if err := run(ctx, system(env), c); err != nil {
			return err
		}
	}
	return w.t.power(ctx, w.p.On)
}

func (w *power) Verify(ctx context.Context, env *operation.Env) error {
	var err error
	for range 20 { // the service needs a moment
		var v View
		if v, err = system(env).Look(ctx); err == nil {
			if v.Active != w.p.On {
				err = errors.New("the firewall did not change its state")
			} else {
				err = v.holds(w.edits)
			}
		}
		if err == nil {
			return nil
		}
		time.Sleep(pause)
	}
	return err
}

var pause = time.Second / 2

func (w *power) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	return restore(ctx, env, ref, !w.p.On)
}
func (w *power) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return undone(ctx, env, !w.p.On)
}

// AtStart corrects what the computer is about to start: it decided that before
// the old files returned. UFW reads its state from a file later.
func (w *power) AtStart(ctx context.Context, env *operation.Env) error {
	if w.p.Tool != Firewalld || os.Geteuid() != 0 {
		return nil
	}
	verb := "stop"
	if !w.p.On {
		verb = "start"
	}
	if err := run(ctx, system(env), []string{"systemctl", "daemon-reload"}); err != nil {
		return err
	}
	return run(ctx, system(env), []string{"systemctl", verb, "--no-block", "firewalld.service"})
}

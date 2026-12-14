package firewall

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/operation"
)

// Part is a change of the rules inside another operation, such as opening a
// port for a service. It does nothing while no firewall is switched on.
type Part struct {
	Before, After View

	t     tool
	edits []Edit
	cmds  [][]string
}

// NewPart asks edits for changes of the present rules. Rules that are there
// already are left out, and so are removals of those that are gone.
func NewPart(ctx context.Context, env *operation.Env, edits func(View) ([]Edit, error)) (*Part, error) {
	s := system(env)
	v, err := s.Look(ctx)
	if err != nil {
		return nil, fmt.Errorf("the firewall cannot be read: %w", err)
	}
	x := &Part{Before: v, After: v}
	if !v.Active {
		return x, nil
	}
	l, err := edits(v)
	if err != nil {
		return nil, err
	}
	for _, e := range l {
		if err := e.Rule.validate(); err != nil {
			return nil, err
		}
		there := slices.ContainsFunc(v.Rules, func(r Rule) bool {
			return r.same(e.Rule) && r.Action == e.Rule.Action && r.Family == "" && r.Special == ""
		})
		if there != e.Remove || slices.ContainsFunc(x.edits, func(o Edit) bool {
			return o.Remove == e.Remove && o.Rule.Action == e.Rule.Action && o.Rule.same(e.Rule)
		}) {
			continue
		}
		if err := v.fits(e); err != nil {
			return nil, err
		}
		x.edits = append(x.edits, e)
	}
	if len(x.edits) > 0 {
		x.t, x.After = s.tool(ctx), v.with(x.edits)
		x.cmds = x.t.commands(x.edits, true)
	}
	return x, nil
}

// Changes tells whether there is anything to do.
func (x *Part) Changes() bool { return len(x.edits) > 0 }

// Into adds the changes to the plan of the whole operation.
func (x *Part) Into(env *operation.Env, p *operation.Plan) {
	if !x.Changes() {
		return
	}
	for _, e := range x.edits {
		what := map[string]string{Allow: "allow", Deny: "block", Limit: "allow, but limit attempts"}[e.Rule.Action]
		if e.Remove {
			what = "remove rule (" + what + ")"
		}
		detail := ""
		if len(x.Before.Zones) > 1 {
			detail = "zone " + e.Rule.Zone
		}
		p.Changes = append(p.Changes, operation.Change{Subject: "Firewall: " + e.Rule.String(), Action: what, Detail: detail})
	}
	state, undo := p.State, p.Undo
	finish(env, p, x.t, x.Before, x.cmds, x.edits)
	p.State, p.Undo = operation.Fingerprint(state, p.State), undo
}

// Apply changes the rules.
func (x *Part) Apply(ctx context.Context, env *operation.Env) error {
	for _, c := range x.cmds {
		if err := run(ctx, system(env), c); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks that the rules are as wanted.
func (x *Part) Verify(ctx context.Context, env *operation.Env) error {
	if !x.Changes() {
		return nil
	}
	v, err := system(env).Look(ctx)
	if err != nil {
		return err
	}
	if !v.Active || v.Tool != x.t.name() {
		return errors.New("the firewall changed its state")
	}
	return v.holds(x.edits)
}

// Undo has the firewall use its files after they came back from a backup. It
// does nothing if the backup holds none, which means that no rule was changed.
func Undo(ctx context.Context, env *operation.Env, ref string) error {
	m, err := env.Backups.Load(ref)
	if err != nil {
		return err
	}
	t := system(env).toolOf(m.Roots)
	if t == nil {
		return nil
	}
	if err := t.reload(ctx, true); err != nil {
		return err
	}
	return undone(ctx, env, true)
}

// ZoneOf is the zone of firewalld that a link belongs to, or "" if it has none
// of its own.
func ZoneOf(ctx context.Context, env *operation.Env, link string) string {
	if link == "" {
		return ""
	}
	out, err := system(env).out(ctx, "firewall-cmd", "--get-zone-of-interface="+link)
	if z := strings.TrimSpace(out); err == nil && nameRE.MatchString(z) {
		return z
	}
	return ""
}

// Like makes the rules for a new TCP port the same as those for another one.
func (v View) Like(old, port int) (out []Edit) {
	n := strconv.Itoa(port)
	for _, r := range v.Rules {
		if len(r.Ports) == 0 || r.Fixed() != "" || r.Proto == "udp" || !holdsPort(r, old) || holdsPort(r, port) {
			continue
		}
		r.Ports, r.Proto, r.Service, r.Comment = []string{n}, "tcp", "", ""
		if v.Tool == UFW {
			r.Comment = "DAST: like port " + strconv.Itoa(old)
		}
		out = append(out, Edit{Rule: r})
	}
	return
}

// Only lists the rules that are about this TCP port and nothing else. Rules
// for several ports stay.
func (v View) Only(port int) (out []Edit, stay []string) {
	for _, r := range v.Rules {
		if len(r.Ports) == 0 || r.Proto == "udp" || !holdsPort(r, port) {
			continue
		}
		if lo, hi, _ := ports(r.Ports[0]); r.Fixed() != "" || len(r.Ports) > 1 || lo != hi || r.Proto != "tcp" {
			stay = append(stay, r.String())
			continue
		}
		out = append(out, Edit{Rule: r, Remove: true})
	}
	return
}

func holdsPort(r Rule, port int) bool {
	return slices.ContainsFunc(r.Ports, func(s string) bool {
		lo, hi, err := ports(s)
		return err == nil && port >= lo && port <= hi
	})
}

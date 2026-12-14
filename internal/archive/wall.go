package archive

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/sshd"
)

// door is the way in over SSH: the ports of the server and the firewall.
type door struct {
	ports []int
	wall  firewall.View
}

// shut lists the ports that nobody can reach any more. The automatic return
// helps only a person who tries a new login; whoever confirms from an old
// session would find out later.
func (was door) shut(now door) (out []int) {
	open := func(d door) bool {
		return slices.ContainsFunc(d.ports, func(p int) bool { return !d.wall.Closed(p, "tcp") })
	}
	if open(was) && !open(now) {
		return now.ports
	}
	for _, p := range now.ports {
		if now.wall.Closed(p, "tcp") && !was.wall.Closed(p, "tcp") {
			out = append(out, p)
		}
	}
	return
}

func portWords(l []int) string {
	var s []string
	for _, p := range l {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ", ")
}

// guarded tells whether the area can close the way in.
func (r *restore) guarded(env *operation.Env) bool {
	return (r.area.ID == "ssh" || r.area.ID == "firewall") && has(env, "sshd")
}

// after is the file system as it will be. Links count as missing.
func (r *restore) after(env *operation.Env) map[string][]byte {
	m := map[string][]byte{}
	for _, s := range r.steps {
		m[s.path] = nil
		if s.want.kind == File {
			m[s.path] = append([]byte{}, s.want.b...)
		}
	}
	for _, g := range r.gone {
		m[g] = nil
	}
	return m
}

// foresee warns when the files would close the way in. Both firewalls are read
// from files, so the plan can know this before anything is written.
func (r *restore) foresee(ctx context.Context, env *operation.Env, p *operation.Plan) error {
	r.named = nil
	if r.area.ID != "ssh" && r.area.ID != "firewall" {
		return nil
	}
	now, err := firewall.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return fmt.Errorf("the firewall cannot be read: %w", err)
	}
	r.before = door{guard.SSHPorts(env.FS), now}
	fs := env.FS.With(r.after(env))
	then, err := firewall.System{FS: fs, Run: env.Run}.Look(ctx)
	if err != nil {
		return nil // Verify looks at the result
	}
	if now.Active && !then.Active {
		p.Warnings = append(p.Warnings, "the firewall is on now, and the files from the backup switch it off. Every port of this computer can then be reached")
	}
	if !r.guarded(env) {
		return nil
	}
	if r.named = r.before.shut(door{guard.SSHPorts(fs), then}); len(r.named) > 0 {
		p.Warnings = append(p.Warnings, "AFTER THIS NOBODY CAN LOG IN OVER SSH ON PORT "+portWords(r.named)+": the firewall will be closed for it. Your present session goes on, so it does not show this. Confirm only after a new login has worked")
	}
	return nil
}

// reachable fails if the way in is closed and the plan did not say so.
func (r *restore) reachable(ctx context.Context, env *operation.Env) error {
	if !r.guarded(env) || !sshd.InUse(ctx, env) {
		return nil
	}
	cfg, err := sshd.Effective(ctx, env, "")
	if err != nil {
		return err
	}
	v, err := firewall.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return errors.Join(errors.New("the firewall cannot be read after the change"), err)
	}
	l := slices.DeleteFunc(r.before.shut(door{cfg.Ports(), v}), func(p int) bool { return slices.Contains(r.named, p) })
	if len(l) > 0 {
		return fmt.Errorf("nobody could log in over SSH on port %s any more, because the firewall is closed for it", portWords(l))
	}
	return nil
}

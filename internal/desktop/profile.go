package desktop

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Profile describes the desktops of a computer, so that another one can be set
// up in the same way. It holds nothing about people.
type Profile struct {
	Format   int              `json:"format"`
	Desktops []ProfileDesktop `json:"desktops"`
	// Manager is the default login manager, "" if there is none.
	Manager string `json:"login_manager,omitempty"`
	Session string `json:"default_session,omitempty"`
	Type    string `json:"session_type,omitempty"`
	Start   string `json:"start"` // Graphical or Text
}

// ProfileDesktop is one desktop with the parts beyond the required ones.
type ProfileDesktop struct {
	ID         string   `json:"id"`
	Components []string `json:"components,omitempty"`
}

const profileFormat = 1

// MaxProfile limits profile files.
const MaxProfile = 256 << 10

var sessionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)

// ProfileOf describes this computer.
func ProfileOf(v View) Profile {
	p := Profile{Format: profileFormat, Desktops: []ProfileDesktop{}, Session: v.DefaultSession, Start: Text}
	for _, s := range v.All {
		if s.State != Installed {
			continue
		}
		d := ProfileDesktop{ID: s.ID}
		for _, c := range s.Choices {
			if c.Installed && c.Level != Required && !slices.Contains(d.Components, c.Package) {
				d.Components = append(d.Components, c.Package)
			}
		}
		p.Desktops = append(p.Desktops, d)
	}
	if dm, ok := v.Default(); ok {
		p.Manager = dm.Name
		if v.Graphical {
			p.Start = Graphical
		}
	}
	if x, err := v.Session(p.Session, ""); err == nil {
		p.Type = x.Type
	} else {
		p.Session = ""
	}
	return p
}

// ParseProfile reads and checks a profile, which may come from anywhere.
func ParseProfile(b []byte) (Profile, error) {
	if len(b) > MaxProfile {
		return Profile{}, errors.New("the file is too large for a profile")
	}
	p, err := operation.Decode[Profile](b)
	if err != nil {
		return p, err
	}
	switch {
	case p.Format != profileFormat:
		return p, fmt.Errorf("this is not a desktop profile that this version of DAST knows (format %d)", p.Format)
	case p.Start != Graphical && p.Start != Text:
		return p, fmt.Errorf("unknown way to start %q", p.Start)
	case len(p.Desktops) > 30:
		return p, errors.New("the profile has too many desktops")
	case p.Session != "" && !sessionRE.MatchString(p.Session):
		return p, fmt.Errorf("invalid session %q", p.Session)
	case p.Type != "" && p.Type != "x11" && p.Type != "wayland":
		return p, fmt.Errorf("unknown session type %q", p.Type)
	}
	if _, ok := managerByName(p.Manager); p.Manager != "" && !ok {
		return p, fmt.Errorf("unknown login manager %q", p.Manager)
	}
	for _, d := range p.Desktops {
		if !slices.ContainsFunc(Catalog(), func(c Definition) bool { return c.ID == d.ID }) {
			return p, fmt.Errorf("unknown desktop %q", d.ID)
		}
		if len(d.Components) > 100 {
			return p, errors.New("the profile has too many components")
		}
		for _, n := range d.Components {
			if err := packages.ValidName(n); err != nil {
				return p, err
			}
		}
	}
	return p, nil
}

// ProfileStep is one operation on the way to a profile.
type ProfileStep struct {
	Label, Detail, Operation string
	Params                   any
}

// Steps compares the profile with this computer. Nothing is ever removed for a
// profile. notes tells what cannot be done here.
func (p Profile) Steps(v View) (steps []ProfileStep, notes []string) {
	add := func(label, detail, op string, params any) {
		steps = append(steps, ProfileStep{label, detail, op, params})
	}
	for _, d := range p.Desktops {
		s, err := v.Get(d.ID)
		if err != nil || s.State == Unavailable || len(s.Missing()) > 0 && s.State != Installed {
			notes = append(notes, d.ID+" is not offered by the package sources")
			continue
		}
		var want []string
		for _, n := range d.Components {
			// The same part can have another name in this distribution.
			i := slices.IndexFunc(s.Choices, func(c Choice) bool { return slices.Contains(c.Any, n) || c.Package == n })
			if i < 0 || s.Choices[i].Package == "" {
				notes = append(notes, n+" is not available")
			} else if !s.Choices[i].Installed {
				want = append(want, s.Choices[i].Package)
			}
		}
		if s.State != Installed || len(want) > 0 {
			add("Install "+s.Name, fmt.Sprintf("with %d additional parts", len(want)), InstallID, InstallParams{ID: s.ID, Components: want})
		}
	}
	dm, has := v.Default()
	if p.Manager != "" && (!has || dm.Name != p.Manager) {
		m, _ := v.Manager(p.Manager)
		switch {
		case m.Installed:
			add("Use "+m.Label, "login manager, from the next start on", ManagerID, ManagerParams{Name: m.Name})
		case m.Available():
			x := InstallParams{Manager: m.Name}
			if !has {
				x.Start = p.Start
			}
			add("Install "+m.Label, "login manager", InstallID, x)
		default:
			notes = append(notes, m.Label+" is not available")
		}
	}
	if p.Session != "" && p.Session != v.DefaultSession && has {
		if err := selectable(v, dm, p.Session, p.Type); err == nil {
			add("Set the default session "+p.Session, p.Type, DefaultID, DefaultParams{Session: p.Session, Type: p.Type})
		}
	}
	if g := p.Start == Graphical; has && g != v.Graphical {
		d := "text console"
		if g {
			d = "login screen"
		}
		add("Change the start of the computer", d, StartID, StartParams{Graphical: g})
	}
	return steps, notes
}

// Entailed finds the optional parts of a desktop that come with the required
// ones in any case. by names a package that depends on each.
func Entailed(ctx context.Context, a packages.APT, s Status) (parts []string, by map[string]string, err error) {
	args := []string{"--no-install-recommends", "install", "--"}
	for _, c := range s.Choices {
		if c.Level == Required && c.Package != "" {
			args = append(args, c.Package)
		}
	}
	steps, err := a.Simulate(ctx, args...)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	for _, x := range steps {
		if x.Action == "install" {
			names = append(names, x.Name)
		}
	}
	for _, c := range s.Choices {
		if c.Level != Required && slices.Contains(names, c.Package) {
			parts = append(parts, c.Package)
		}
	}
	by = map[string]string{}
	if len(parts) == 0 {
		return nil, by, nil
	}
	r, err := a.Run.Run(ctx, execx.Cmd{Name: "apt-cache", Args: append([]string{"depends", "--no-recommends", "--no-suggests", "--no-conflicts", "--no-breaks", "--no-replaces", "--no-enhances", "--"}, names...)})
	if err != nil {
		return nil, nil, err
	}
	cur := ""
	for _, l := range strings.Split(r.Stdout, "\n") {
		if l != "" && l[0] != ' ' {
			cur = strings.TrimSpace(l)
			continue
		}
		if _, n, ok := strings.Cut(l, "Depends: "); ok && slices.Contains(parts, n) && by[n] == "" {
			by[n] = cur
		}
	}
	return parts, by, nil
}

// ManagersGone lists the installed login managers that would be removed along
// with packages.
func ManagersGone(ctx context.Context, a packages.APT, v View, names []string) ([]string, error) {
	steps, err := a.Simulate(ctx, append([]string{"remove", "--"}, names...)...)
	var out []string
	for _, s := range steps {
		if m, err := v.Manager(s.Name); err == nil && m.Installed && (s.Action == "remove" || s.Action == "purge") {
			out = append(out, s.Name)
		}
	}
	return out, err
}

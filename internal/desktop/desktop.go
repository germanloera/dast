// Package desktop installs, selects and removes graphical desktop environments
// and the login managers that start them.
package desktop

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	data "github.com/germanloera/dast/data/desktops"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Levels of a component.
const (
	Required = "required" // no working session without it
	Standard = "standard" // part of the normal selection
	Optional = "optional"
)

// Component is one part of a desktop, under the package names it has in
// different distributions. An installed one is preferred, then the first.
type Component struct {
	Kind  string   `json:"kind"`
	Level string   `json:"level"`
	Any   []string `json:"any"`
	Note  string   `json:"note,omitempty"`
	// With limits the component to distributions that offer this package, and
	// Without to those that do not.
	With    string `json:"with,omitempty"`
	Without string `json:"without,omitempty"`
}

// Definition describes a desktop environment. It is data only.
type Definition struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Sessions are the names of its session files.
	Sessions []string `json:"sessions"`
	// Process runs while somebody uses the desktop.
	Process []string `json:"process"`
	// Programs must exist, or the session cannot work.
	Programs []string `json:"programs"`
	// Needs lists programs that single sessions need in addition.
	Needs      map[string][]string `json:"needs,omitempty"`
	Managers   []string            `json:"managers"`
	Components []Component         `json:"components"`
	Notes      []string            `json:"notes,omitempty"`
}

// Kinds names the kinds of components in the order they are shown.
var Kinds = []struct{ ID, Label string }{
	{"session", "Session"}, {"window", "Window manager"}, {"panel", "Panel"}, {"shell", "Desktop"}, {"settings", "Settings"},
	{"files", "File manager"}, {"terminal", "Terminal"}, {"launcher", "Launcher"}, {"network", "Network"}, {"bluetooth", "Bluetooth"},
	{"sound", "Sound"}, {"power", "Power"}, {"notifications", "Notifications"}, {"lock", "Screen lock"}, {"polkit", "Password questions"},
	{"keyring", "Password store"}, {"storage", "Drives"}, {"screenshot", "Screenshots"}, {"clipboard", "Clipboard"}, {"archive", "Archives"},
	{"theme", "Appearance"}, {"icons", "Icons"}, {"fonts", "Fonts"}, {"accessibility", "Accessibility"}, {"apps", "Programs"},
	{"display", "Display server"}, {"x11", "X11"}, {"bus", "Session bus"}, {"greeter", "Login screen"},
}

// KindLabel returns the name of a kind for people.
func KindLabel(id string) string {
	for _, k := range Kinds {
		if k.ID == id {
			return k.Label
		}
	}
	return id
}

// common kinds are infrastructure that other software may use as well. They
// are only removed by name if DAST is known to have installed them.
var common = []string{"display", "bus", "fonts", "icons", "accessibility", "network", "bluetooth", "storage", "keyring", "sound"}

var idRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

func (d Definition) validate() error {
	switch {
	case !idRE.MatchString(d.ID):
		return fmt.Errorf("invalid ID %q", d.ID)
	case d.Name == "" || d.Description == "" || len(d.Sessions) == 0 || len(d.Process) == 0 || len(d.Programs) == 0 || len(d.Managers) == 0:
		return errors.New("a field is missing")
	case len(d.Components) == 0 || d.Components[0].Kind != "session" || d.Components[0].Level != Required:
		return errors.New("the first component must be the session")
	}
	for _, m := range d.Managers {
		if _, ok := managerByName(m); !ok {
			return fmt.Errorf("unknown login manager %q", m)
		}
	}
	for _, c := range d.Components {
		if KindLabel(c.Kind) == c.Kind {
			return fmt.Errorf("unknown kind %q", c.Kind)
		}
		if !slices.Contains([]string{Required, Standard, Optional}, c.Level) || len(c.Any) == 0 {
			return fmt.Errorf("%s %v: no level or package", c.Kind, c.Any)
		}
		for _, n := range append(slices.Clone(c.Any), c.With, c.Without) {
			if n != "" {
				if err := packages.ValidName(n); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Catalog returns all desktops DAST knows, by name.
func Catalog() []Definition {
	files, _ := fs.Glob(data.FS, "*.json")
	var out []Definition
	for _, f := range files {
		b, err := data.FS.ReadFile(f)
		if err == nil {
			var d Definition
			if d, err = operation.Decode[Definition](b); err == nil {
				err = d.validate()
			}
			if err == nil && d.ID+".json" != f {
				err = errors.New("the ID does not match the file name")
			}
			out = append(out, d)
		}
		if err != nil {
			panic(f + ": " + err.Error()) // checked by the tests
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// Choice is a component applied to this computer.
type Choice struct {
	Component
	Package   string // "" if nothing is available
	Installed bool
}

// State says what can be said about a desktop without starting it.
type State string

// States.
const (
	Installed   State = "installed"
	Incomplete  State = "incomplete"
	Available   State = "available"
	Unavailable State = "not available"
)

// Status is a desktop applied to this computer.
type Status struct {
	Definition
	Choices  []Choice
	Sessions []detection.DesktopSession
	State    State
	Problems []string
	// Users have the desktop running at the moment.
	Users []string
}

// Usable returns the sessions that can be started.
func (s Status) Usable() []detection.DesktopSession {
	var out []detection.DesktopSession
	for _, x := range s.Sessions {
		if x.Usable {
			out = append(out, x)
		}
	}
	return out
}

// first returns the session to offer first: the order in the catalog counts.
func (s Status) first() (detection.DesktopSession, bool) {
	for _, id := range s.Definition.Sessions {
		for _, x := range s.Usable() {
			if x.ID == id {
				return x, true
			}
		}
	}
	return detection.DesktopSession{}, false
}

// Missing lists required components the repositories do not offer.
func (s Status) Missing() []string { return missing(s.Choices) }

func missing(l []Choice) []string {
	var out []string
	for _, c := range l {
		if c.Level == Required && c.Package == "" {
			out = append(out, strings.Join(c.Any, " or "))
		}
	}
	return out
}

// ManagerStatus is a login manager applied to this computer.
type ManagerStatus struct {
	Manager
	Choices   []Choice
	Installed bool
	Default   bool
	Running   bool
}

// Available reports whether it can be installed.
func (m ManagerStatus) Available() bool { return len(m.Choices) > 0 && len(missing(m.Choices)) == 0 }

// View is everything about graphical sessions on this computer.
type View struct {
	detection.Desktop
	All      []Status
	Managers []ManagerStatus
	// Other are sessions of no known desktop, such as plain window managers.
	Other   []detection.DesktopSession
	Systemd bool
	// Graphical reports whether the computer is set to start with a login
	// screen. It also needs a default login manager.
	Graphical bool
	installed map[string]packages.Installed
}

// Get returns a desktop by ID.
func (v View) Get(id string) (Status, error) {
	for _, s := range v.All {
		if s.ID == id {
			return s, nil
		}
	}
	return Status{}, fmt.Errorf("unknown desktop %q", id)
}

// Manager returns a login manager by name.
func (v View) Manager(name string) (ManagerStatus, error) {
	for _, m := range v.Managers {
		if m.Name == name {
			return m, nil
		}
	}
	return ManagerStatus{}, fmt.Errorf("unknown login manager %q", name)
}

// Default returns the login manager that the computer starts, if any.
func (v View) Default() (ManagerStatus, bool) {
	for _, m := range v.Managers {
		if m.Default && m.Installed {
			return m, true
		}
	}
	return ManagerStatus{}, false
}

// Session finds a session by name and type. The type may be empty.
func (v View) Session(id, typ string) (detection.DesktopSession, error) {
	var found *detection.DesktopSession
	for _, s := range v.Sessions {
		if s.ID == id && (typ == "" || s.Type == typ) && (found == nil || s.Usable && !found.Usable) {
			found = &s
		}
	}
	if found == nil {
		return detection.DesktopSession{}, fmt.Errorf("there is no session %q", id)
	}
	return *found, nil
}

// OwnerOf returns the desktop a session belongs to.
func (v View) OwnerOf(session string) (Status, bool) {
	for _, s := range v.All {
		if slices.Contains(s.Definition.Sessions, session) {
			return s, true
		}
	}
	return Status{}, false
}

// Graphics lists the people with a graphical session, except the login
// screen itself. Sessions started from a text console are included.
func (v View) Graphics() []string {
	var out []string
	for _, s := range v.All {
		out = append(out, s.Users...)
	}
	for _, l := range v.Logins {
		if l.Type == "x11" || l.Type == "wayland" || l.Type == "mir" {
			out = append(out, l.User)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Read examines the computer. It needs no administrator rights.
func Read(ctx context.Context, run execx.Runner, f fsx.FS) (View, error) {
	d, check := detection.ReadDesktop(ctx, &detection.Host{FS: f, Run: run})
	v := View{Desktop: d, Systemd: f.Exists("/run/systemd/system")}
	if check.Status == detection.Unknown {
		return v, errors.New(strings.Join(check.Notes, "; "))
	}
	a := packages.APT{Run: run, FS: f}
	defs := Catalog()
	var names []string
	note := func(l []Component) {
		for _, c := range l {
			names = append(names, c.Any...)
			for _, n := range []string{c.With, c.Without} {
				if n != "" {
					names = append(names, n)
				}
			}
		}
	}
	for _, d := range defs {
		note(d.Components)
	}
	for _, m := range managers {
		note(m.Components)
	}
	slices.Sort(names)
	pol, err := a.Policies(ctx, slices.Compact(names)...)
	if err != nil {
		return v, err
	}
	if v.installed, err = a.Installed(ctx); err != nil {
		return v, err
	}
	offered := func(n string) bool { return pol[n].Candidate != "" || v.installed[n].Ready() }
	resolve := func(l []Component) []Choice {
		var out []Choice
		for _, c := range l {
			if c.With != "" && !offered(c.With) || c.Without != "" && offered(c.Without) {
				continue
			}
			x := Choice{Component: c}
			for _, n := range c.Any {
				if v.installed[n].Ready() {
					x.Package, x.Installed = n, true
					break
				}
				if x.Package == "" && offered(n) {
					x.Package = n
				}
			}
			out = append(out, x)
		}
		return out
	}

	has := func(tool string) bool { _, err := run.Look(tool); return err == nil }
	running := processes(f)
	for i, s := range v.Sessions {
		for _, d := range defs {
			for _, p := range d.Needs[s.ID] {
				if s.Usable && !has(p) {
					v.Sessions[i].Usable, v.Sessions[i].Problem = false, p+" is missing"
				}
			}
		}
	}
	known := map[string]bool{aliasSession: true} // an alias for whatever is the system's X session
	for _, d := range defs {
		s := Status{Definition: d, Choices: resolve(d.Components)}
		for _, x := range v.Sessions {
			if slices.Contains(d.Sessions, x.ID) {
				s.Sessions = append(s.Sessions, x)
				known[x.ID] = true
				if !x.Usable {
					s.Problems = append(s.Problems, fmt.Sprintf("session %s (%s): %s", x.ID, x.Type, x.Problem))
				}
			}
		}
		var gone []string
		for _, p := range d.Programs {
			if !has(p) {
				gone = append(gone, p+" is missing")
			}
		}
		core := s.Choices[0].Installed
		switch {
		case len(s.Usable()) > 0 && len(gone) == 0:
			s.State = Installed
		case len(s.Sessions) > 0 || core:
			s.State = Incomplete
			if len(s.Sessions) == 0 {
				s.Problems = append(s.Problems, "it has no session file")
			}
			s.Problems = append(s.Problems, gone...)
		case len(s.Missing()) == 0:
			s.State = Available
		default:
			s.State = Unavailable
		}
		for _, p := range running {
			if slices.ContainsFunc(d.Process, func(n string) bool { return p.name == n[:min(len(n), 15)] }) && !slices.Contains(s.Users, p.user) {
				s.Users = append(s.Users, p.user)
			}
		}
		v.All = append(v.All, s)
	}
	for _, s := range v.Sessions {
		if !known[s.ID] {
			v.Other = append(v.Other, s)
		}
	}
	for _, m := range managers {
		s := ManagerStatus{Manager: m, Choices: resolve(m.Components)}
		for _, x := range d.DisplayManagers {
			if x.Name == m.Name {
				s.Installed, s.Default, s.Running = true, x.Default, x.Running
			}
		}
		v.Managers = append(v.Managers, s)
	}
	v.Graphical = d.GraphicalBoot == "yes"
	if !v.Systemd {
		v.Graphical = sysvStarts(ctx, run, f, v)
	}
	return v, nil
}

type process struct{ name, user string }

// processes lists what people run. Accounts of the system, such as those of
// login screens, are left out.
func processes(f fsx.FS) []process {
	names := map[string]string{}
	for _, l := range strings.Split(f.ReadString("/etc/passwd"), "\n") {
		if p := strings.Split(l, ":"); len(p) > 2 {
			names[p[2]] = p[0]
		}
	}
	var out []process
	for _, p := range f.Glob("/proc/[0-9]*/status") {
		var x process
		for _, l := range strings.Split(f.ReadString(p), "\n") {
			k, v, _ := strings.Cut(l, ":")
			switch k {
			case "Name":
				x.name = strings.TrimSpace(v)
			case "Uid":
				if u := strings.Fields(v); len(u) > 0 {
					if n, err := strconv.Atoi(u[0]); err == nil && (n == 0 || n >= 1000 && n < 60000 || n > 65535) {
						if x.user = names[u[0]]; x.user == "" {
							x.user = "uid " + u[0]
						}
					}
				}
			}
		}
		if x.name != "" && x.user != "" {
			out = append(out, x)
		}
	}
	return out
}

func base(p string) string { return path.Base(strings.TrimSpace(p)) }

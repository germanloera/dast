package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/germanloera/dast/internal/desktop"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/ui"
)

func (a *App) desktopView() (desktop.View, bool) {
	return load(a, "Examining desktops", func(ctx context.Context) (desktop.View, error) { return desktop.Read(ctx, a.Host.Run, a.Host.FS) })
}

// menuItems collects entries together with what they do.
type menuItems struct {
	items []ui.Item
	act   []func()
}

func (m *menuItems) add(label, detail string, f func()) {
	m.items, m.act = append(m.items, ui.Item{Label: label, Detail: detail}), append(m.act, f)
}

func (a *App) choose(title, intro string, m menuItems) bool {
	n, ok := a.UI.Menu(title, intro, m.items, "Back")
	if ok {
		m.act[n]()
	}
	return ok
}

func (a *App) desktops() {
	for {
		v, ok := a.desktopView()
		if !ok {
			return
		}
		var have []string
		for _, s := range v.All {
			if s.State == desktop.Installed {
				have = append(have, s.Name)
			}
		}
		dm, has := v.Default()
		login := "none"
		if has {
			login = dm.Label
		}
		var m menuItems
		m.add("Overview", "desktops, sessions and login manager", func() { a.UI.Show(desktopDocument(v)) })
		m.add("Install Desktop Environment", "minimal by default", func() { a.installDesktop(v) })
		m.add("Set Default Desktop Environment", "now "+orDash(v.DefaultSession), func() { a.defaultDesktop(v) })
		m.add("Launch Desktop for This Session", "once, without changing defaults", func() { a.launchDesktop(v) })
		m.add("Login Managers", login, func() { a.loginManagers() })
		if v.Graphical && has {
			m.add("Disable Graphical Startup", "start with a text console", func() { a.change(desktop.StartID, "Disable", desktop.StartParams{}) })
		} else {
			m.add("Enable Graphical Startup", "start with the login screen", func() { a.change(desktop.StartID, "Enable", desktop.StartParams{Graphical: true}) })
		}
		if has && dm.Running {
			m.add("Stop Graphics Now", "ends the login screen and its sessions", func() {
				a.change(services.ChangeID, "Stop", services.Params{Name: serviceOf(dm.Name), Action: services.Stop})
			})
		} else if has {
			m.add("Start Graphics Now", "shows the login screen", func() {
				a.change(services.ChangeID, "Start", services.Params{Name: serviceOf(dm.Name), Action: services.Start})
			})
		}
		m.add("Remove Desktop Environment", "", func() { a.removeDesktop(v) })
		m.add("Profiles", "export or import this selection", func() { a.desktopProfiles(v) })
		starts := "The computer starts with a text console."
		if v.Graphical && has {
			starts = "The computer starts with the login screen."
		}
		if !a.choose("Desktop Environment Manager", "Installed: "+orNoneText(have)+". "+starts, m) {
			return
		}
	}
}

// serviceOf returns the name of the service of a login manager.
func serviceOf(name string) string {
	if name == "gdm3" {
		return "gdm" // systemd knows gdm3 only as another name
	}
	return name
}

func orNoneText(l []string) string {
	if len(l) == 0 {
		return "no desktop"
	}
	return strings.Join(l, ", ")
}

func sessionLabel(s detection.DesktopSession) string {
	t := "X11"
	if s.Type == "wayland" {
		t = "Wayland"
	}
	if strings.Contains(s.Name, t) {
		return s.Name
	}
	return s.Name + " - " + t
}

func desktopDocument(v desktop.View) ui.Document {
	var b ui.Block
	dm, has := v.Default()
	name := "none"
	if has {
		name = dm.Label
		if dm.Running {
			name += " (running)"
		}
	}
	b.Add("Login manager", "%s", name)
	start := "text console"
	if v.Graphical && has {
		start = "login screen"
	}
	b.Add("The computer starts with", "%s", start)
	def := "not set"
	if v.DefaultSession != "" {
		def = v.DefaultSession + " (from " + v.DefaultSource + ")"
	}
	b.Add("Default session", "%s", def)
	b.Add("Display servers", "%s", orDash(strings.Join(v.DisplayServers, ", ")))
	b.Add("In use by", "%s", orDash(strings.Join(v.Graphics(), ", ")))

	d := ui.Block{Heading: "Desktops", Headers: []string{"Desktop", "State", "Sessions", "Parts", "In use by"}}
	probs := ui.Block{Heading: "Problems"}
	for _, s := range v.All {
		if s.State != desktop.Installed && s.State != desktop.Incomplete {
			continue
		}
		n := 0
		for _, c := range s.Choices {
			if c.Installed {
				n++
			}
		}
		var types []string
		for _, x := range s.Usable() {
			types = append(types, x.ID+" ("+x.Type+")")
		}
		d.Rows = append(d.Rows, []string{s.Name, string(s.State), orDash(strings.Join(types, ", ")), fmt.Sprintf("%d of %d", n, len(s.Choices)), orDash(strings.Join(s.Users, ", "))})
		for _, p := range s.Problems {
			probs.Add(s.Name, "%s", p)
		}
	}
	o := ui.Block{Heading: "Other sessions", Headers: []string{"Session", "Type", "Usable"}}
	for _, s := range v.Other {
		u := "yes"
		if !s.Usable {
			u = s.Problem
		}
		o.Rows = append(o.Rows, []string{s.Name, s.Type, u})
	}
	l := ui.Block{Heading: "People logged in", Headers: []string{"User", "Type", "Desktop", "Screen"}}
	for _, x := range v.Logins {
		l.Rows = append(l.Rows, []string{x.User, orDash(x.Type), orDash(x.Desktop), orDash(x.Seat)})
	}
	return ui.Document{Title: "Desktops on this computer", Blocks: nonEmpty(b, d, probs, o, l)}
}

// pickDesktop lets the user choose among the desktops that fit.
func (a *App) pickDesktop(v desktop.View, title, intro string, fits func(desktop.Status) bool, detail func(desktop.Status) string) (desktop.Status, bool) {
	var l []desktop.Status
	var items []ui.Item
	for _, s := range v.All {
		if fits(s) {
			l, items = append(l, s), append(items, ui.Item{Label: s.Name, Detail: detail(s)})
		}
	}
	if len(l) == 0 {
		a.message(title, "There is no desktop to choose here.")
		return desktop.Status{}, false
	}
	n, ok := a.UI.Menu(title, intro, items, "Back")
	if !ok {
		return desktop.Status{}, false
	}
	return l[n], true
}

func (a *App) installDesktop(v desktop.View) {
	s, ok := a.pickDesktop(v, "Install Desktop Environment", "Several desktops can be installed side by side. None is removed for another.",
		func(desktop.Status) bool { return true }, func(s desktop.Status) string { return fmt.Sprintf("%-13s %s", s.State, s.Description) })
	if !ok {
		return
	}
	if s.State == desktop.Unavailable {
		a.message(s.Name, append([]string{"The package sources of this computer do not offer it. Missing: " + strings.Join(s.Missing(), ", ") + "."}, s.Notes...)...)
		return
	}
	var m menuItems
	m.add("Minimal", "only what a working session needs", func() { a.installMode(v, s, desktop.Required) })
	m.add("Custom", "choose every part", func() { a.installMode(v, s, "") })
	m.add("Standard", "the usual selection of this desktop", func() { a.installMode(v, s, desktop.Standard) })
	m.add("Details", "parts, sessions and limits", func() { a.UI.Show(catalogDocument(s)) })
	a.choose("Install "+s.Name, "Recommended extra packages are never installed along. The next screens show every package before anything happens.", m)
}

func catalogDocument(s desktop.Status) ui.Document {
	var b, n ui.Block
	b.Add("Desktop", "%s", s.Name)
	b.Add("Description", "%s", s.Description)
	b.Add("On this computer", "%s", s.State)
	var sess []string
	for _, x := range s.Sessions {
		sess = append(sess, x.ID+" ("+x.Type+")")
	}
	if len(sess) == 0 {
		sess = []string{"shown after the installation"}
	}
	b.Add("Sessions", "%s", strings.Join(sess, ", "))
	b.Add("Suitable login managers", "%s; others usually work too", strings.Join(s.Definition.Managers, ", "))
	t := ui.Block{Heading: "Parts", Headers: []string{"Part", "Package", "Needed", "State"}}
	for _, c := range s.Choices {
		name, state := c.Package, "available"
		if c.Installed {
			state = "installed"
		}
		if name == "" {
			name, state = strings.Join(c.Any, " or "), "not available here"
		}
		t.Rows = append(t.Rows, []string{desktop.KindLabel(c.Kind), name, c.Level, state})
	}
	n.Heading = "Good to know"
	for _, x := range s.Notes {
		n.Add("-", "%s", x)
	}
	return ui.Document{Title: s.Name, Blocks: nonEmpty(b, t, n)}
}

// installMode collects the parts for a mode; "" lets the user choose.
func (a *App) installMode(v desktop.View, s desktop.Status, mode string) {
	p := desktop.InstallParams{ID: s.ID}
	if mode == "" {
		parts, needed, ok := a.neededBy(s)
		if !ok {
			return
		}
		var items []ui.Item
		var names []string
		var on []bool
		var fixed []string
		for _, k := range desktop.Kinds {
			for _, c := range s.Choices {
				switch {
				case c.Kind != k.ID || c.Package == "":
				case c.Level == desktop.Required || slices.Contains(parts, c.Package):
					why := "needed"
					if by := needed[c.Package]; by != "" {
						why = "needed by " + by
					}
					fixed = append(fixed, c.Package+" ("+why+")")
				case c.Installed:
				default:
					d := c.Package
					if c.Note != "" {
						d += ", " + c.Note
					}
					items, names, on = append(items, ui.Item{Label: k.Label, Detail: d}), append(names, c.Package), append(on, false)
				}
			}
		}
		if len(items) > 0 {
			if on, ok = a.UI.Checklist("Parts of "+s.Name, "Always included: "+strings.Join(fixed, ", ")+".", items, on); !ok {
				return
			}
			for i, n := range names {
				if on[i] {
					p.Components = append(p.Components, n)
				}
			}
		}
	} else if mode == desktop.Standard {
		for _, c := range s.Choices {
			if c.Level == desktop.Standard && c.Package != "" {
				p.Components = append(p.Components, c.Package)
			}
		}
	}
	terminal := false
	for _, c := range s.Choices {
		terminal = terminal || c.Kind == "terminal" && (c.Installed || slices.Contains(p.Components, c.Package))
	}
	if !terminal && mode != desktop.Required {
		a.message("No terminal chosen", "The desktop will have no terminal. Programs can be added later with Software & Packages.")
	}
	var ok bool
	if p.Manager, p.Start, ok = a.askLogin(v, s); !ok {
		return
	}
	if _, ok := a.change(desktop.InstallID, "Install", p); ok {
		lines := []string{s.Name + " is installed, and its session files and programs are in place. It has not been started yet, so whether it runs on this hardware shows at the first login."}
		if !terminal {
			lines = append(lines, "It has no terminal and no web browser. Both can be added with Custom or with Software & Packages.")
		}
		a.message("Installed, not yet started", lines...)
	}
}

// neededBy finds parts that come with the required ones because something
// depends on them.
func (a *App) neededBy(s desktop.Status) (parts []string, by map[string]string, ok bool) {
	type result struct {
		parts []string
		by    map[string]string
	}
	r, ok := load(a, "Asking APT which parts belong together", func(ctx context.Context) (r result, err error) {
		r.parts, r.by, err = desktop.Entailed(ctx, a.apt(), s)
		return
	})
	return r.parts, r.by, ok
}

// askLogin asks how people log in, if that is open.
func (a *App) askLogin(v desktop.View, s desktop.Status) (manager, start string, ok bool) {
	if _, has := v.Default(); has {
		return "", "", true // it stays as it is
	}
	var items []ui.Item
	var names []string
	for _, n := range s.Definition.Managers {
		if m, err := v.Manager(n); err == nil && m.Available() {
			items, names = append(items, ui.Item{Label: m.Label, Detail: "fits " + s.Name}), append(names, n)
		}
	}
	for _, m := range v.Managers {
		if m.Manager.Sessions && m.Available() && !slices.Contains(names, m.Name) {
			items, names = append(items, ui.Item{Label: m.Label}), append(names, m.Name)
		}
	}
	items = append(items, ui.Item{Label: "None", Detail: "log in at a text console and start the desktop by hand"})
	n, ok := a.UI.Menu("Login", "This computer has no graphical login manager yet. Which one should show the login screen?", items, "Cancel")
	if !ok {
		return "", "", false
	}
	if n == len(names) {
		return "", "", true
	}
	k, ok := a.UI.Menu("Start of the computer", "At the moment this computer starts with a text console.",
		[]ui.Item{{Label: "Keep the text console", Detail: "start the login screen by hand when needed"}, {Label: "Login screen", Detail: "from the next start on"}}, "Cancel")
	if !ok {
		return "", "", false
	}
	return names[n], []string{desktop.Text, desktop.Graphical}[k], true
}

// pickSession lists the sessions that can be started.
func (a *App) pickSession(v desktop.View, title, intro string, except string) (detection.DesktopSession, bool) {
	var l []detection.DesktopSession
	var items []ui.Item
	for _, s := range v.Sessions {
		own, known := v.OwnerOf(s.ID)
		if !s.Usable || known && own.ID == except {
			continue
		}
		l, items = append(l, s), append(items, ui.Item{Label: sessionLabel(s), Detail: s.ID})
	}
	if len(l) == 0 {
		a.message(title, "No session is installed that can be started.")
		return detection.DesktopSession{}, false
	}
	n, ok := a.UI.Menu(title, intro, items, "Back")
	if !ok {
		return detection.DesktopSession{}, false
	}
	return l[n], true
}

func (a *App) defaultDesktop(v desktop.View) {
	dm, has := v.Default()
	if !has {
		a.message("Set Default Desktop Environment", "There is no login manager that could start a default desktop. From a text console, \"Launch Desktop for This Session\" asks every time.")
		return
	}
	var m menuItems
	m.add("For everybody", "now "+orDash(v.DefaultSession), func() {
		if s, ok := a.pickSession(v, "Default for everybody", "It counts for people who have not chosen a desktop on the login screen.", ""); ok {
			a.change(desktop.DefaultID, "Set", desktop.DefaultParams{Session: s.ID, Type: s.Type})
		}
	})
	if dm.Name != "sddm" {
		m.add("For one person", "instead of the default for everybody", func() { a.personDesktop(v) })
	}
	if v.DefaultSession != "" {
		m.add("Remove the default", dm.Label+" then decides", func() { a.change(desktop.DefaultID, "Remove", desktop.DefaultParams{}) })
	}
	m.add("Restore an earlier default", "from a backup", a.listBackups)
	a.choose("Set Default Desktop Environment", "Login manager: "+dm.Label+". The session that runs now does not change.", m)
}

func (a *App) personDesktop(v desktop.View) {
	user, ok := a.pickPerson("Whose desktop?")
	if !ok {
		return
	}
	var items menuItems
	items.add("Choose a desktop", "", func() {
		if s, ok := a.pickSession(v, "Desktop of "+user, "It starts after the next login of "+user+".", ""); ok {
			a.change(desktop.DefaultID, "Set", desktop.DefaultParams{User: user, Session: s.ID, Type: s.Type})
		}
	})
	items.add("Remove the choice", "the default for everybody counts", func() { a.change(desktop.DefaultID, "Remove", desktop.DefaultParams{User: user}) })
	now := "unknown"
	if s, _, err := desktop.ChoiceOf(context.Background(), a.Host.Run, user); err == nil {
		now = orDash(s)
	}
	a.choose("Desktop of "+user, "Own choice now: "+now+".", items)
}

func (a *App) pickPerson(title string) (string, bool) {
	l, ok := load(a, "Reading", func(context.Context) ([]string, error) { return desktop.People(a.Host.FS) })
	if !ok {
		return "", false
	}
	if len(l) == 0 {
		a.message(title, "There are no accounts of people.")
		return "", false
	}
	if len(l) == 1 {
		return l[0], true
	}
	items := make([]ui.Item, len(l))
	for i, n := range l {
		items[i].Label = n
	}
	n, ok := a.UI.Menu(title, "", items, "Back")
	if !ok {
		return "", false
	}
	return l[n], true
}

// --- once

func (a *App) launchDesktop(v desktop.View) {
	s, ok := a.pickSession(v, "Launch Desktop for This Session", "Once. No default and no personal choice changes.", "")
	if !ok {
		return
	}
	dm, has := v.Default()
	var m menuItems
	m.add("Here, from this text console", "returns to this console after the logout", func() { a.launchHere(v, s) })
	if has && dm.Running {
		m.add("At the next login", "on the login screen of "+dm.Label, func() {
			user := a.User
			if a.Root {
				if user, ok = a.pickPerson("Whose login?"); !ok {
					return
				}
			}
			a.change(desktop.OnceID, "Choose", desktop.OnceParams{User: user, Session: s.ID, Type: s.Type})
		})
	}
	a.choose(sessionLabel(s), "", m)
}

// terminalName returns the device of the terminal, such as /dev/tty3.
func terminalName() string {
	p, _ := os.Readlink("/proc/self/fd/0")
	return p
}

func (a *App) launchHere(v desktop.View, s detection.DesktopSession) {
	at := desktop.Place{TTY: terminalName(), User: a.User, Root: a.Root, Env: os.Getenv}
	l, err := desktop.Prepare(context.Background(), a.Host.Run, a.Host.FS, v, at, s.ID, s.Type)
	if errors.Is(err, desktop.NeedsXinit) {
		a.message("One more package is needed", err.Error()+". DAST can install it now.")
		if _, ok := a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: []string{"xinit"}}); !ok {
			return
		}
		l, err = desktop.Prepare(context.Background(), a.Host.Run, a.Host.FS, v, at, s.ID, s.Type)
	}
	if err != nil {
		a.message("Not possible here", err.Error(), "Nothing was started.")
		return
	}
	var b ui.Block
	b.Add("Desktop", "%s", sessionLabel(s))
	b.Add("For", "%s", a.User)
	b.Add("Runs", "%s", strings.Join(l.Argv, " "))
	b.Add("Afterwards", "logging out of the desktop leads back to DAST on this console")
	doc := ui.Document{Title: "Start this desktop now?", Blocks: []ui.Block{b}}
	if a.DryRun {
		doc.Title = "Dry run - this would happen"
		a.UI.Show(doc)
		return
	}
	if _, ok := a.UI.Confirm(doc, "Start", ""); !ok {
		return
	}
	a.Log.Info("desktop started from a console", "category", logging.Operation, "session", s.ID, "type", s.Type)
	var last []string
	began := time.Now()
	a.UI.Suspend(func() { last, err = runSession(l) })
	if err != nil {
		a.Log.Warn("desktop ended with an error", "category", logging.Operation, "session", s.ID, "error", err)
		a.message("The desktop ended with an error", append([]string{err.Error()}, last...)...)
		return
	}
	if time.Since(began) < 10*time.Second {
		a.Log.Warn("desktop ended right after its start", "category", logging.Operation, "session", s.ID)
		a.message("The desktop ended right after its start", append([]string{"If you did not log out, it could not start. Its last messages:"}, last...)...)
		return
	}
	a.message("Back on the console", s.Name+" has ended. Nothing was stored.")
}

// runSession runs a desktop on this terminal and keeps its last messages.
func runSession(l desktop.Launch) (last []string, err error) {
	cmd := exec.Command(l.Argv[0], l.Argv[1:]...)
	cmd.Env = append(os.Environ(), l.Env...)
	if h, err := os.UserHomeDir(); err == nil {
		cmd.Dir = h
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, w, w
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		if s, err := term.GetState(fd); err == nil {
			defer func() {
				_ = term.Restore(fd, s)
				// GNOME leaves a console that no longer scrolls, so every line
				// covers the one before. This scrolls the whole screen again,
				// shows the cursor, and clears the old text.
				_, _ = os.Stdout.WriteString("\x1b[r\x1b[0m\x1b[?25h\x1b[H\x1b[2J")
			}()
		}
	}
	if err = cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	w.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		in := bufio.NewReader(r)
		for {
			s, err := in.ReadString('\n')
			if s = strings.TrimSpace(s); s != "" {
				last = append(last[max(0, len(last)-9):], s)
			}
			if err != nil {
				_, _ = io.Copy(io.Discard, r)
				return
			}
		}
	}()
	err = cmd.Wait()
	r.Close() // programs of the session may outlive it and keep the pipe open
	<-done
	return last, err
}

// onceWaiting shows a choice for the next login and can take it back.
func (a *App) onceWaiting(t *operation.Trial) {
	n, ok := a.UI.Menu("Waiting for the login", fmt.Sprintf("%s. Without a login the old choice returns in %s.", t.Summary, t.Left().Round(1e9)),
		[]ui.Item{{Label: "Leave it", Detail: "log in on the login screen now"}, {Label: "Take it back now"}}, "Back")
	if ok && n == 1 {
		a.answer(operation.TrialUndo, t)
	}
}

// --- login managers

func (a *App) loginManagers() {
	for {
		v, ok := a.desktopView()
		if !ok {
			return
		}
		var m menuItems
		for _, x := range v.Managers {
			state := "not available"
			switch {
			case x.Installed && x.Running:
				state = "running"
			case x.Installed:
				state = "installed"
			case x.Available() && x.Manager.Sessions:
				state = "can be installed"
			default:
				continue
			}
			if x.Default && x.Installed {
				state += ", default"
			}
			m.add(x.Label, state, func() { a.oneManager(v, x) })
		}
		if !a.choose("Login Managers", "The login manager shows the login screen and starts the desktop. Only the default one is used.", m) {
			return
		}
	}
}

func (a *App) oneManager(v desktop.View, x desktop.ManagerStatus) {
	var m menuItems
	if !x.Installed {
		m.add("Install", "", func() { a.installManager(v, x) })
	} else {
		if !x.Default {
			m.add("Make it the default", "from the next start on", func() { a.change(desktop.ManagerID, "Switch", desktop.ManagerParams{Name: x.Name}) })
		}
		if !x.Running {
			m.add("Switch to it now", "stops the present one", func() { a.change(desktop.ManagerID, "Switch now", desktop.ManagerParams{Name: x.Name, Now: true}) })
		}
		m.add("Service", "status and log", func() { a.oneService(serviceOf(x.Name)) })
		m.add("Restore an earlier configuration", "from a backup", a.listBackups)
		m.add("Remove", "", func() { a.removeManager(v, x) })
	}
	a.choose(x.Label, "", m)
}

func (a *App) installManager(v desktop.View, x desktop.ManagerStatus) {
	p := desktop.InstallParams{Manager: x.Name}
	if _, has := v.Default(); !has {
		k, ok := a.UI.Menu("Start of the computer", "At the moment this computer starts with a text console.",
			[]ui.Item{{Label: "Keep the text console", Detail: "start the login screen by hand when needed"}, {Label: "Login screen", Detail: "from the next start on"}}, "Cancel")
		if !ok {
			return
		}
		p.Start = []string{desktop.Text, desktop.Graphical}[k]
	}
	a.change(desktop.InstallID, "Install", p)
}

// nextManager asks for a replacement if the default one goes.
func (a *App) nextManager(v desktop.View, gone ...string) (string, bool) {
	dm, has := v.Default()
	if !has || !slices.Contains(gone, dm.Name) {
		return "", true
	}
	var names []string
	var items []ui.Item
	for _, m := range v.Managers {
		if m.Installed && !slices.Contains(gone, m.Name) {
			names, items = append(names, m.Name), append(items, ui.Item{Label: m.Label})
		}
	}
	if len(names) == 0 {
		return "", true // the plan explains what that means
	}
	n, ok := a.UI.Menu("Which login manager instead?", dm.Label+" is the default and will be removed.", items, "Cancel")
	if !ok {
		return "", false
	}
	return names[n], true
}

func (a *App) removeManager(v desktop.View, x desktop.ManagerStatus) {
	next, ok := a.nextManager(v, x.Name)
	if !ok {
		return
	}
	purge, ok := a.askPurge(x.Label)
	if !ok {
		return
	}
	a.change(desktop.RemoveID, "Remove", desktop.RemoveParams{Manager: x.Name, NextManager: next, Purge: purge})
}

func (a *App) askPurge(name string) (bool, bool) {
	n, ok := a.UI.Menu("Remove "+name, "Files and settings in home directories stay in both cases.",
		[]ui.Item{{Label: "Remove Desktop Packages", Detail: "system-wide settings stay for a later installation"},
			{Label: "Remove Packages and System Configuration", Detail: "deletes the system-wide settings too"}}, "Cancel")
	return n == 1, ok
}

// --- removal

func (a *App) removeDesktop(v desktop.View) {
	s, ok := a.pickDesktop(v, "Remove Desktop Environment", "Other desktops and what they need stay.",
		func(s desktop.Status) bool { return s.State == desktop.Installed || s.State == desktop.Incomplete },
		func(s desktop.Status) string {
			if len(s.Users) > 0 {
				return "in use by " + strings.Join(s.Users, ", ")
			}
			return string(s.State)
		})
	if !ok {
		return
	}
	if len(s.Users) > 0 {
		a.message("In use", s.Name+" is in use by "+strings.Join(s.Users, ", ")+". Log out of it first, then remove it from a text console, through SSH or from another desktop.")
		return
	}
	parts, ok := query[desktop.Parts](a, desktop.PartsID, desktop.PartsParams{ID: s.ID})
	if !ok {
		return
	}
	p := desktop.RemoveParams{ID: s.ID}
	items, on := make([]ui.Item, len(parts.Remove)), make([]bool, len(parts.Remove))
	for i, x := range parts.Remove {
		d := desktop.KindLabel(x.Kind)
		if x.Why != "" {
			d += ", " + x.Why
		}
		items[i], on[i] = ui.Item{Label: x.Package, Detail: d}, x.Marked
	}
	if len(items) == 0 {
		a.message(s.Name, "All its packages are used by something else, so there is nothing to remove.")
		return
	}
	intro := "The next screen shows everything that goes with these packages."
	if len(parts.Kept) > 0 {
		intro += fmt.Sprintf(" %d packages stay because something else uses them.", len(parts.Kept))
	}
	if on, ok = a.UI.Checklist("Packages of "+s.Name, intro, items, on); !ok {
		return
	}
	for i, x := range parts.Remove {
		if on[i] {
			p.Packages = append(p.Packages, x.Package)
		}
	}
	if len(p.Packages) == 0 {
		return
	}
	// A login manager can depend on the desktop, as GDM does on GNOME.
	gone, ok := load(a, "Asking APT what goes with them", func(ctx context.Context) ([]string, error) { return desktop.ManagersGone(ctx, a.apt(), v, p.Packages) })
	if !ok {
		return
	}
	if p.NextManager, ok = a.nextManager(v, gone...); !ok {
		return
	}
	others := slices.ContainsFunc(v.All, func(d desktop.Status) bool { return d.ID != s.ID && d.State == desktop.Installed })
	if dm, _ := v.Default(); others && slices.Contains(s.Definition.Sessions, v.DefaultSession) && !slices.Contains(gone, dm.Name) {
		x, ok := a.pickSession(v, "Which desktop by default?", s.Name+" is the default and will be removed.", s.ID)
		if !ok {
			return
		}
		p.NextSession, p.NextType = x.ID, x.Type
	}
	if p.Purge, ok = a.askPurge(s.Name); !ok {
		return
	}
	a.change(desktop.RemoveID, "Remove", p)
}

// --- profiles

func (a *App) desktopProfiles(v desktop.View) {
	var m menuItems
	m.add("Export", "to a file", func() {
		b, err := json.MarshalIndent(desktop.ProfileOf(v), "", "  ")
		if err != nil {
			a.message("Not exported", err.Error())
			return
		}
		f, ok := a.UI.Form("Export desktop profile", "It holds names of desktops, packages and settings, and nothing about people.", []ui.Field{{Label: "File", Value: "dast-desktop.json", Help: "a new file", Check: required}})
		if !ok {
			return
		}
		if a.DryRun {
			a.message("Dry run", "The profile would be written to "+f[0]+".")
			return
		}
		if err := writeNew(f[0], append(b, '\n')); err != nil {
			a.message("Not exported", err.Error())
			return
		}
		a.message("Exported", "The profile was written to "+f[0]+".")
	})
	m.add("Import", "from a file", func() {
		f, ok := a.UI.Form("Import desktop profile", "Nothing happens before you confirm each step.", []ui.Field{{Label: "File", Value: "dast-desktop.json", Check: required}})
		if !ok {
			return
		}
		b, err := readSome(f[0], desktop.MaxProfile+1)
		var p desktop.Profile
		if err == nil {
			p, err = desktop.ParseProfile(b)
		}
		if err != nil {
			a.message("Not usable", err.Error())
			return
		}
		a.applyProfile(p)
	})
	a.choose("Profiles", "A profile describes desktops, their parts, the login manager, the default session and how the computer starts.", m)
}

// applyProfile offers each difference as a step of its own.
func (a *App) applyProfile(p desktop.Profile) {
	for {
		v, ok := a.desktopView()
		if !ok {
			return
		}
		steps, notes := p.Steps(v)
		var m menuItems
		for _, s := range steps {
			m.add(s.Label, s.Detail, func() { a.change(s.Operation, "Apply", s.Params) })
		}
		intro := "Choose the steps from top to bottom."
		if len(steps) == 0 {
			intro = "This computer matches the profile."
		}
		if len(notes) > 0 {
			intro += " Not possible here: " + strings.Join(notes, "; ") + "."
		}
		if len(steps) == 0 {
			a.message("Profile", intro)
			return
		}
		if !a.choose("Apply profile", intro, m) {
			return
		}
	}
}

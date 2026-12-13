package desktop

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Place describes the terminal DAST runs in.
type Place struct {
	TTY    string // such as /dev/tty3
	User   string
	Root   bool
	Env    func(string) string
	Remote bool
}

var consoleRE = regexp.MustCompile(`^/dev/tty([1-9][0-9]?)$`)

// Launch is a desktop session that starts in this terminal.
type Launch struct {
	Argv []string
	Env  []string
	Name string
}

// NeedsXinit is returned if only the program that starts X by hand is missing.
var NeedsXinit = errors.New("starting a desktop for X11 from a text console needs the package xinit")

// Prepare checks whether a session can start at this place, and how. Nothing
// is stored, and the session gets the rights of the person, not more.
func Prepare(ctx context.Context, run execx.Runner, f fsx.FS, v View, at Place, id, typ string) (Launch, error) {
	var l Launch
	m := consoleRE.FindStringSubmatch(at.TTY)
	switch {
	case at.Remote || at.Env("SSH_CONNECTION") != "" || at.Env("SSH_TTY") != "":
		return l, errors.New("you are connected from another computer. A desktop starts only at the screen of this computer: log in there at a text console")
	case at.Env("DISPLAY") != "" || at.Env("WAYLAND_DISPLAY") != "":
		return l, errors.New("you are in a graphical session already. Log out and choose another session on the login screen, or use \"At the next login\"")
	case m == nil:
		return l, fmt.Errorf("a desktop starts only from a text console of this computer, such as the one behind Ctrl+Alt+F3, and not from %s", orUnknown(at.TTY))
	case at.Root:
		return l, errors.New("a desktop must not run with the rights of root. Log in with your own account, without sudo, and start DAST there")
	}
	for _, s := range v.All {
		if slices.Contains(s.Users, at.User) {
			return l, fmt.Errorf("%s is already running for %s; a second session would disturb it", s.Name, at.User)
		}
	}
	var mine *detection.Login
	for _, x := range v.Logins {
		if x.Seat != "" && !x.Remote && (x.Type == "x11" || x.Type == "wayland") {
			return l, fmt.Errorf("a graphical session of %s is already running at this screen. Switch to it or end it first", x.User)
		}
		if x.ID == at.Env("XDG_SESSION_ID") {
			mine = &x
		}
	}
	for _, s := range v.All {
		if len(s.Users) > 0 {
			return l, fmt.Errorf("%s of %s is already running on this computer. End it first", s.Name, strings.Join(s.Users, ", "))
		}
	}
	if v.Systemd && (mine == nil || mine.Seat == "") {
		return l, errors.New("this login is not assigned to the screen of the computer (no seat), so a desktop would get no access to it. Log out and log in again at a text console")
	}
	x, err := v.Session(id, typ)
	if err != nil {
		return l, err
	}
	if !x.Usable {
		return l, fmt.Errorf("%s cannot be started: %s", x.Name, x.Problem)
	}
	argv, err := execLine(f.ReadString(sessionFile(x.ID, x.Type)))
	if err != nil {
		return l, err
	}
	l.Name = x.Name
	l.Env = []string{"XDG_SESSION_TYPE=" + x.Type, "XDG_SESSION_DESKTOP=" + x.ID, "DESKTOP_SESSION=" + x.ID}
	if x.Desktop != "" {
		l.Env = append(l.Env, "XDG_CURRENT_DESKTOP="+x.Desktop)
	}
	if slices.ContainsFunc(argv, func(w string) bool { return path.Base(w) == "gnome-session" }) {
		if argv, err = gnome(run, f, x.Name, argv); err != nil {
			return l, err
		}
	}
	if x.Type == "wayland" {
		l.Argv = argv
		return l, nil
	}
	startx, err := run.Look("startx")
	if err != nil {
		return l, NeedsXinit
	}
	l.Argv = []string{startx}
	if f.Exists("/etc/X11/Xsession") {
		// Debian's script prepares the session like a login manager does. It
		// takes the command as one word.
		l.Argv = append(l.Argv, "/etc/X11/Xsession", strings.Join(argv, " "))
	} else {
		l.Argv = append(l.Argv, "/usr/bin/env")
		l.Argv = append(l.Argv, argv...)
	}
	// The X server stays on this console, so that it needs no extra rights.
	l.Argv = append(l.Argv, "--", "vt"+m[1], "-keeptty")
	return l, nil
}

// gnome prepares the session of GNOME. It normally runs as services of the
// user's systemd, and those find no graphical login behind a text console. Up
// to version 48 the session can run without systemd, which it does on a message
// bus of its own. Later versions lost that way.
func gnome(run execx.Runner, f fsx.FS, name string, argv []string) ([]string, error) {
	if !f.Exists("/usr/libexec/gnome-session-binary") {
		return nil, fmt.Errorf("this version of %s starts only through a login manager. Use the login screen, or install a login manager", name)
	}
	bus, err := run.Look("dbus-run-session")
	if err != nil {
		return nil, fmt.Errorf("starting %s from a text console needs the program dbus-run-session from the package dbus-daemon", name)
	}
	return append([]string{bus, "--"}, argv...), nil
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown terminal"
	}
	return s
}

// execLine takes the command out of a session file. Only plain words are
// accepted; the line is never given to a shell.
func execLine(file string) ([]string, error) {
	in := false
	for _, l := range strings.Split(file, "\n") {
		if strings.HasPrefix(l, "[") {
			in = strings.TrimSpace(l) == "[Desktop Entry]"
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !in || strings.TrimSpace(k) != "Exec" {
			continue
		}
		var out []string
		for _, w := range strings.Fields(v) {
			w = strings.Trim(w, `"`)
			if strings.ContainsAny(w, "\"'`$\\;&|<>()*?") {
				return nil, fmt.Errorf("the session file has a command that DAST does not start: %s", strings.TrimSpace(v))
			}
			if !strings.HasPrefix(w, "%") {
				out = append(out, w)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, errors.New("the session file names no command")
}

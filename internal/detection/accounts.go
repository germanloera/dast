package detection

import (
	"context"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Accounts lists users and groups. Password data is never read.
type Accounts struct {
	Users       []User   `json:"users"`
	Groups      []Group  `json:"groups"`
	Admins      []string `json:"admins"`
	CurrentUser string   `json:"current_user"`
	CurrentUID  int      `json:"current_uid"`
}

// User is an entry of the user database.
type User struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Info  string `json:"info,omitempty"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
	Human bool   `json:"human"`
}

// Group is an entry of the group database.
type Group struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members,omitempty"`
}

// adminGroups grant sudo rights on Debian, older Ubuntu and some derivatives.
var adminGroups = []string{"sudo", "admin", "wheel"}

func probeAccounts(ctx context.Context, h *Host) (Accounts, Check) {
	c := Check{Status: OK}
	a := Accounts{CurrentUID: os.Getuid()}
	// getent also covers directory services such as LDAP.
	db := func(name string) string {
		out, err := h.output(ctx, "getent", name)
		if err == nil && strings.TrimSpace(out) != "" {
			return out
		}
		b, ferr := h.FS.ReadFile("/etc/" + name)
		if ferr != nil {
			c.fail(name, ferr)
			return ""
		}
		c.note("%s read from /etc/%s only; accounts from directory services are not shown", name, name)
		return string(b)
	}
	lo, hi := 1000, 60000
	for _, l := range strings.Split(h.FS.ReadString("/etc/login.defs"), "\n") {
		if f := strings.Fields(l); len(f) >= 2 {
			if n, err := strconv.Atoi(f[1]); err == nil && f[0] == "UID_MIN" {
				lo = n
			} else if err == nil && f[0] == "UID_MAX" {
				hi = n
			}
		}
	}
	for _, l := range strings.Split(db("passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) != 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		u := User{Name: f[0], UID: uid, GID: gid, Info: strings.Trim(f[4], ","), Home: f[5], Shell: f[6], Human: uid >= lo && uid <= hi}
		if uid == a.CurrentUID && a.CurrentUser == "" {
			a.CurrentUser = u.Name
		}
		a.Users = append(a.Users, u)
	}
	for _, l := range strings.Split(db("group"), "\n") {
		f := strings.Split(l, ":")
		if len(f) != 4 {
			continue
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		g := Group{Name: f[0], GID: gid}
		if f[3] != "" {
			g.Members = strings.Split(f[3], ",")
		}
		a.Groups = append(a.Groups, g)
		if slices.Contains(adminGroups, g.Name) {
			for _, u := range a.Users {
				if u.GID == gid || slices.Contains(g.Members, u.Name) {
					if !slices.Contains(a.Admins, u.Name) {
						a.Admins = append(a.Admins, u.Name)
					}
				}
			}
		}
	}
	sort.Strings(a.Admins)
	c.note("administrators are members of %s; individual sudoers rules are not evaluated", strings.Join(adminGroups, ", "))
	return a, c
}

// Desktop describes graphical sessions, installed and running.
type Desktop struct {
	Sessions        []DesktopSession `json:"sessions"`
	DisplayManagers []DisplayManager `json:"display_managers"`
	DisplayServers  []string         `json:"display_servers"`
	DefaultSession  string           `json:"default_session,omitempty"`
	DefaultSource   string           `json:"default_source,omitempty"`
	Logins          []Login          `json:"logins"`
	// Greeter is set while a login screen is shown.
	Greeter       bool   `json:"greeter"`
	GraphicalBoot string `json:"graphical_boot"`
}

// DesktopSession is a session definition. Usable means its program exists.
type DesktopSession struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Desktop string `json:"desktop"`
	Type    string `json:"type"`
	Program string `json:"program"`
	Usable  bool   `json:"usable"`
	Problem string `json:"problem,omitempty"` // why it is not usable
}

// DisplayManager is an installed graphical login manager.
type DisplayManager struct {
	Name    string `json:"name"`
	Default bool   `json:"default"`
	Running bool   `json:"running"`
}

// Login is a session known to logind.
type Login struct {
	ID      string `json:"id"`
	User    string `json:"user"`
	Type    string `json:"type"`
	Desktop string `json:"desktop,omitempty"`
	Seat    string `json:"seat,omitempty"`
	Remote  bool   `json:"remote"`
	Active  bool   `json:"active"`
	Class   string `json:"class"`
}

var displayManagers = []struct{ tool, unit, process string }{
	{"gdm3", "gdm", "gdm3"}, {"sddm", "sddm", "sddm"}, {"lightdm", "lightdm", "lightdm"},
	{"lxdm", "lxdm", "lxdm"}, {"xdm", "xdm", "xdm"}, {"wdm", "wdm", "wdm"}, {"slim", "slim", "slim"}, {"greetd", "greetd", "greetd"},
}

// ReadDesktop reads only what concerns graphical sessions. h needs no more
// than its files and commands.
func ReadDesktop(ctx context.Context, h *Host) (Desktop, Check) { return probeDesktop(ctx, h) }

func probeDesktop(ctx context.Context, h *Host) (Desktop, Check) {
	c := Check{Status: OK}
	d := Desktop{GraphicalBoot: "unknown"}
	for _, k := range []struct{ dir, typ string }{{"/usr/share/wayland-sessions", "wayland"}, {"/usr/share/xsessions", "x11"}} {
		for _, p := range h.FS.Glob(k.dir + "/*.desktop") {
			d.Sessions = append(d.Sessions, h.session(p, k.typ))
		}
	}
	qs := make([]unitQuery, len(displayManagers))
	for i, m := range displayManagers {
		qs[i] = unitQuery{m.unit, m.process}
	}
	units, note := h.units(ctx, qs...)
	if note != "" {
		c.note("%s", note)
	}
	def := path.Base(h.FS.ReadString("/etc/X11/default-display-manager"))
	for _, m := range displayManagers {
		if h.HasTool(m.tool) {
			d.DisplayManagers = append(d.DisplayManagers, DisplayManager{Name: m.tool, Default: m.tool == def, Running: units[m.unit].Active})
		}
	}
	if h.HasTool("Xorg") {
		d.DisplayServers = append(d.DisplayServers, "Xorg")
	}
	if h.HasTool("Xwayland") {
		d.DisplayServers = append(d.DisplayServers, "Xwayland")
	}
	for _, s := range d.Sessions {
		if s.Type == "wayland" && s.Usable {
			d.DisplayServers = append(d.DisplayServers, "Wayland compositor")
			break
		}
	}
	d.DefaultSession, d.DefaultSource = h.defaultSession(def)

	if h.Systemd() {
		if t, err := h.output(ctx, "systemctl", "get-default"); err == nil {
			d.GraphicalBoot = "no"
			if strings.TrimSpace(t) == "graphical.target" && len(d.DisplayManagers) > 0 {
				d.GraphicalBoot = "yes"
			}
		}
	}
	if err := h.logins(ctx, &d); err != nil {
		c.note("login sessions: %v", err)
	}
	if len(d.Sessions) == 0 && len(d.DisplayManagers) == 0 {
		c.Status = Absent
		d.GraphicalBoot = "no"
	}
	return d, c
}

func (h *Host) session(p, typ string) DesktopSession {
	s := DesktopSession{ID: strings.TrimSuffix(path.Base(p), ".desktop"), Type: typ}
	section, try := "", ""
	for _, l := range strings.Split(h.FS.ReadString(p), "\n") {
		if strings.HasPrefix(l, "[") {
			section = strings.TrimSpace(l)
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || section != "[Desktop Entry]" {
			continue
		}
		switch v = strings.TrimSpace(v); strings.TrimSpace(k) {
		case "Name":
			s.Name = v
		case "DesktopNames":
			s.Desktop = strings.Trim(strings.ReplaceAll(v, ";", ":"), ":")
		case "TryExec":
			try = v
		case "Exec":
			s.Program = execProgram(v)
		}
	}
	try = strings.Trim(try, `"`)
	switch {
	case s.Program == "":
		s.Problem = "its definition names no program"
	case !h.programExists(s.Program):
		s.Problem = s.Program + " is missing"
	case try != "" && !h.programExists(try):
		s.Problem = try + " is missing"
	case typ == "x11" && !h.HasTool("Xorg"):
		s.Problem = "the X server (Xorg) is missing"
	}
	s.Usable = s.Problem == ""
	return s
}

// execProgram returns the program of an Exec line, looking past "env A=b".
func execProgram(s string) string {
	for _, f := range strings.Fields(s) {
		f = strings.Trim(f, `"`)
		if path.Base(f) == "env" || strings.Contains(f, "=") || strings.HasPrefix(f, "-") {
			continue
		}
		return f
	}
	return ""
}

func (h *Host) programExists(p string) bool {
	if path.IsAbs(p) {
		return h.FS.Exists(p)
	}
	return h.HasTool(p) || h.FS.Exists("/usr/local/bin/"+p)
}

// defaultSession reads the session configured for the default display manager.
// Each one stores it differently, and some have no system-wide default.
func (h *Host) defaultSession(dm string) (session, source string) {
	// last returns the value that counts in a list of files: later ones win.
	last := func(section, key string, files ...string) (value, from string) {
		for _, p := range files {
			in := ""
			for _, l := range strings.Split(h.FS.ReadString(p), "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "[") {
					in = strings.Trim(l, "[]")
					continue
				}
				k, v, ok := strings.Cut(l, "=")
				if v = strings.TrimSpace(v); ok && strings.TrimSpace(k) == key && v != "" && (section == "" || in == section) {
					value, from = v, p
				}
			}
		}
		return
	}
	switch dm {
	case "lightdm":
		session, source = last("", "user-session", slices.Concat(h.FS.Glob("/usr/share/lightdm/lightdm.conf.d/*.conf"),
			h.FS.Glob("/etc/lightdm/lightdm.conf.d/*.conf"), []string{"/etc/lightdm/lightdm.conf"})...)
	case "gdm3":
		// GDM asks AccountsService, whose template serves users without a choice of their own.
		session, source = last("User", "Session", "/usr/share/accountsservice/user-templates/standard", "/etc/accountsservice/user-templates/standard")
	case "sddm":
		conf := slices.Concat(h.FS.Glob("/usr/lib/sddm/sddm.conf.d/*.conf"), h.FS.Glob("/etc/sddm.conf.d/*.conf"), []string{"/etc/sddm.conf"})
		// A session under [Autologin] counts only together with a user.
		if user, _ := last("Autologin", "User", conf...); user != "" {
			session, source = last("Autologin", "Session", conf...)
		}
		if session == "" {
			session, source = last("General", "DefaultSession", conf...)
		}
		if session == "" {
			session, source = last("Last", "Session", "/var/lib/sddm/state.conf") // SDDM preselects the last one used
		}
	}
	if session == "" {
		return "", ""
	}
	return strings.TrimSuffix(path.Base(session), ".desktop"), source
}

func (h *Host) logins(ctx context.Context, d *Desktop) error {
	out, err := h.output(ctx, "loginctl", "list-sessions", "--no-legend", "--no-pager")
	if err != nil {
		return err
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		// One option for each: unlike systemctl, loginctl takes no list and
		// silently prints nothing.
		var args []string
		for _, p := range []string{"Name", "Type", "Desktop", "Seat", "Remote", "Active", "Class"} {
			args = append(args, "-p", p)
		}
		s, err := h.output(ctx, "loginctl", append(append([]string{"show-session"}, args...), "--", f[0])...)
		if err != nil {
			continue // the session ended in the meantime
		}
		kv := keyValues(s)
		if c := kv["Class"]; c != "user" && c != "greeter" {
			continue
		}
		l := Login{ID: f[0], User: kv["Name"], Type: kv["Type"], Desktop: kv["Desktop"],
			Seat: kv["Seat"], Remote: kv["Remote"] == "yes", Active: kv["Active"] == "yes", Class: kv["Class"]}
		if l.Class == "user" {
			d.Logins = append(d.Logins, l)
		} else {
			d.Greeter = true
		}
	}
	return nil
}

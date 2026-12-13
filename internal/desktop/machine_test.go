package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// pkg is a package of the simulated distribution.
type pkg struct {
	deps  []string
	files []string
}

// recommends keeps packages from being removed automatically.
var recommends = map[string][]string{"bash": {"libmime", "nano-data", "base-tool"}}

func session(id, typ, exec string) string {
	return map[string]string{"x11": "/usr/share/xsessions/", "wayland": "/usr/share/wayland-sessions/"}[typ] + id + ".desktop\x00[Desktop Entry]\nName=" + id + "\nExec=" + exec + "\n"
}

// world is a small copy of how the real packages depend on each other.
var world = map[string]pkg{
	"xfce4-session": {[]string{"libxfce"}, []string{"/usr/bin/xfce4-session", session("xfce", "x11", "xfce4-session")}}, "xfwm4": {[]string{"libxfce"}, []string{"/usr/bin/xfwm4"}},
	"xfce4-panel": {[]string{"libxfce"}, []string{"/usr/bin/xfce4-panel"}}, "xfdesktop4": {[]string{"libxfce"}, nil}, "xfce4-settings": {[]string{"libxfce"}, nil}, "libxfce": {[]string{"libgtk"}, nil}, "libgtk": {[]string{"libmime"}, nil}, "libmime": {}, "nano-data": {},
	"thunar": {[]string{"libxfce"}, nil}, "xfce4-terminal": {[]string{"libxfce"}, nil}, "network-manager-applet": {[]string{"network-manager"}, nil},
	"adwaita-icon-theme": {}, "xserver-xorg": {[]string{"libgl"}, []string{"/usr/bin/Xorg"}}, "libgl": {}, "dbus-user-session": {},
	"lightdm": {[]string{"dbus-user-session"}, []string{"/usr/sbin/lightdm", "/lib/systemd/system/lightdm.service"}}, "lightdm-gtk-greeter": {[]string{"libgtk"}, nil}, "accountsservice": {nil, []string{"/usr/share/accountsservice/user-templates/standard\x00[Template]\n\n[User]\nSession=\nIcon=x\n", "/usr/share/accountsservice/user-templates/administrator\x00[User]\nSession=\n"}},
	"sddm": {nil, []string{"/usr/bin/sddm", "/lib/systemd/system/sddm.service"}}, "gdm3": {[]string{"gnome-shell", "accountsservice", "dbus-user-session"}, []string{"/usr/sbin/gdm3", "/lib/systemd/system/gdm3.service"}},
	"gnome-session": {[]string{"gnome-shell", "dbus-user-session"}, []string{"/usr/bin/gnome-session", session("gnome", "wayland", "gnome-session")}}, "gnome-shell": {[]string{"nautilus", "libgtk"}, []string{"/usr/bin/gnome-shell"}}, "nautilus": {},
	"cinnamon": {[]string{"network-manager", "nemo"}, []string{"/usr/bin/cinnamon", "/usr/bin/cinnamon-session", "/usr/bin/muffin", session("cinnamon", "x11", "cinnamon-session"), session("cinnamon-wayland", "wayland", "cinnamon-session --wayland")}}, "nemo": {}, "network-manager": {},
	"bash": {}, "old-orphan": {}, "dbus-broker": {}, "dbus-x11": {}, "base-tool": {},
}

// accepts lists packages that satisfy something without being the only way to.
var accepts = map[string][]string{"xfwm4": {"dbus-broker"}, "base-tool": {"dbus-x11"}}

// computer is the simulated machine behind the commands.
type computer struct {
	t        *testing.T
	fs       fsx.FS
	have     map[string]bool // value: installed on purpose
	target   string
	running  map[string]bool
	broken   map[string]bool // login managers that show nothing
	choice   map[string]string
	debconf  string
	logins   map[string]string // id to properties
	calls    []string
	failApt  bool
	sddmConf bool
}

func newComputer(t *testing.T, installed ...string) (*computer, *operation.Env) {
	f := fsx.New(t.TempDir())
	c := &computer{t: t, fs: f, have: map[string]bool{}, target: "graphical.target", running: map[string]bool{}, broken: map[string]bool{}, choice: map[string]string{}, logins: map[string]string{}}
	for _, d := range []string{"/etc/X11", "/etc/systemd/system", "/run/systemd/system", "/proc/net", "/var/lib", "/usr/share"} {
		c.must(os.MkdirAll(f.Host(d), 0o755))
	}
	c.put("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n")
	c.put("/etc/group", "alice:x:1000:\n")
	c.put("/proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nens3\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\n")
	c.have["bash"] = true
	c.have["old-orphan"], c.have["nano-data"] = false, false
	for _, n := range installed {
		c.install(n, true)
	}
	screenPause, screenTries, routeTries = 0, 1, 0
	env := &operation.Env{FS: f, Run: c, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}, Watch: func(string) error { return nil }}
	return c, env
}

func (c *computer) must(err error) {
	if err != nil {
		c.t.Helper()
		c.t.Fatal(err)
	}
}

func (c *computer) put(p, s string) {
	h := c.fs.Host(p)
	c.must(os.MkdirAll(filepath.Dir(h), 0o755))
	c.must(os.WriteFile(h, []byte(s), 0o755))
}

func (c *computer) install(n string, manual bool) {
	old, was := c.have[n]
	c.have[n] = old || manual
	if was {
		return
	}
	for _, d := range world[n].deps {
		c.install(d, false)
	}
	for _, f := range world[n].files {
		p, body, _ := strings.Cut(f, "\x00")
		c.put(p, body)
	}
	if _, ok := managerByName(n); ok && !c.fs.Exists(defaultFile) {
		c.put(defaultFile, "/usr/sbin/"+n+"\n") // as the real packages do
		_ = os.Remove(c.fs.Host(defaultUnit))
		c.must(os.Symlink("/lib/systemd/system/"+n+".service", c.fs.Host(defaultUnit)))
	}
}

func (c *computer) drop(n string) {
	delete(c.have, n)
	for _, f := range world[n].files {
		p, _, _ := strings.Cut(f, "\x00")
		c.must(os.Remove(c.fs.Host(p)))
	}
	if path.Base(strings.TrimSpace(c.fs.ReadString(defaultFile))) == n {
		c.must(os.Remove(c.fs.Host(defaultFile)))
	}
}

// removal returns what goes with names: everything that depends on them, and
// with auto what nothing needs any more.
func (c *computer) removal(names []string, auto, weak bool, keep []string) []string {
	gone := map[string]bool{}
	for _, n := range names {
		gone[n] = true
	}
	for again := true; again; {
		again = false
		for n := range c.have {
			if !gone[n] && slices.ContainsFunc(world[n].deps, func(d string) bool { return gone[d] }) {
				gone[n], again = true, true
			}
		}
	}
	if auto {
		need := map[string]bool{}
		var mark func(string)
		mark = func(n string) {
			if _, ok := c.have[n]; !ok || need[n] || gone[n] {
				return
			}
			need[n] = true
			for _, d := range slices.Concat(world[n].deps, accepts[n]) {
				mark(d)
			}
			if !weak {
				for _, d := range recommends[n] {
					mark(d)
				}
			}
		}
		for n, manual := range c.have {
			if manual || slices.Contains(keep, n) {
				mark(n)
			}
		}
		for n := range c.have {
			gone[n] = gone[n] || !need[n]
		}
	}
	var out []string
	for n, g := range gone {
		if _, ok := c.have[n]; ok && g {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (c *computer) Look(name string) (string, error) {
	for _, d := range []string{"/usr/sbin", "/usr/bin"} {
		if c.fs.Exists(d + "/" + name) {
			return d + "/" + name, nil
		}
	}
	return "", &execx.ErrMissingTool{Name: name}
}

func (c *computer) Run(_ context.Context, cmd execx.Cmd) (execx.Result, error) {
	a := cmd.Args
	c.calls = append(c.calls, strings.Join(append([]string{cmd.Name}, a...), " "))
	ok := func(s string) (execx.Result, error) { return execx.Result{Stdout: s}, nil }
	fail := func(s string) (execx.Result, error) {
		return execx.Result{Code: 1}, &execx.ExitError{Name: cmd.Name, Code: 1, Stderr: s}
	}
	after := func(mark string) []string { return a[slices.Index(a, mark)+1:] }
	switch cmd.Name {
	case "dpkg":
		if a[0] == "--print-architecture" {
			return ok("amd64\n")
		}
		for _, n := range after("--") {
			c.drop(n)
		}
		return ok("")
	case "dpkg-query":
		var b strings.Builder
		for n := range c.have {
			fmt.Fprintf(&b, "%s\tall\t1\tii \tno\tno\toptional\t10\tx\n", n)
		}
		return ok(b.String())
	case "apt-cache":
		var b strings.Builder
		for _, n := range after("--") {
			if _, known := world[n]; !known {
				continue
			}
			switch a[0] {
			case "policy":
				inst := "(none)"
				if _, have := c.have[n]; have {
					inst = "1"
				}
				fmt.Fprintf(&b, "%s:\n  Installed: %s\n  Candidate: 1\n", n, inst)
			case "show":
				fmt.Fprintf(&b, "Package: %s\nInstalled-Size: 1024\n\n", n)
			case "depends":
				fmt.Fprintf(&b, "%s\n", n)
				for _, d := range world[n].deps {
					fmt.Fprintf(&b, "  Depends: %s\n", d)
				}
			}
		}
		return ok(b.String())
	case "apt-get":
		if slices.Contains(a, "--print-uris") {
			return ok("")
		}
		simulate := a[0] == "-s"
		var keep []string
		for _, x := range a {
			if n, k := strings.CutPrefix(x, "APT::NeverAutoRemove::=^"); k {
				keep = append(keep, strings.ReplaceAll(strings.TrimSuffix(n, "$"), `\`, ""))
			}
		}
		var b strings.Builder
		switch {
		case slices.Contains(a, "install"):
			if simulate {
				seen := map[string]bool{}
				var walk func(string)
				walk = func(n string) {
					if _, have := c.have[n]; have || seen[n] {
						return
					}
					seen[n] = true
					for _, d := range world[n].deps {
						walk(d)
					}
					fmt.Fprintf(&b, "Inst %s (1 Debian:13/stable [all])\n", n)
				}
				for _, n := range after("--") {
					walk(n)
				}
				return ok(b.String())
			}
			l := after("--")
			for i, n := range l {
				if c.failApt && i == len(l)-1 {
					return fail("E: disk is full")
				}
				c.install(n, true)
			}
			return ok("")
		default:
			var names []string
			if !slices.Contains(a, "autoremove") {
				names = after("--")
			}
			for _, n := range c.removal(names, slices.Contains(a, "autoremove") || slices.Contains(a, "--auto-remove"), slices.Contains(a, "APT::AutoRemove::RecommendsImportant=false"), keep) {
				if simulate {
					fmt.Fprintf(&b, "%s %s [1]\n", map[bool]string{true: "Purg", false: "Remv"}[slices.Contains(a, "purge")], n)
				} else {
					c.drop(n)
				}
			}
			return ok(b.String())
		}
	case "debconf-set-selections":
		c.debconf = string(cmd.Stdin)
		return ok("")
	case "loginctl":
		if a[0] == "list-sessions" {
			var b strings.Builder
			for id := range c.logins {
				b.WriteString(id + "\n")
			}
			return ok(b.String())
		}
		for _, x := range a {
			if strings.Contains(x, ",") {
				return ok("") // as the real one does
			}
		}
		return ok(c.logins[a[len(a)-1]])
	case "runuser":
		c.put(a[len(a)-1], string(cmd.Stdin))
		return ok("")
	case "sddm":
		if c.sddmConf {
			return ok("[General]\nDefaultSession=\n")
		}
		return ok("[General]\n")
	case "busctl":
		switch {
		case slices.Contains(a, "FindUserByName"):
			return ok(`o "/org/freedesktop/Accounts/User-` + a[len(a)-1] + `"` + "\n")
		case slices.Contains(a, "get-property"):
			return ok(`s "` + c.choice[a[4]+a[6]] + `"` + "\n")
		}
		c.choice[a[4]+strings.TrimPrefix(a[6], "Set")] = a[8]
		return ok("")
	case "systemctl":
		return c.systemctl(a, ok, fail)
	}
	return fail("unexpected command " + cmd.Name)
}

func (c *computer) systemctl(a []string, ok, fail func(string) (execx.Result, error)) (execx.Result, error) {
	a = slices.DeleteFunc(slices.Clone(a), func(s string) bool { return s == "--no-pager" || s == "--no-ask-password" || s == "--" })
	switch a[0] {
	case "daemon-reload":
		return ok("")
	case "get-default":
		return ok(c.target + "\n")
	case "set-default":
		c.target = a[1]
		_ = os.Remove(c.fs.Host(targetFile))
		c.must(os.Symlink("/lib/systemd/system/"+a[1], c.fs.Host(targetFile)))
		return ok("")
	case "start", "stop", "restart":
		n := strings.TrimSuffix(a[1], ".service")
		c.running[n] = a[0] != "stop"
		for id, s := range c.logins {
			if strings.Contains(s, "Class=greeter") {
				delete(c.logins, id)
			}
		}
		if a[0] != "stop" && !c.broken[n] {
			c.logins["g1"] = "Name=dm\nClass=greeter\nSeat=seat0\nType=x11\n"
		}
		return ok("")
	case "show":
		var b strings.Builder
		if i := slices.Index(a, "-p"); i >= 0 {
			a = slices.Delete(a, i+1, i+2)
		}
		for _, n := range a[2:] {
			n = strings.TrimSuffix(n, ".service")
			if n == "gdm" {
				n = "gdm3" // an alias, as in the real packages
			}
			file := "/lib/systemd/system/" + n + ".service"
			if n == "display-manager" {
				file, _ = os.Readlink(c.fs.Host(defaultUnit))
				n = strings.TrimSuffix(path.Base(file), ".service")
			}
			load, state := "loaded", "inactive"
			if !c.fs.Exists(file) {
				load, file = "not-found", ""
			}
			if c.running[n] {
				state = "active"
			}
			fmt.Fprintf(&b, "Id=%s.service\nLoadState=%s\nActiveState=%s\nFragmentPath=%s\nUnitFileState=enabled\nType=simple\n\n", n, load, state, file)
		}
		return ok(b.String())
	}
	return fail("unexpected systemctl " + strings.Join(a, " "))
}

// state describes everything that a rollback must bring back.
func (c *computer) state() string {
	var l []string
	for n := range c.have {
		l = append(l, n)
	}
	slices.Sort(l)
	u, _ := os.Readlink(c.fs.Host(defaultUnit))
	var files []string
	_ = filepath.WalkDir(c.fs.Host("/etc"), func(p string, d fs.DirEntry, _ error) error {
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			files = append(files, strings.TrimPrefix(p, c.fs.Host("/"))+"="+string(b))
		}
		return nil
	})
	return fmt.Sprint(l, u, files, c.choice, c.fs.ReadString(sddmState), c.fs.ReadString(greeterState))
}

// do plans and runs an operation as a person would confirm it.
func do(t *testing.T, env *operation.Env, id string, params any) (operation.Plan, operation.Outcome, error) {
	t.Helper()
	b, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	reg := Registry()
	if id == operation.TrialKeep || id == operation.TrialUndo {
		reg = operation.TrialRegistry(reg)
	}
	op, err := reg.New(id, b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		return p, operation.Outcome{}, err
	}
	again, _ := reg.New(id, b)
	o := operation.Execute(context.Background(), env, again, operation.Confirmation{Digest: p.Digest(), Typed: p.Phrase}.WithParams(b))
	return p, o, nil
}

func view(t *testing.T, env *operation.Env) View {
	t.Helper()
	v, err := Read(context.Background(), env.Run, env.FS)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func installed(v View) (out []string) {
	for _, s := range v.All {
		if s.State == Installed {
			out = append(out, s.ID)
		}
	}
	return
}

func aptOf(env *operation.Env) packages.APT { return packages.APT{Run: env.Run, FS: env.FS} }

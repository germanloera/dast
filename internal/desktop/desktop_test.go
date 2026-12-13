package desktop

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/operation"
)

func TestCatalog(t *testing.T) {
	all := Catalog() // panics if a file is wrong
	if len(all) != 9 {
		t.Errorf("%d desktops", len(all))
	}
	var ids []string
	for _, d := range all {
		ids = append(ids, d.ID)
		for _, s := range d.Sessions {
			for _, o := range all {
				if o.ID != d.ID && slices.Contains(o.Sessions, s) {
					t.Errorf("%s and %s both claim the session %s", d.ID, o.ID, s)
				}
			}
		}
		for _, c := range d.Components {
			if strings.HasPrefix(c.Any[0], "task-") || strings.HasSuffix(c.Any[0], "-desktop-environment") {
				t.Errorf("%s: %s is a bundle", d.ID, c.Any[0])
			}
		}
	}
	for _, want := range []string{"gnome", "plasma", "xfce", "lxqt", "lxde", "cinnamon", "mate", "budgie", "pantheon"} {
		if !slices.Contains(ids, want) {
			t.Errorf("no %s", want)
		}
	}
}

func TestDetectionNeedsMoreThanPackages(t *testing.T) {
	c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "cinnamon")
	v := view(t, env)
	// Without an X server neither can start, except Cinnamon with Wayland.
	if s, _ := v.Get("xfce"); s.State != Incomplete || !strings.Contains(strings.Join(s.Problems, " "), "Xorg") {
		t.Errorf("xfce: %v %v", s.State, s.Problems)
	}
	if s, _ := v.Get("cinnamon"); s.State != Installed || len(s.Usable()) != 1 {
		t.Errorf("cinnamon: %v %v", s.State, s.Problems)
	}
	if s, _ := v.Get("pantheon"); s.State != Unavailable || len(s.Missing()) == 0 {
		t.Errorf("pantheon: %v", s.State)
	}
	c.install("xserver-xorg", true)
	if got := installed(view(t, env)); !slices.Equal(got, []string{"cinnamon", "xfce"}) {
		t.Errorf("installed: %v", got)
	}
	c.must(os.Remove(c.fs.Host("/usr/bin/xfwm4")))
	if s, _ := view(t, env).Get("xfce"); s.State != Incomplete {
		t.Errorf("without window manager: %v", s.State)
	}
}

// Debian brings the file of Plasma's X11 session without its window manager.
func TestSessionNeedsItsWindowManager(t *testing.T) {
	c, env := newComputer(t, "xserver-xorg")
	c.put("/usr/share/xsessions/plasmax11.desktop", "[Desktop Entry]\nName=Plasma (X11)\nExec=/usr/bin/plasmashell\n")
	c.put("/usr/bin/plasmashell", "")
	if x, err := view(t, env).Session("plasmax11", "x11"); err != nil || x.Usable || !strings.Contains(x.Problem, "kwin_x11") {
		t.Errorf("%v %+v", err, x)
	}
	c.put("/usr/bin/kwin_x11", "")
	if x, err := view(t, env).Session("plasmax11", "x11"); err != nil || !x.Usable {
		t.Errorf("%v %+v", err, x)
	}
}

func TestInstallIsMinimal(t *testing.T) {
	c, env := newComputer(t)
	p, o, err := do(t, env, InstallID, InstallParams{ID: "xfce", Manager: "lightdm", Start: Text})
	if err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if _, ok := c.have["xfce4-terminal"]; ok {
		t.Error("an optional part was installed")
	}
	if !strings.Contains(strings.Join(p.Commands, " "), "--no-install-recommends") {
		t.Error(p.Commands)
	}
	if c.target != "multi-user.target" || len(c.running) > 0 {
		t.Errorf("starts %s, running %v", c.target, c.running)
	}
	v := view(t, env)
	if dm, ok := v.Default(); !ok || dm.Name != "lightdm" || !strings.Contains(c.debconf, "lightdm") {
		t.Errorf("default %v, debconf %q", dm.Name, c.debconf)
	}
	if v.DefaultSession != "xfce" {
		t.Errorf("the only desktop is not the default: %q", v.DefaultSession)
	}
	if _, o, _ = do(t, env, InstallID, InstallParams{ID: "xfce"}); o.Status != operation.Nothing {
		t.Errorf("again: %+v", o)
	}
}

func TestInstallValidation(t *testing.T) {
	_, env := newComputer(t)
	for name, p := range map[string]InstallParams{
		"nothing chosen":         {},
		"unknown desktop":        {ID: "windows"},
		"not offered":            {ID: "pantheon"},
		"foreign part":           {ID: "xfce", Components: []string{"bash"}},
		"start not said":         {ID: "xfce", Manager: "lightdm"},
		"graphics without login": {ID: "xfce", Start: Graphical},
		"unknown manager":        {ID: "xfce", Manager: "nosuch", Start: Text},
		"bad start":              {ID: "xfce", Start: "later"},
	} {
		if _, _, err := do(t, env, InstallID, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSecondManagerDoesNotTakeOver(t *testing.T) {
	c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "lightdm")
	_, o, err := do(t, env, InstallID, InstallParams{Manager: "gdm3"})
	if err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if dm, _ := view(t, env).Default(); dm.Name != "lightdm" {
		t.Errorf("default is %s", dm.Name)
	}
	if c.target != "graphical.target" {
		t.Error("the start changed")
	}
}

func TestFailedInstallReturns(t *testing.T) {
	c, env := newComputer(t)
	before := c.state()
	c.failApt = true
	_, o, err := do(t, env, InstallID, InstallParams{ID: "xfce", Manager: "lightdm", Start: Graphical})
	if err != nil || o.Status != operation.RolledBack {
		t.Fatalf("%v %+v", err, o)
	}
	if now := c.state(); now != before {
		t.Errorf("before %s\nafter  %s", before, now)
	}
	if r, err := readRecord(env.FS); err != nil || len(r) != 0 {
		t.Errorf("record %v %v", r, err)
	}
}

func TestInstallLosesNetwork(t *testing.T) {
	c, env := newComputer(t)
	b, _ := json.Marshal(InstallParams{ID: "cinnamon"})
	op, _ := Registry().New(InstallID, b)
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil || !strings.Contains(strings.Join(p.Warnings, " "), "NetworkManager") {
		t.Fatalf("%v %v", err, p.Warnings)
	}
	world["nemo"] = pkg{files: []string{"/proc/net/route\x00Iface\n"}} // the route disappears
	defer func() { world["nemo"] = pkg{} }()
	op, _ = Registry().New(InstallID, b)
	o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
	if o.Status != operation.RolledBack || !strings.Contains(o.Error, "network") {
		t.Errorf("%+v", o)
	}
	if _, ok := c.have["cinnamon"]; ok {
		t.Error("still installed")
	}
}

func TestRemovalReturnsToTheStart(t *testing.T) {
	c, env := newComputer(t)
	before := c.state()
	if _, o, err := do(t, env, InstallID, InstallParams{ID: "xfce", Components: []string{"xfce4-terminal"}, Manager: "lightdm", Start: Text}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "xfce"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	// What the login manager needs stays with it.
	for _, n := range []string{"xserver-xorg", "lightdm", "adwaita-icon-theme"} {
		if _, ok := c.have[n]; !ok {
			t.Errorf("%s is gone", n)
		}
	}
	p, o, err := do(t, env, RemoveID, RemoveParams{Manager: "lightdm"})
	if err != nil || o.Status != operation.Done || p.Phrase == "" {
		t.Fatalf("%v %q %+v", err, p.Phrase, o)
	}
	if now := c.state(); now != before {
		t.Errorf("before %s\nafter  %s", before, now)
	}
}

func TestDesktopTakesItsLoginManagerAlong(t *testing.T) {
	c, env := newComputer(t)
	before := c.state()
	if _, o, err := do(t, env, InstallID, InstallParams{ID: "gnome", Manager: "gdm3", Start: Graphical}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "gnome"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if now := c.state(); now != before {
		t.Errorf("before %s\nafter  %s", before, now)
	}
}

// On Ubuntu an installation can bring another program for the message bus. The
// running bus must stay, even though nothing but the desktop brought it.
func TestMessageBusStays(t *testing.T) {
	c, env := newComputer(t)
	if _, o, err := do(t, env, InstallID, InstallParams{ID: "xfce", Start: Text}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if !slices.ContainsFunc(c.calls, func(s string) bool { return strings.Contains(s, "--no-upgrade install") }) {
		t.Error("installed packages would be upgraded in passing")
	}
	c.have["dbus-broker"] = false
	rec, err := readRecord(env.FS)
	c.must(err)
	rec.add("xfce", "dbus-broker")
	c.must(rec.write(env.FS))
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "xfce"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if _, there := c.have["dbus-broker"]; !there {
		t.Error("the message bus was removed")
	}
	if _, there := c.have["xfwm4"]; there {
		t.Error("the desktop is still there")
	}
}

// A package of the base that is only recommended stays. It must not hold what
// the desktop brought, if that is one of several ways to satisfy it.
func TestRemovalKeepsTheBase(t *testing.T) {
	c, env := newComputer(t)
	c.have["base-tool"] = false // recommended by bash
	if _, o, err := do(t, env, InstallID, InstallParams{ID: "xfce", Start: Text}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	c.have["dbus-x11"] = false
	rec, err := readRecord(env.FS)
	c.must(err)
	rec.add("xfce", "dbus-x11")
	c.must(rec.write(env.FS))
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "xfce"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if _, there := c.have["base-tool"]; !there {
		t.Error("a package of the base was removed")
	}
	if _, there := c.have["dbus-x11"]; there {
		t.Error("a package of the desktop stayed")
	}
}

func TestRemovalSparesOthers(t *testing.T) {
	c, env := newComputer(t, "nautilus")
	steps := []InstallParams{{ID: "xfce", Manager: "lightdm", Start: Graphical}, {ID: "cinnamon"}, {ID: "gnome"}}
	for _, p := range steps {
		if _, o, err := do(t, env, InstallID, p); err != nil || o.Status != operation.Done {
			t.Fatalf("%+v: %v %+v", p, err, o)
		}
	}
	if got := installed(view(t, env)); len(got) != 3 {
		t.Fatalf("%v", got)
	}
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "xfce", NextSession: "cinnamon", NextType: "x11"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if got := installed(view(t, env)); !slices.Equal(got, []string{"cinnamon", "gnome"}) {
		t.Errorf("left: %v", got)
	}
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "cinnamon", NextSession: "gnome", NextType: "wayland"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	for n, want := range map[string]bool{"network-manager": true, "nemo": false, "nautilus": true, "old-orphan": true, "gnome-shell": true, "libxfce": false} {
		if _, ok := c.have[n]; ok != want {
			t.Errorf("%s installed: %v", n, ok)
		}
	}
}

func TestRemovalLimits(t *testing.T) {
	c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "gnome-session", "gdm3", "lightdm")
	c.must(setManager(context.Background(), env, "gdm3"))
	// GDM needs GNOME, so a replacement must be named.
	if _, _, err := do(t, env, RemoveID, RemoveParams{ID: "gnome", Packages: []string{"gnome-shell"}}); err == nil || !strings.Contains(err.Error(), "choose the one") {
		t.Errorf("no replacement: %v", err)
	}
	if _, _, err := do(t, env, RemoveID, RemoveParams{ID: "gnome", Packages: []string{"bash"}}); err == nil {
		t.Error("a foreign package was accepted")
	}
	// A running desktop stays.
	c.put("/proc/77/status", "Name:\tgnome-shell\nUid:\t1000\t1000\t1000\t1000\n")
	if _, _, err := do(t, env, RemoveID, RemoveParams{ID: "gnome"}); err == nil || !strings.Contains(err.Error(), "in use by alice") {
		t.Errorf("in use: %v", err)
	}
	c.put("/proc/77/status", "Name:\tgnome-shell\nUid:\t120\t120\t120\t120\n") // the login screen of GDM
	p, o, err := do(t, env, RemoveID, RemoveParams{ID: "gnome", Packages: []string{"gnome-shell", "gnome-session"}, NextManager: "lightdm"})
	if err != nil || o.Status != operation.Done || !strings.Contains(strings.Join(p.Warnings, " "), "GDM") {
		t.Fatalf("%v %+v %v", err, o, p.Warnings)
	}
	if dm, ok := view(t, env).Default(); !ok || dm.Name != "lightdm" {
		t.Errorf("default %v", dm.Name)
	}
}

func TestRemovalAsksForDefault(t *testing.T) {
	c, env := newComputer(t)
	for _, p := range []InstallParams{{ID: "xfce", Manager: "lightdm", Start: Graphical}, {ID: "cinnamon"}} {
		if _, o, err := do(t, env, InstallID, p); err != nil || o.Status != operation.Done {
			t.Fatalf("%v %+v", err, o)
		}
	}
	if _, _, err := do(t, env, RemoveID, RemoveParams{ID: "xfce"}); err == nil || !strings.Contains(err.Error(), "default desktop") {
		t.Errorf("%v", err)
	}
	if _, _, err := do(t, env, RemoveID, RemoveParams{ID: "xfce", NextSession: "xfce", NextType: "x11"}); err == nil {
		t.Error("the removed desktop was accepted as the new default")
	}
	if _, o, err := do(t, env, RemoveID, RemoveParams{ID: "xfce", NextSession: "cinnamon", NextType: "x11"}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if v := view(t, env); v.DefaultSession != "cinnamon" {
		t.Errorf("default %q", v.DefaultSession)
	}
	_ = c
}

func TestSwitchManager(t *testing.T) {
	c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "lightdm", "lightdm-gtk-greeter", "sddm")
	c.running["lightdm"] = true
	before := c.state()

	c.broken["sddm"] = true
	_, o, err := do(t, env, ManagerID, ManagerParams{Name: "sddm", Now: true})
	if err != nil || o.Status != operation.RolledBack {
		t.Fatalf("broken: %v %+v", err, o)
	}
	if now := c.state(); now != before || !c.running["lightdm"] || c.running["sddm"] || !strings.Contains(c.debconf, "lightdm") {
		t.Errorf("running %v, debconf %q\nbefore %s\nafter  %s", c.running, c.debconf, before, now)
	}

	c.broken["sddm"] = false
	p, o, err := do(t, env, ManagerID, ManagerParams{Name: "sddm", Now: true})
	if err != nil || o.Status != operation.Done || p.Phrase != "" || c.running["lightdm"] || !c.running["sddm"] {
		t.Fatalf("%v %+v %v", err, o, c.running)
	}
	// Somebody works at the screen: their session would end.
	c.logins["5"] = "Name=alice\nClass=user\nSeat=seat0\nType=x11\nActive=yes\n"
	b, _ := json.Marshal(ManagerParams{Name: "lightdm", Now: true})
	op, _ := Registry().New(ManagerID, b)
	if p, err = operation.Prepare(context.Background(), env, op); err != nil || p.Phrase == "" || op.Level() != operation.Destructive {
		t.Errorf("%v %+v", err, p)
	}
	if _, o, err = do(t, env, ManagerID, ManagerParams{Name: "lightdm"}); err != nil || o.Status != operation.Done || !c.running["sddm"] {
		t.Errorf("later: %v %+v %v", err, o, c.running)
	}
}

func TestDefaults(t *testing.T) {
	base := []string{"xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "cinnamon", "accountsservice", "gnome-session"}
	for dm, files := range map[string]string{"lightdm": lightdmConf, "gdm3": templateDir + "/administrator", "sddm": sddmState, "sddm new": sddmConf} {
		t.Run(dm, func(t *testing.T) {
			name, _, isNew := strings.Cut(dm, " ")
			c, env := newComputer(t, append(base, name)...)
			c.sddmConf = isNew
			if name == "sddm" {
				c.put(sddmState, "[Last]\nUser=bob\nSession=/usr/share/xsessions/xfce.desktop\n")
			}
			before := c.state()
			if _, o, err := do(t, env, DefaultID, DefaultParams{Session: "cinnamon", Type: "x11"}); err != nil || o.Status != operation.Done {
				t.Fatalf("%v %+v", err, o)
			}
			if !strings.Contains(env.FS.ReadString(files), "cinnamon") || view(t, env).DefaultSession != "cinnamon" {
				t.Errorf("%s: %q", files, env.FS.ReadString(files))
			}
			if before == c.state() {
				t.Error("no change")
			}
			_, o, err := do(t, env, DefaultID, DefaultParams{Session: "nosuch", Type: "x11"})
			if err == nil {
				t.Errorf("unknown session: %+v", o)
			}
			_, o, err = do(t, env, DefaultID, DefaultParams{User: "alice", Session: "cinnamon", Type: "x11"})
			if name == "sddm" {
				if err == nil {
					t.Error("SDDM has no choice for one person")
				}
				return
			}
			if err != nil || o.Status != operation.Done || len(c.choice) != 3 {
				t.Fatalf("%v %+v %v", err, o, c.choice)
			}
			if _, _, err = do(t, env, DefaultID, DefaultParams{User: "mallory", Session: "cinnamon", Type: "x11"}); err == nil {
				t.Error("unknown person")
			}
		})
	}
}

func TestOnce(t *testing.T) {
	for _, dm := range []string{"lightdm", "gdm3", "sddm"} {
		t.Run(dm, func(t *testing.T) {
			c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "cinnamon", "accountsservice", dm)
			p := OnceParams{User: "alice", Session: "cinnamon", Type: "x11"}
			if _, _, err := do(t, env, OnceID, p); err == nil {
				t.Error("accepted without a running login screen")
			}
			c.running[dm] = true
			if dm == "sddm" {
				c.put(sddmState, "[Last]\nUser=bob\nSession=/usr/share/xsessions/xfce.desktop\n")
			} else {
				c.must(setChoice(context.Background(), env.Run, "alice", userChoice{XSession: "xfce"}))
			}
			c.logins["3"] = "Name=alice\nClass=user\nRemote=yes\nType=tty\n"
			before := c.state()
			_, o, err := do(t, env, OnceID, p)
			if err != nil || o.Status != operation.Done || o.Trial == nil || !o.Trial.Once || before == c.state() {
				t.Fatalf("%v %+v", err, o)
			}
			// Nothing else may change in the meantime, and it cannot be kept.
			if _, o, _ := do(t, env, StartID, StartParams{}); o.Status != operation.Refused {
				t.Errorf("meanwhile: %+v", o)
			}
			keep, _ := operation.TrialRegistry(Registry()).New(operation.TrialKeep, []byte(`{"id":"`+o.Trial.ID+`"}`))
			if _, err := operation.Prepare(context.Background(), env, keep); err == nil {
				t.Error("a choice for one login can be kept")
			}

			op, _ := Registry().New(OnceID, o.Trial.Params)
			e := op.(operation.Ender)
			for range 12 {
				if e.Ended(context.Background(), env) {
					t.Fatal("ended without a login")
				}
			}
			c.logins["9"] = "Name=alice\nClass=user\nSeat=seat0\nType=x11\n"
			n := 1
			for ; !e.Ended(context.Background(), env); n++ {
				if n > 20 {
					t.Fatal("the login was not noticed")
				}
			}
			if n < 3 {
				t.Error("no time for the login manager to store the login")
			}
			stop := make(chan struct{})
			close(stop) // the computer shuts down
			if err := operation.Watch(context.Background(), env, Registry(), o.Trial.ID, stop); err != nil {
				t.Fatal(err)
			}
			if now := c.state(); now != before {
				t.Errorf("before %s\nafter  %s", before, now)
			}
			if env.FS.Exists(operation.TrialPath) || env.FS.Exists(oncePath) {
				t.Error("traces are left")
			}
		})
	}
}

func TestGreeterMemory(t *testing.T) {
	c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "cinnamon", "accountsservice", "lightdm")
	c.running["lightdm"] = true
	c.put(greeterState, "[greeter]\nlast-user=bob\nlast-session=xfce\n")
	c.put("/usr/share/lightdm/lightdm.conf.d/01_debian.conf", "[Seat:*]\ngreeter-hide-users=true\n")
	c.must(setChoice(context.Background(), env.Run, "alice", userChoice{}))
	before := c.state()
	_, o, err := do(t, env, OnceID, OnceParams{User: "alice", Session: "cinnamon", Type: "x11"})
	if err != nil || o.Status != operation.Done || !strings.Contains(env.FS.ReadString(greeterState), "last-session=cinnamon") {
		t.Fatalf("%v %+v %q", err, o, env.FS.ReadString(greeterState))
	}
	if _, o, err = do(t, env, operation.TrialUndo, map[string]string{"id": o.Trial.ID}); err != nil || o.Status != operation.Done || c.state() != before {
		t.Fatalf("%v %+v\n%s", err, o, c.state())
	}
	p, o, err := do(t, env, DefaultID, DefaultParams{Session: "cinnamon", Type: "x11"})
	if err != nil || o.Status != operation.Done || !strings.Contains(strings.Join(p.Warnings, " "), "asks for the name") {
		t.Fatalf("%v %+v %v", err, o, p.Warnings)
	}
	if s := env.FS.ReadString(greeterState); strings.Contains(s, "xfce") || !strings.Contains(s, "bob") {
		t.Errorf("%q", s)
	}
}

func TestStart(t *testing.T) {
	c, env := newComputer(t)
	if _, _, err := do(t, env, StartID, StartParams{Graphical: true}); err == nil {
		t.Error("a login screen without login manager")
	}
	c.install("lightdm", true)
	c.running["lightdm"] = true
	if _, o, err := do(t, env, StartID, StartParams{}); err != nil || o.Status != operation.Done || c.target != "multi-user.target" || !c.running["lightdm"] {
		t.Errorf("%v %+v %s", err, o, c.target)
	}
	if _, o, _ := do(t, env, StartID, StartParams{}); o.Status != operation.Nothing {
		t.Errorf("%+v", o)
	}
	if _, o, _ := do(t, env, StartID, StartParams{Graphical: true}); o.Status != operation.Done || c.target != "graphical.target" {
		t.Errorf("%+v", o)
	}
}

func TestPrepareLaunch(t *testing.T) {
	c, env := newComputer(t, "xfce4-session", "xfwm4", "xfce4-panel", "xserver-xorg", "gnome-session")
	c.logins["4"] = "Name=alice\nClass=user\nSeat=seat0\nType=tty\nRemote=no\n"
	vars := map[string]string{"XDG_SESSION_ID": "4"}
	at := Place{TTY: "/dev/tty3", User: "alice", Env: func(k string) string { return vars[k] }}
	try := func(at Place, id, typ string) (Launch, error) {
		return Prepare(context.Background(), env.Run, env.FS, view(t, env), at, id, typ)
	}
	if _, err := try(at, "gnome", "wayland"); err == nil || !strings.Contains(err.Error(), "only through a login manager") {
		t.Errorf("new GNOME: %v", err)
	}
	c.put("/usr/libexec/gnome-session-binary", "")
	if _, err := try(at, "gnome", "wayland"); err == nil || !strings.Contains(err.Error(), "dbus-run-session") {
		t.Errorf("no bus: %v", err)
	}
	c.put("/usr/bin/dbus-run-session", "")
	l, err := try(at, "gnome", "wayland")
	if err != nil || strings.Join(l.Argv, " ") != "/usr/bin/dbus-run-session -- gnome-session" || !slices.Contains(l.Env, "XDG_SESSION_TYPE=wayland") {
		t.Errorf("%v %+v", err, l)
	}
	if _, err := try(at, "xfce", "x11"); err != NeedsXinit {
		t.Errorf("no xinit: %v", err)
	}
	c.put("/usr/bin/startx", "")
	c.put("/etc/X11/Xsession", "")
	if l, err = try(at, "xfce", "x11"); err != nil || strings.Join(l.Argv, " ") != "/usr/bin/startx /etc/X11/Xsession xfce4-session -- vt3 -keeptty" {
		t.Errorf("%v %+v", err, l)
	}
	root, pts, remote := at, at, at
	root.Root, pts.TTY, remote.Env = true, "/dev/pts/2", func(k string) string { return map[string]string{"SSH_CONNECTION": "1"}[k] }
	for name, p := range map[string]Place{"root": root, "terminal window": pts, "ssh": remote} {
		if _, err := try(p, "gnome", "wayland"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c.logins["8"] = "Name=bob\nClass=user\nSeat=seat0\nType=wayland\n"
	if _, err := try(at, "gnome", "wayland"); err == nil || !strings.Contains(err.Error(), "bob") {
		t.Errorf("second session: %v", err)
	}
	delete(c.logins, "8")
	c.put("/proc/77/status", "Name:\txfce4-session\nUid:\t1000\t1000\t1000\t1000\n")
	if _, err := try(at, "gnome", "wayland"); err == nil {
		t.Error("second session of the same person")
	}
}

func TestExecLine(t *testing.T) {
	for in, want := range map[string]string{
		"[Desktop Entry]\nExec=env A=b startplasma %U\n":            "env A=b startplasma",
		"[Other]\nExec=wrong\n[Desktop Entry]\nExec = \"/bin/x\"\n": "/bin/x",
	} {
		if got, err := execLine(in); err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "[Desktop Entry]\nName=x\n", "[Desktop Entry]\nExec=a; rm -rf /\n", "[Desktop Entry]\nExec=sh -c \"a $(b)\"\n"} {
		if got, err := execLine(in); err == nil {
			t.Errorf("%q: accepted %q", in, got)
		}
	}
}

func TestSetKey(t *testing.T) {
	for _, c := range [][2]string{
		{"", "[S]\nK=v\n"}, {"[S]\nK=old\nX=1\n", "[S]\nK=v\nX=1\n"}, {"[S]\nX=1\n\n[T]\nK=t\n", "[S]\nX=1\n\nK=v\n[T]\nK=t\n"},
		{"[T]\nK=t", "[T]\nK=t\n[S]\nK=v\n"}, {"[S]\nK=a\nK=b\n", "[S]\nK=v\n"},
	} {
		if got := string(setKey([]byte(c[0]), "S", "K", "v")); got != c[1] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
}

func TestProfile(t *testing.T) {
	_, env := newComputer(t)
	for _, p := range []InstallParams{{ID: "xfce", Components: []string{"xfce4-terminal"}, Manager: "lightdm", Start: Text}, {ID: "gnome"}} {
		if _, o, err := do(t, env, InstallID, p); err != nil || o.Status != operation.Done {
			t.Fatalf("%v %+v", err, o)
		}
	}
	b, _ := json.Marshal(ProfileOf(view(t, env)))
	p, err := ParseProfile(b)
	if err != nil {
		t.Fatal(err)
	}
	if s, n := p.Steps(view(t, env)); len(s)+len(n) > 0 {
		t.Errorf("the same computer differs: %+v %v", s, n)
	}

	_, other := newComputer(t)
	for i := 0; ; i++ {
		steps, notes := p.Steps(view(t, other))
		if len(steps) == 0 {
			break
		}
		if i > 6 || len(notes) > 0 {
			t.Fatalf("%+v %v", steps, notes)
		}
		if _, o, err := do(t, other, steps[0].Operation, steps[0].Params); err != nil || o.Status != operation.Done {
			t.Fatalf("%s: %v %+v", steps[0].Label, err, o)
		}
	}
	got, _ := json.Marshal(ProfileOf(view(t, other)))
	if string(got) != string(b) {
		t.Errorf("want %s\ngot  %s", b, got)
	}

	for _, bad := range []string{"", "{}", `{"format":2,"desktops":[],"start":"text"}`, `{"format":1,"desktops":[{"id":"x"}],"start":"text"}`, `{"format":1,"desktops":[],"start":"text","run":"id"}`,
		`{"format":1,"desktops":[],"start":"text","default_session":"../x"}`, `{"format":1,"desktops":[{"id":"xfce","components":["a b"]}],"start":"text"}`, `{"format":1,"desktops":[],"start":"text","login_manager":"rm"}`} {
		if _, err := ParseProfile([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestEntailed(t *testing.T) {
	_, env := newComputer(t)
	s, _ := view(t, env).Get("gnome")
	parts, by, err := Entailed(context.Background(), aptOf(env), s)
	if err != nil || !slices.Equal(parts, []string{"nautilus"}) || by["nautilus"] != "gnome-shell" {
		t.Errorf("%v %v %v", parts, by, err)
	}
}

func TestSessionOfUnknownDesktopIsShown(t *testing.T) {
	c, env := newComputer(t)
	c.put("/usr/bin/sway", "")
	c.put("/usr/share/wayland-sessions/sway.desktop", "[Desktop Entry]\nName=Sway\nExec=sway\n")
	if v := view(t, env); len(v.Other) != 1 || v.Other[0] != (detection.DesktopSession{ID: "sway", Name: "Sway", Type: "wayland", Program: "sway", Usable: true}) {
		t.Errorf("%+v", v.Other)
	}
}

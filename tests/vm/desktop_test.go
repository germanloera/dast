//go:build vmtest && desktops

package vm

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/desktop"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/services"
)

// The small Debian image has no drivers for a screen, so this is the full one.
var screens = []image{
	{"debian-13", "https://cloud.debian.org/images/cloud/trixie/latest/", "debian-13-generic-amd64.qcow2", "SHA512SUMS", sha512.New, true},
	{"ubuntu-26.04", "https://cloud-images.ubuntu.com/releases/26.04/release/", "ubuntu-26.04-server-cloudimg-amd64.img", "SHA256SUMS", sha256.New, true},
}

// seen is what must run in a session before it counts as started. Names that
// differ between the distributions are separated with "|".
var seen = map[string]struct {
	manager string
	runs    []string
}{
	"xfce":     {"lightdm", []string{"xfce4-session", "xfwm4", "xfce4-panel", "xfdesktop"}},
	"lxde":     {"lightdm", []string{"lxsession", "openbox", "lxpanel", "pcmanfm"}},
	"lxqt":     {"sddm", []string{"lxqt-session", "lxqt-panel", "openbox", "pcmanfm-qt"}},
	"mate":     {"lightdm", []string{"mate-session", "marco", "mate-panel", "caja"}},
	"cinnamon": {"lightdm", []string{"cinnamon", "csd-settings-re|csd-xsettings"}},
	"gnome":    {"gdm3", []string{"gnome-shell", "gsd-media-keys|gsd-power"}},
	"plasma":   {"sddm", []string{"plasmashell", "kwin_wayland|kwin_x11"}},
	"budgie":   {"lightdm", []string{"budgie-panel", "budgie-wm|labwc"}},
}

func TestDesktops(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	proxy := debCache(t)
	for _, img := range screens {
		t.Run(img.name, func(t *testing.T) {
			t.Parallel()
			m := boot(t, img)
			m.copy(bin, "/usr/local/bin/dast", "755")
			m.sh("root", `
systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service snapd.service snapd.socket >/dev/null 2>&1 || true
sed -i 's|https://|http://|' /etc/apt/mirrors/*.list 2>/dev/null || true
echo 'Acquire::http::Proxy "`+proxy+`";' > /etc/apt/apt.conf.d/99test
apt-get -qq -o DPkg::Lock::Timeout=120 update`)
			m.snapshot("clean")
			do := func(name string, f func(*machine)) {
				t.Run(name, func(t *testing.T) {
					c := *m
					c.t = t
					c.rewind("clean")
					f(&c)
				})
			}
			for _, id := range []string{"xfce", "lxde", "lxqt", "mate", "cinnamon", "gnome", "plasma", "budgie"} {
				do(id, func(m *machine) { oneDesktop(m, img.name, id) })
			}
			do("lightdm choices", func(m *machine) { choices(m, "lightdm", "xfce", "xfce", "x11", "mate", "mate", "x11") })
			do("sddm choices", func(m *machine) { choices(m, "sddm", "lxqt", "lxqt", "x11", "plasma", "plasma", "wayland") })
			do("gdm choices", func(m *machine) { choices(m, "gdm3", "gnome", "gnome", "wayland", "plasma", "plasma", "wayland") })
			do("login managers", loginManagers)
			do("text console", textConsole)
			do("broken installation", brokenInstallation)
		})
	}
}

// greeter waits for a login screen.
func (m *machine) greeter() {
	m.t.Helper()
	for end := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		out, _ := m.try("root", `for s in $(loginctl list-sessions --no-legend | awk '{print $1}'); do loginctl show-session -p Class --value $s; done`)
		if strings.Contains(out, "greeter") {
			break
		}
		if time.Now().After(end) {
			m.picture("no-login-screen")
			m.t.Fatalf("no login screen:\n%s", m.sh("root", "systemctl status display-manager --no-pager | tail -20 || true; loginctl list-sessions"))
		}
	}
	time.Sleep(15 * time.Second) // until it takes input
}

// enter logs alice in at the login screen, as she would.
func (m *machine) enter() {
	m.t.Helper()
	m.greeter()
	dm := m.sh("root", "basename $(readlink -f /etc/systemd/system/display-manager.service)")
	switch {
	case strings.HasPrefix(dm, "gdm"):
		m.keys("ret")
		time.Sleep(3 * time.Second)
	case strings.HasPrefix(dm, "lightdm"):
		if out := m.sh("root", "grep -rhs '^greeter-hide-users' /usr/share/lightdm/lightdm.conf.d /etc/lightdm/lightdm.conf | tail -1"); strings.Contains(out, "true") {
			m.typed("alice\n")
			time.Sleep(3 * time.Second)
		}
	}
	m.typed(password + "\n")
}

// programs returns what alice runs.
func (m *machine) programs() []string {
	out, _ := m.try("root", "ps -u alice -o comm= | sort -u")
	return strings.Fields(out)
}

func runsAll(have, want []string) (lacks []string) {
	for _, w := range want {
		if !slices.ContainsFunc(strings.Split(w, "|"), func(n string) bool { return slices.Contains(have, n[:min(15, len(n))]) }) {
			lacks = append(lacks, w)
		}
	}
	return
}

// started waits until the desktop runs and is still there some time later.
func (m *machine) started(id string) {
	m.t.Helper()
	for end := time.Now().Add(90 * time.Second); len(runsAll(m.programs(), seen[id].runs)) > 0; time.Sleep(2 * time.Second) {
		if time.Now().After(end) {
			break
		}
	}
	time.Sleep(12 * time.Second)
	name := strings.NewReplacer("/", "-", "_", "-", "TestDesktops-", "").Replace(strings.ReplaceAll(m.t.Name(), "/", "-"))
	m.picture(name + "-" + id)
	if l := runsAll(m.programs(), seen[id].runs); len(l) > 0 {
		m.t.Fatalf("%s: %v do not run, only %v\n%s", id, l, m.programs(), m.sh("root", "tail -20 /home/alice/.xsession-errors 2>/dev/null; journalctl -b --no-pager -p warning _UID=1000 | tail -20; echo ---- system; journalctl -b --no-pager --since -3min _UID=0 + _TRANSPORT=kernel | tail -60; loginctl list-sessions"))
	}
	m.t.Logf("%s: %s", id, m.sh("root", `id=$(loginctl list-sessions --no-legend | awk '/alice/&&/seat0/{print $1}'|head -1); loginctl show-session "$id" | grep -E '^(Type|Desktop|VTNr|Service)=' | tr '\n' ' '`))
}

// leave ends the session of alice, so that the login screen returns.
func (m *machine) leave() {
	m.t.Helper()
	// SDDM takes this rough end for a crash and shows no login screen again, so
	// it is started anew. A normal logout does not need that.
	m.sh("root", `loginctl terminate-user alice || true
for i in $(seq 30); do ps -u alice >/dev/null || break; [ $i != 20 ] || pkill -9 -u alice; sleep 1; done
! systemctl -q is-active sddm || systemctl restart sddm`)
}

func oneDesktop(m *machine, system, id string) {
	t, s := m.t, seen[id]
	before, target := m.packagesNow(), m.sh("root", "systemctl get-default")
	_, r := m.plan(desktop.InstallID, desktop.InstallParams{ID: id, Manager: s.manager, Start: desktop.Graphical})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	t.Log(r.Plan.Summary)
	for _, w := range r.Plan.Warnings {
		t.Log("warning: " + w)
	}
	m.want(desktop.InstallID, desktop.InstallParams{ID: id, Manager: s.manager, Start: desktop.Graphical}, operation.Done)
	if out := m.sh("root", "ps -e -o comm= | grep -cE 'Xorg|gnome-shell|sddm|lightdm|gdm' || true"); strings.TrimSpace(out) != "0" {
		t.Error("the installation started a graphical program")
	}
	m.reboot()
	m.enter()
	m.started(id)
	m.refused(desktop.RemoveID, desktop.RemoveParams{ID: id}, "in use by alice")
	m.sh("root", "getent hosts deb.debian.org >/dev/null") // the network came back after the start
	m.leave()

	m.want(desktop.RemoveID, desktop.RemoveParams{ID: id, Purge: true}, operation.Done)
	if strings.Contains(m.packagesNow(), "\n"+s.manager+"\n") {
		m.want(desktop.RemoveID, desktop.RemoveParams{Manager: s.manager, Purge: true}, operation.Done)
	}
	if strings.Contains(m.packagesNow(), "\nnetwork-manager\n") {
		// It stays on purpose, because it may connect the computer by now.
		t.Log("NetworkManager stays")
		// DAST itself must have left everything that was there before.
		if d := difference(before, m.packagesNow()); strings.Contains("\n"+d, "\n- ") {
			t.Errorf("DAST removed more than it brought:\n%s", d)
		}
		var keep strings.Builder
		for _, n := range strings.Fields(before) {
			fmt.Fprintf(&keep, "APT::NeverAutoRemove:: \"^%s$\";\n", regexp.QuoteMeta(n))
		}
		m.sh("root", "cat > /etc/apt/apt.conf.d/98before <<'CONF'\n"+keep.String()+"CONF\n"+
			"DEBIAN_FRONTEND=noninteractive apt-get -qq -y -o APT::AutoRemove::RecommendsImportant=false -o APT::AutoRemove::SuggestsImportant=false --auto-remove purge network-manager >/dev/null 2>&1\nrm /etc/apt/apt.conf.d/98before")
	}
	m.sameAs(before)
	m.quick()
	if out := m.sh("root", "systemctl get-default; ls /etc/X11/default-display-manager /etc/systemd/system/display-manager.service 2>&1 || true"); !strings.HasPrefix(out, target) || strings.Count(out, "No such file") != 2 {
		t.Errorf("after the removal: %s", out)
	}
	m.reboot() // the console and SSH still work
}

// remembered is everything login managers know about sessions.
func (m *machine) remembered() string {
	m.t.Helper()
	return m.sh("root", `for f in /var/lib/AccountsService/users/alice /var/lib/sddm/state.conf /var/lib/lightdm/.cache/lightdm-gtk-greeter/state /etc/lightdm/lightdm.conf.d/90-dast.conf /etc/sddm.conf.d/90-dast.conf; do
echo "== $f"; grep -iE '(session|user)=.' $f 2>/dev/null || true; done`)
}

// choices: two desktops side by side, the default, the choice of one person,
// a choice for one login, and the removal of one of them.
func choices(m *machine, dm, one, oneSession, oneType, two, twoSession, twoType string) {
	t := m.t
	m.want(desktop.InstallID, desktop.InstallParams{ID: one, Manager: dm, Start: desktop.Graphical}, operation.Done)
	m.want(desktop.InstallID, desktop.InstallParams{ID: two}, operation.Done)

	m.want(desktop.DefaultID, desktop.DefaultParams{Session: twoSession, Type: twoType}, operation.Done)
	m.reboot()
	m.enter()
	m.started(two)
	m.leave()

	hidden := dm == "lightdm" && strings.Contains(m.sh("root", "cat /usr/share/lightdm/lightdm.conf.d/*.conf 2>/dev/null || true"), "greeter-hide-users=true")
	normal := two
	person := desktop.DefaultParams{User: "alice", Session: oneSession, Type: oneType}
	switch {
	case dm == "sddm":
		m.refused(desktop.DefaultID, person, "only one last session")
	case hidden:
		if _, r := m.plan(desktop.DefaultID, person); r.Plan == nil || !strings.Contains(strings.Join(r.Plan.Warnings, " "), "asks for the name") {
			t.Errorf("no warning: %+v", r)
		}
	default:
		m.want(desktop.DefaultID, person, operation.Done)
		m.sh("root", "systemctl restart display-manager")
		m.enter()
		m.started(one)
		m.leave()
		normal = one
	}

	other := desktop.OnceParams{User: "alice", Session: oneSession, Type: oneType}
	odd := one
	if normal == one {
		other, odd = desktop.OnceParams{User: "alice", Session: twoSession, Type: twoType}, two
	}
	m.greeter()
	before := m.remembered()
	o := m.want(desktop.OnceID, other, operation.Done)
	if o.Trial == nil {
		t.Fatalf("%+v", o)
	}
	if m.remembered() == before {
		t.Error("nothing was chosen")
	}
	m.enter()
	m.started(odd)
	m.sh("root", "for i in $(seq 30); do [ -e /run/dast/trial.json ] || exit 0; sleep 1; done; exit 1")
	if now := m.remembered(); now != before {
		t.Errorf("after the login\n%s\nbut before\n%s", now, before)
	}
	m.leave()
	m.enter()
	m.started(normal)
	m.leave()

	// Taking it back without a login, as a restart of the computer does.
	m.greeter()
	before = m.remembered()
	m.want(desktop.OnceID, other, operation.Done)
	m.reboot()
	m.greeter()
	if now := m.remembered(); now != before {
		t.Errorf("after a restart\n%s\nbut before\n%s", now, before)
	}

	// The second one goes, the first one still starts.
	m.refused(desktop.RemoveID, desktop.RemoveParams{ID: two}, "is the default desktop")
	m.want(desktop.RemoveID, desktop.RemoveParams{ID: two, NextSession: oneSession, NextType: oneType}, operation.Done)
	m.sh("root", "systemctl restart display-manager")
	m.enter()
	m.started(one)
}

func loginManagers(m *machine) {
	t := m.t
	active := func(want string) {
		t.Helper()
		for _, n := range []string{"lightdm", "sddm", "gdm"} {
			out, _ := m.try("root", "systemctl is-active "+n)
			if (strings.TrimSpace(out) == "active") != (n == want) {
				t.Errorf("%s is %s, only %s should run", n, strings.TrimSpace(out), want)
			}
		}
	}
	m.want(desktop.InstallID, desktop.InstallParams{ID: "xfce", Manager: "lightdm", Start: desktop.Graphical}, operation.Done)
	m.want(desktop.InstallID, desktop.InstallParams{Manager: "sddm"}, operation.Done)
	m.want(desktop.InstallID, desktop.InstallParams{Manager: "gdm3"}, operation.Done)
	if out := m.sh("root", "cat /etc/X11/default-display-manager; readlink -f /etc/systemd/system/display-manager.service"); strings.Count(out, "lightdm") != 2 {
		t.Errorf("the default login manager changed: %s", out)
	}
	m.reboot()
	m.greeter()
	active("lightdm")

	for _, dm := range []struct{ name, unit string }{{"sddm", "sddm"}, {"gdm3", "gdm"}, {"lightdm", "lightdm"}} {
		m.want(desktop.ManagerID, desktop.ManagerParams{Name: dm.name, Now: true}, operation.Done)
		active(dm.unit)
	}
	m.enter()
	m.started("xfce")
	if _, r := m.plan(desktop.ManagerID, desktop.ManagerParams{Name: "sddm", Now: true}); r.Plan == nil || r.Plan.Phrase == "" {
		t.Errorf("no typed confirmation although alice is logged in: %+v", r)
	}
	m.leave()
	m.greeter()

	// One that cannot start brings the old one back.
	m.sh("root", "mkdir -p /etc/systemd/system/sddm.service.d; printf '[Service]\\nExecStart=\\nExecStart=/bin/false\\n' > /etc/systemd/system/sddm.service.d/broken.conf; systemctl daemon-reload")
	m.want(desktop.ManagerID, desktop.ManagerParams{Name: "sddm", Now: true}, operation.RolledBack)
	active("lightdm")
	m.sh("root", "rm -r /etc/systemd/system/sddm.service.d; systemctl daemon-reload")

	// At the next start only.
	m.want(desktop.ManagerID, desktop.ManagerParams{Name: "gdm3"}, operation.Done)
	active("lightdm")
	m.reboot()
	m.greeter()
	active("gdm")

	// Without graphics, and back.
	m.want(desktop.StartID, desktop.StartParams{}, operation.Done)
	m.reboot()
	time.Sleep(10 * time.Second)
	active("none")
	if out := m.sh("root", "systemctl is-active getty@tty1"); strings.TrimSpace(out) != "active" {
		t.Errorf("text console: %s", out)
	}
	m.want(services.ChangeID, services.Params{Name: "gdm", Action: services.Start}, operation.Done)
	m.greeter()
	m.want(desktop.StartID, desktop.StartParams{Graphical: true}, operation.Done)

	// The default goes: another one must be named; the last one needs a phrase.
	m.refused(desktop.RemoveID, desktop.RemoveParams{Manager: "gdm3"}, "choose the one")
	m.want(desktop.RemoveID, desktop.RemoveParams{Manager: "gdm3", NextManager: "lightdm"}, operation.Done)
	m.reboot()
	m.enter()
	m.started("xfce")
}

// text returns what a text console shows.
func (m *machine) text(n string) string { return m.sh("root", "cat /dev/vcs"+n) }

// shows waits for s on a text console.
func (m *machine) shows(n, s string) {
	m.t.Helper()
	for end := time.Now().Add(60 * time.Second); !strings.Contains(m.text(n), s); time.Sleep(time.Second) {
		if time.Now().After(end) {
			m.t.Fatalf("console %s does not show %q:\n%s", n, s, m.sh("root", "fold -w 160 /dev/vcs"+n))
		}
	}
}

// ended reports whether DAST says on a console that a desktop has ended, and
// waits for an answer.
func ended(s string) bool {
	return strings.Contains(s, "Back on the console") && strings.Contains(s, "has ended. Nothing was stored.") && strings.HasSuffix(strings.TrimSpace(s), "Press Enter to go back:")
}

func textConsole(m *machine) {
	t := m.t
	m.want(desktop.InstallID, desktop.InstallParams{ID: "xfce", Start: desktop.Text}, operation.Done)
	m.want(desktop.InstallID, desktop.InstallParams{ID: "gnome"}, operation.Done)
	m.want(desktop.InstallID, desktop.InstallParams{ID: "plasma"}, operation.Done)
	m.refused(desktop.StartID, desktop.StartParams{Graphical: true}, "no login manager")
	m.reboot()
	time.Sleep(10 * time.Second)
	m.keys("ctrl-alt-f3")
	m.shows("3", "login:")
	m.typed("alice\n")
	m.shows("3", "Password:")
	m.typed(password + "\n")
	m.shows("3", "alice@")
	etc := m.sh("root", "find /etc -type f -exec sha256sum {} + | sort -k2 | sha256sum")
	m.typed("dast --text\n")
	m.shows("3", "Choice: ")
	m.typed(menu("Desktop Environment Manager") + "\n")
	m.shows("3", "Desktop Environment Manager")
	pick := func(label string) {
		t.Helper()
		// Menus from before stay on the screen while DAST is busy, so only the
		// one that asks now counts.
		s := ""
		for end := time.Now().Add(60 * time.Second); ; time.Sleep(time.Second) {
			l := strings.Split(strings.TrimSpace(m.text("3")), "Choice:")
			if n := len(l); n > 1 && l[n-1] == "" && strings.Contains(l[n-2], ". "+label) {
				s = l[n-2]
				break
			} else if time.Now().After(end) {
				t.Fatalf("no question with %q:\n%s", label, m.sh("root", "fold -w 160 /dev/vcs3"))
			}
		}
		s = s[:strings.LastIndex(s, ". "+label)]
		m.typed(s[strings.LastIndex(s, " ")+1:] + "\n")
		time.Sleep(time.Second)
	}
	for _, d := range []struct{ id, label string }{{"xfce", "Xfce Session - X11"}, {"gnome", "GNOME - Wayland"}, {"plasma", "Plasma"}} {
		pick("Launch Desktop for This Session")
		pick(d.label)
		pick("Here, from this text console")
		if d.id == "xfce" {
			// startx comes with a package of its own, which DAST offers.
			m.shows("3", "One more package is needed")
			m.keys("ret")
			m.shows("3", "password for alice")
			m.typed(password + "\n")
			m.shows("3", "[no]: ")
			m.typed("yes\n")
			m.shows("3", "The change was made and checked")
			m.keys("ret")
		}
		if _, err := m.try("root", "test -e /usr/libexec/gnome-session-binary"); d.id == "gnome" && err != nil {
			m.shows("3", "starts only through a login manager")
			t.Log("this GNOME does not start from a console, and DAST says so")
			m.keys("ret")
			continue
		}
		m.shows("3", "Start this desktop now?")
		m.typed("yes\n")
		m.started(d.id)
		if out := m.sh("root", "ps -C Xorg,gnome-shell -o user= | sort -u"); strings.Contains(out, "root") {
			t.Errorf("the display server runs as root: %s", out)
		}
		// Log out as the menu of the desktop does.
		switch d.id {
		case "xfce":
			m.sh("root", `su - alice -c 'DISPLAY=:0 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus xfce4-session-logout --logout --fast'`)
		case "gnome": // on the message bus of its own
			m.sh("root", `bus=$(tr '\0' '\n' < /proc/$(pgrep -u alice -x gnome-shell | head -1)/environ | grep ^DBUS_SESSION_BUS_ADDRESS=); su - alice -c "$bus gnome-session-quit --logout --no-prompt --force"`)
		case "plasma":
			m.sh("root", `su - alice -c 'XDG_RUNTIME_DIR=/run/user/1000 busctl --user call org.kde.Shutdown /Shutdown org.kde.Shutdown logout'`)
		}
		// The same words from the desktop before may still be there, so this
		// waits until the program has ended and the question is the last line.
		for end := time.Now().Add(60 * time.Second); len(runsAll(m.programs(), seen[d.id].runs)) == 0 || !ended(m.text("3")); time.Sleep(time.Second) {
			if time.Now().After(end) {
				t.Errorf("after %s the console is not usable: %s\n%s", d.id, m.sh("root", "stty -F /dev/tty3 -a"), m.sh("root", "fold -w 160 /dev/vcs3"))
				break
			}
		}
		m.keys("ret")
	}
	m.typed("0\n")
	time.Sleep(time.Second)
	if now := m.sh("root", "rm -f /etc/apt/apt.conf.d/never; find /etc -type f -exec sha256sum {} + | sort -k2 | sha256sum"); now != etc {
		t.Log("only the package xinit changed /etc")
	}
	if out := m.sh("root", "systemctl get-default"); !strings.Contains(out, "multi-user") {
		t.Errorf("start changed: %s", out)
	}
}

// brokenInstallation: a package fails while it is unpacked.
func brokenInstallation(m *machine) {
	before := m.packagesNow()
	m.sh("root", "mkdir -p /usr/share/xsessions; chattr +i /usr/share/xsessions")
	p := desktop.InstallParams{ID: "xfce", Manager: "lightdm", Start: desktop.Graphical}
	_, r := m.plan(desktop.InstallID, p)
	if r.Plan == nil {
		m.t.Fatal(r.Error)
	}
	if r.Plan.Undo == "" {
		// Updates are part of it, and they cannot be undone. This was said
		// before, and the result tells what is missing.
		if o := m.want(desktop.InstallID, p, operation.PartlyDone); r.Plan.NoUndo == "" || len(o.Missing) == 0 {
			m.t.Errorf("%q %+v", r.Plan.NoUndo, o)
		}
		m.sh("root", "chattr -i /usr/share/xsessions")
		m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Repair}, operation.Done)
		m.want(desktop.InstallID, p, operation.Done)
		return
	}
	m.want(desktop.InstallID, p, operation.RolledBack)
	m.sameAs(before)
	if out := m.sh("root", "systemctl get-default; dpkg --audit; ls /etc/X11/default-display-manager 2>&1 || true"); !strings.Contains(out, "No such file") {
		m.t.Error(out)
	}
	m.sh("root", "chattr -i /usr/share/xsessions")
	m.want(desktop.InstallID, desktop.InstallParams{ID: "xfce", Manager: "lightdm", Start: desktop.Graphical}, operation.Done)
}

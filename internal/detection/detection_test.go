package detection_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/compatibility"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/tests/fixtures"
)

func run(t *testing.T, h *detection.Host) *detection.Report {
	t.Helper()
	return detection.Detect(context.Background(), h, 5*time.Second)
}

func TestDistributions(t *testing.T) {
	cases := map[string]struct {
		family         compatibility.Family
		base, channel  string
		init, net, fwl string
	}{
		"debian-stable":   {"debian", "trixie", "release", "systemd", "", ""},
		"debian-testing":  {"debian", "forky", "testing", "systemd", "", ""},
		"debian-unstable": {"debian", "forky", "unstable", "systemd", "", ""},
		"ubuntu-lts":      {"ubuntu", "noble", "long-term support", "systemd", "netplan", "ufw (active)"},
		"mint":            {"ubuntu", "noble", "release", "systemd", "", ""},
		"lmde":            {"debian", "trixie", "release", "systemd", "", ""},
		"mx-sysvinit":     {"debian", "trixie", "release", "sysvinit", "ifupdown", ""},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			trees := []fixtures.Tree{fixtures.Base, fixtures.Distributions[name]}
			if want.init == "systemd" {
				trees = append(trees, fixtures.Systemd)
			}
			r := run(t, fixtures.Host(fixtures.Build(t, trees...), nil))
			p := compatibility.Resolve(r)
			if p.Family != want.family || p.BaseCodename != want.base || p.Channel != want.channel {
				t.Errorf("profile %s/%s/%s", p.Family, p.BaseCodename, p.Channel)
			}
			if r.OS.Init != want.init {
				t.Errorf("init %q", r.OS.Init)
			}
			if got := p.Capability("network").Backend; got != want.net {
				t.Errorf("network %q", got)
			}
			if got := p.Capability("firewall").Backend; got != want.fwl {
				t.Errorf("firewall %q", got)
			}
			if !p.Capability("packages").Usable || !p.Capability("elevation").Usable {
				t.Errorf("capabilities %+v", p.Capabilities)
			}
		})
	}
}

func TestCommonFacts(t *testing.T) {
	r := run(t, fixtures.Host(fixtures.Build(t, fixtures.Base, fixtures.Distributions["debian-stable"], fixtures.Systemd), nil))
	if r.OS.UptimeSeconds != 90061 || r.Hardware.CPUThreads != 2 || r.Hardware.CPUCores != 1 || r.Virtualization.CPU != "AMD-V" {
		t.Errorf("os/hardware: %+v %+v", r.OS, r.Hardware)
	}
	if !slices.Equal(r.Packages.Suites, []string{"trixie"}) || r.Packages.Installed != 2 ||
		!slices.Equal(r.Packages.Broken, []string{"bad (half-configured)"}) {
		t.Errorf("packages: %+v", r.Packages)
	}
	if !slices.Equal(r.Accounts.Admins, []string{"alice", "bob"}) { // bob through the primary group
		t.Errorf("admins: %v", r.Accounts.Admins)
	}
	var mounts []string
	for _, m := range r.Storage.Mounts {
		mounts = append(mounts, m.Target)
		if m.Measured == (m.FSType == "nfs4") {
			t.Errorf("%s: measured=%v", m.Target, m.Measured)
		}
	}
	if !slices.Equal(mounts, []string{"/", "/srv/my data", "/mnt/nas"}) {
		t.Errorf("mounts: %q", mounts)
	}
	if p := r.Storage.Mounts[0].UsedPercent(); p != 45 { // 40 of 90 GiB, rounded up like df
		t.Errorf("used %d%%", p)
	}
	if len(r.Network.Gateways) != 2 || r.Network.Gateways[0].Address != "10.0.2.2" || r.Network.Gateways[1].Address != "fe80::2" {
		t.Errorf("gateways: %+v", r.Network.Gateways)
	}
	want := []detection.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 22, UID: "0", Process: "sshd"},
		{Protocol: "tcp", Address: "127.0.0.1", Port: 631, UID: "0"}, {Protocol: "tcp", Address: "::1", Port: 631, UID: "0"}}
	if !slices.Equal(r.Ports, want) || r.Ports[0].Local() || !r.Ports[2].Local() {
		t.Errorf("ports: %+v", r.Ports)
	}
}

func TestDesktopSessionsAreVerified(t *testing.T) {
	r := run(t, fixtures.Host(fixtures.Build(t, fixtures.Base, fixtures.Distributions["mint"], fixtures.Systemd), map[string]string{
		"systemctl get-default":                         "graphical.target\n",
		"loginctl list-sessions --no-legend --no-pager": "2 1000 alice seat0\n3 1000 alice\n",
		"loginctl show-session -p Name -p Type -p Desktop -p Seat -p Remote -p Active -p Class -- 2": "Name=alice\nSeat=seat0\nDesktop=cinnamon\nRemote=no\nType=x11\nClass=user\nActive=yes\n",
		"loginctl show-session -p Name -p Type -p Desktop -p Seat -p Remote -p Active -p Class -- 3": "Name=alice\nClass=manager\n",
	}))
	d := r.Desktop
	if len(d.Sessions) != 2 || !d.Sessions[0].Usable || d.Sessions[0].Program != "cinnamon-session-cinnamon" ||
		d.Sessions[1].Usable || d.Sessions[1].Program != "/usr/bin/startgone" {
		t.Errorf("sessions: %+v", d.Sessions)
	}
	if d.DefaultSession != "cinnamon" || d.GraphicalBoot != "yes" || len(d.Logins) != 1 || d.Logins[0].Type != "x11" {
		t.Errorf("desktop: %+v", d)
	}
	if len(d.DisplayManagers) != 1 || !d.DisplayManagers[0].Default {
		t.Errorf("display managers: %+v", d.DisplayManagers)
	}
}

func TestXSessionsNeedTheServer(t *testing.T) {
	root := fixtures.Build(t, fixtures.Base, fixtures.Distributions["mint"], fixtures.Systemd)
	if err := os.Remove(filepath.Join(root, "usr/bin/Xorg")); err != nil {
		t.Fatal(err)
	}
	d := run(t, fixtures.Host(root, map[string]string{
		"loginctl list-sessions --no-legend --no-pager":                                               "c1 120 lightdm seat0\n",
		"loginctl show-session -p Name -p Type -p Desktop -p Seat -p Remote -p Active -p Class -- c1": "Name=lightdm\nSeat=seat0\nType=x11\nClass=greeter\n",
	})).Desktop
	if d.Sessions[0].Usable || !strings.Contains(d.Sessions[0].Problem, "Xorg") {
		t.Errorf("%+v", d.Sessions[0])
	}
	if !d.Greeter || len(d.Logins) != 0 {
		t.Errorf("a login screen is not a person: %+v", d)
	}
}

func TestDefaultSessionOfSDDM(t *testing.T) {
	for want, files := range map[string]fixtures.Tree{
		"plasma": {"/etc/sddm.conf.d/kde.conf": "[Autologin]\nRelogin=false\nSession=xfce\nUser=\n", "/var/lib/sddm/state.conf": "[Last]\nUser=x\nSession=/usr/share/wayland-sessions/plasma.desktop\n"},
		"xfce":   {"/etc/sddm.conf.d/kde.conf": "[Autologin]\nSession=xfce\nUser=alice\n", "/var/lib/sddm/state.conf": "[Last]\nSession=/usr/share/wayland-sessions/plasma.desktop\n"},
		"lxqt":   {"/etc/sddm.conf": "[General]\nDefaultSession=lxqt.desktop\n", "/var/lib/sddm/state.conf": "[Last]\nSession=/usr/share/wayland-sessions/plasma.desktop\n"},
		"":       {"/etc/sddm.conf": "[General]\n"},
	} {
		files["/etc/X11/default-display-manager"] = "/usr/bin/sddm\n"
		d := run(t, fixtures.Host(fixtures.Build(t, fixtures.Base, files), nil)).Desktop
		if d.DefaultSession != want || (d.DefaultSource == "") != (want == "") {
			t.Errorf("%q from %q, want %q", d.DefaultSession, d.DefaultSource, want)
		}
	}
}

func TestSysvinit(t *testing.T) {
	r := run(t, fixtures.Host(fixtures.Build(t, fixtures.Base, fixtures.Distributions["mx-sysvinit"]), nil))
	if r.Services.DefaultTarget != "runlevel 5" || len(r.Services.Units) != 1 {
		t.Errorf("services: %+v", r.Services)
	}
	s := r.Security
	if s.SSHServer != "running" || s.SSHSettings["permitrootlogin"] != "no" || s.SSHSettings["port"] != "2222" ||
		s.SSHSettings["passwordauthentication"] != "yes (default)" {
		t.Errorf("ssh: %+v", s)
	}
}

func TestSettingsOfTheRunningServer(t *testing.T) {
	r := run(t, fixtures.Host(fixtures.Build(t, fixtures.Base, fixtures.Distributions["mx-sysvinit"]), map[string]string{
		"sshd -T": "port 22\nport 2022\npermitrootlogin without-password\npubkeyauthentication yes\npasswordauthentication no\nx11forwarding yes\n"}))
	s := r.Security.SSHSettings
	if len(s) != 4 || s["port"] != "22 2022" || s["permitrootlogin"] != "prohibit-password" || s["passwordauthentication"] != "no" {
		t.Errorf("%+v", s)
	}
}

func TestEmptySystem(t *testing.T) {
	r := run(t, fixtures.Host(t.TempDir(), nil))
	if len(r.Checks) != 14 {
		t.Fatalf("%d checks", len(r.Checks))
	}
	for id, c := range r.Checks {
		for _, n := range c.Notes {
			if strings.Contains(n, "internal error") {
				t.Errorf("%s: %s", id, n)
			}
		}
	}
	for _, id := range []string{"containers", "firewall", "desktop", "cockpit", "packages"} {
		if r.Checks[id].Status != detection.Absent {
			t.Errorf("%s is %s", id, r.Checks[id].Status)
		}
	}
	if p := compatibility.Resolve(r); p.Family != compatibility.Unsupported || len(p.Warnings) == 0 {
		t.Errorf("%+v", p)
	}
}

func TestUnreadableIsNotAbsent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	root := fixtures.Build(t, fixtures.Base, fixtures.Distributions["debian-stable"], fixtures.Systemd)
	os.Chmod(filepath.Join(root, "/var/lib/dpkg/status"), 0)
	if s := run(t, fixtures.Host(root, nil)).Checks["packages"].Status; s != detection.NeedsPrivilege {
		t.Fatalf("status %s", s)
	}
}

// Detection must not change anything, on fixtures or on the real machine.
func TestReadOnly(t *testing.T) {
	root := fixtures.Build(t, fixtures.Base, fixtures.Distributions["mint"], fixtures.Systemd)
	snap := func() string {
		var b strings.Builder
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			i, _ := d.Info()
			b.WriteString(p + i.Mode().String() + i.ModTime().String() + "\n")
			return err
		})
		return b.String()
	}
	before := snap()
	run(t, fixtures.Host(root, nil))
	if before != snap() {
		t.Fatal("detection changed the system")
	}
}

func TestRealMachine(t *testing.T) {
	r := detection.Detect(context.Background(), detection.NewHost(), 10*time.Second)
	if r.OS.Kernel == "" || r.Hardware.MemTotal == 0 {
		t.Fatalf("%+v", r.OS)
	}
	if _, err := json.Marshal(r); err != nil {
		t.Fatal(err)
	}
}

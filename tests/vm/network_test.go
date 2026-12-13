//go:build vmtest && hardware

package vm

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
)

// Two more network cards, each with a DHCP server and a router of its own.
var cards = []string{
	"-netdev", "user,id=n1,net=10.9.0.0/24", "-device", "virtio-net-pci,netdev=n1",
	"-netdev", "user,id=n2,net=10.8.0.0/24", "-device", "virtio-net-pci,netdev=n2",
}

// TestHardware needs the full Debian image: the small kernel for clouds has no
// simulated devices.
func TestHardware(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range []image{images[0], images[1]} {
		if img.name == "debian-13" {
			img.file = "debian-13-generic-amd64.qcow2"
		}
		img.graphics = true // for the control socket
		t.Run(img.name, func(t *testing.T) {
			t.Parallel()
			m := boot(t, img, cards...)
			m.copy(bin, "/usr/local/bin/dast", "755")
			m.sh("root", `systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service snapd.service snapd.socket >/dev/null 2>&1 || true
apt-get -qq -o DPkg::Lock::Timeout=120 update
printf 'network:\n  version: 2\n  ethernets:\n    ens4: {dhcp4: true}\n    ens5: {dhcp4: true}\n' > /etc/netplan/60-cards.yaml
chmod 600 /etc/netplan/60-cards.yaml; netplan apply`)
			m.settled("ens5", "10.8.0.15/24")
			m.snapshot("clean")
			do := func(name, from string, f func(*machine)) {
				t.Run(name, func(t *testing.T) {
					c := *m
					c.t = t
					c.rewind(from)
					f(&c)
				})
			}
			debian := img.name == "debian-13"
			do("netplan", "clean", links)
			do("screens", "clean", networkScreens)
			do("time limit", "clean", timeLimit)
			do("hard restart", "clean", hardRestart)
			do("move and back", "clean", moveAndBack)
			do("move", "clean", func(m *machine) { move(m, debian); m.snapshot("nm") })
			do("wifi", "clean", wireless)
			do("ufw", "clean", wallTest(firewall.UFW))
			do("firewalld", "clean", wallTest(firewall.Firewalld))
			do("networkmanager", "nm", links)
			do("networkmanager hard restart", "nm", hardRestart)
			if debian {
				do("ifupdown", "clean", func(m *machine) { ifupdown(m); m.snapshot("ifupdown"); links(m) })
				do("ifupdown hard restart", "ifupdown", hardRestart)
			}
		})
	}
}

// install adds packages from the distribution, not through DAST.
func (m *machine) install(names string) {
	m.t.Helper()
	m.sh("root", "DEBIAN_FRONTEND=noninteractive apt-get -qq -y -o DPkg::Lock::Timeout=120 install --no-install-recommends "+names+" >/dev/null 2>&1")
}

func auto() network.Family { return network.Family{Method: network.Auto} }

func manual(gw string, a ...string) network.Family {
	return network.Family{Method: network.Manual, Addresses: a, Gateway: gw}
}

// ip is what the kernel says about a link. DAST has no part in it.
func (m *machine) ip(link string) string {
	m.t.Helper()
	out, _ := m.try("root", "ip -br address show dev "+link+" 2>&1; ip -d link show dev "+link+" 2>&1; ip route show dev "+link+" 2>&1")
	return out
}

func (m *machine) change(p network.Params) {
	m.t.Helper()
	m.want(network.ChangeID, p, operation.Done)
}

func (m *machine) undo() {
	m.t.Helper()
	m.want(operation.TrialUndo, operation.TrialParams{ID: m.pending()}, operation.Done)
}

// config are the network files of all programs, with their rights. One timer of
// Debian switches itself off at the next full hour.
func (m *machine) config() string {
	m.t.Helper()
	return m.sh("root", `cd /etc; find netplan network NetworkManager cloud/cloud.cfg.d systemd/system/*.wants resolv.conf \( -type f -o -type l \) 2>/dev/null | grep -v apt-listchanges.timer | sort | while read -r f; do stat -c '%n %a %u %N' "$f"; [ -L "$f" ] || sha256sum < "$f"; done`)
}

// links makes every kind of change through the program in charge.
func links(m *machine) {
	t := m.t
	before := m.config()
	one := network.Settings{Name: "ens4", IPv4: manual("", "10.9.0.50/24", "10.9.0.51/24"), IPv6: manual("", "2001:db8:9::50/64"),
		Routes: []network.StaticRoute{{To: "198.51.100.0/24", Via: "10.9.0.2", Metric: 70}}}
	m.change(network.Params{Settings: one})
	has(t, m.ip("ens4"), "10.9.0.50/24", "10.9.0.51/24", "2001:db8:9::50/64", "198.51.100.0/24 via 10.9.0.2")
	if strings.Contains(m.ip("ens4"), "10.9.0.15") {
		t.Error("the old address is still there")
	}
	m.undo()
	m.settled("ens4", "10.9.0.15/24")
	m.settled("ens4", "fe80::")
	if c := m.config(); c != before {
		t.Errorf("not taken back completely:\n%s\nbefore:\n%s", c, before)
	}
	m.change(network.Params{Settings: one})
	m.keep()
	if _, r := m.plan(network.ChangeID, network.Params{Settings: one}); r.Plan == nil || !r.Plan.Nothing {
		t.Errorf("the same change again has something to do: %+v %+v", r, r.Plan)
	}

	vlan := network.Settings{Name: "v20", Kind: network.VLAN, Parent: "ens4", ID: 20, IPv4: manual("", "10.20.0.5/24"), IPv6: network.Family{Method: network.Off}}
	m.change(network.Params{Settings: vlan})
	has(t, m.ip("v20"), "10.20.0.5/24", "vlan protocol 802.1Q id 20")
	m.keep()

	bridge := network.Settings{Name: "br0", Kind: network.Bridge, Members: []string{"ens5"}, IPv4: auto(), IPv6: auto()}
	m.change(network.Params{Settings: bridge})
	has(t, m.ip("br0"), "10.8.0.", "bridge")
	has(t, m.ip("ens5"), "master br0")
	m.undo()
	has(t, m.ip("br0"), "does not exist")
	m.settled("ens5", "10.8.0.15/24")
	m.settled("ens5", "fe80::")

	bond := network.Settings{Name: "bond0", Kind: network.Bond, Members: []string{"ens5"}, Mode: "active-backup", IPv4: manual("", "10.8.0.70/24"), IPv6: auto()}
	m.change(network.Params{Settings: bond})
	has(t, m.ip("bond0"), "10.8.0.70/24", "bond mode active-backup")
	m.keep()

	m.reboot()
	m.settled("bond0", "10.8.0.70/24")
	m.settled("ens4", "10.9.0.50/24")
	m.settled("ens4", "198.51.100.0/24")
	if strings.Contains(m.ip("ens4"), "10.9.0.15") {
		t.Error("an address from the early start stayed")
	}
	m.settled("v20", "10.20.0.5/24")
	if f := m.sh("root", "systemctl --failed --no-legend; ls /etc/systemd/system/dast-return.service /var/lib/dast/trial.json 2>/dev/null || true"); strings.Contains(f, "dast") || strings.Contains(f, "network") {
		t.Errorf("after the restart: %s", f)
	}
	m.change(network.Params{Remove: true, Settings: network.Settings{Name: "v20"}})
	has(t, m.ip("v20"), "does not exist")
	m.keep()
	m.refused(network.ChangeID, network.Params{Remove: true, Settings: network.Settings{Name: "ens4"}}, "cannot be removed")
	m.refused(network.ChangeID, network.Params{Settings: network.Settings{Name: "ens5", IPv4: auto(), IPv6: auto()}}, "belongs to bond0")
}

// settled waits for an address after a start.
func (m *machine) settled(link, want string) {
	m.t.Helper()
	for end := time.Now().Add(60 * time.Second); !strings.Contains(m.ip(link), want); time.Sleep(time.Second) {
		if time.Now().After(end) {
			m.t.Fatalf("%s did not get %s:\n%s", link, want, m.ip(link))
		}
	}
}

// cut gives the link of this very connection an address that nobody reaches.
func (m *machine) cut() {
	m.t.Helper()
	// The test itself comes in through a server that DAST does not know.
	person := m.interactive("alice", "dumb", "sleep 600")
	defer person.stop()
	for end := time.Now().Add(20 * time.Second); !strings.Contains(m.sh("root", "pgrep -u alice -x sleep || true"), "\n"); time.Sleep(time.Second) {
		if time.Now().After(end) {
			m.t.Fatal("alice did not log in")
		}
	}
	wrong := network.Settings{Name: "ens2", IPv4: manual("10.0.2.2", "10.0.2.99/24"), IPv6: auto(), DNS: []string{"10.0.2.3"}}
	r, resp := m.plan(network.ChangeID, network.Params{Settings: wrong})
	if resp.Plan == nil {
		m.t.Fatalf("no plan: %s", resp.Error)
	}
	has(m.t, strings.Join(resp.Plan.Warnings, "\n"), "cut open SSH connections", "also return if the computer restarts")
	r.Action, r.Version = permissions.ActionExecute, strings.Fields(m.sh("root", "dast --version"))[1]
	r.Confirm = operation.Confirmation{Digest: resp.Plan.Digest()}
	b, err := json.Marshal(r)
	if err != nil {
		m.t.Fatal(err)
	}
	m.sh("root", "cat > /root/cut.json <<'REQUEST'\n"+string(b)+"\nREQUEST\nsetsid sh -c 'sleep 1; dast __helper < /root/cut.json > /root/cut.out 2>&1; sync' >/dev/null 2>&1 < /dev/null &")
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
		if !m.answers() {
			break
		}
		if time.Now().After(end) {
			m.t.Fatalf("the connection was not cut: %s", m.sh("root", "cat /root/cut.out"))
		}
	}
	time.Sleep(15 * time.Second) // let the change finish
	if m.answers() {
		m.t.Fatalf("the change did not last: %s", m.sh("root", "cat /root/cut.out"))
	}
}

func (m *machine) answers() bool {
	return exec.Command("timeout", append([]string{"8", "ssh"}, append(m.sshArgs("root"), "true")...)...).Run() == nil
}

// returned checks the state after the old settings came back.
func (m *machine) returned(before, reason string) {
	m.t.Helper()
	has(m.t, m.ip("ens2"), "10.0.2.15/24")
	if c := m.config(); c != before {
		m.t.Errorf("the files differ:\n%s\nbefore:\n%s", c, before)
	}
	has(m.t, m.sh("root", "cat /root/cut.out /var/log/dast/dast.log"), `"status":"done"`, reason)
	if l := m.sh("root", "ls /run/dast/trial.json /var/lib/dast/trial.json /etc/systemd/system/dast-return.service /etc/systemd/system/sysinit.target.wants/dast-return.service 2>/dev/null || true"); l != "" {
		m.t.Errorf("left behind: %s", l)
	}
}

func timeLimit(m *machine) {
	before := m.config()
	m.cut()
	start := time.Now()
	for !m.answers() {
		if time.Since(start) > 8*time.Minute {
			m.t.Fatal("the old settings did not return")
		}
		time.Sleep(5 * time.Second)
	}
	m.t.Logf("reachable again after %s", time.Since(start).Round(time.Second))
	m.sh("root", "sleep 5")
	m.returned(before, "not confirmed")
}

func hardRestart(m *machine) {
	before := m.config()
	m.cut()
	m.monitor("system_reset", map[string]any{})
	time.Sleep(5 * time.Second)
	m.reachable()
	m.sh("root", "systemctl is-system-running --wait >/dev/null || true; sleep 3")
	m.returned(before, "the computer restarted before the change was confirmed")
}

// carriers shows which program controls the links, from their own words.
func (m *machine) carriers() string {
	m.t.Helper()
	return m.sh("root", `systemctl is-active systemd-networkd || true; systemctl is-enabled systemd-networkd || true; nmcli -t -f DEVICE,STATE,CONNECTION device || true`)
}

func moveAndBack(m *machine) {
	m.refused(network.MigrateID, network.MigrateParams{Step: network.ToRenderer}, "not installed")
	m.install("network-manager")
	before := m.config()
	m.refused(network.MigrateID, network.MigrateParams{Step: network.ToRenderer}, "cloud-init")
	m.want(network.MigrateID, network.MigrateParams{Step: network.ToRenderer, CloudInit: true}, operation.Done)
	has(m.t, m.carriers(), "inactive\ndisabled", "ens2:connected:netplan-ens2")
	m.undo()
	has(m.t, m.carriers(), "active\nenabled")
	has(m.t, m.ip("ens2"), "10.0.2.15/24")
	if c := m.config(); c != before {
		m.t.Errorf("not taken back completely:\n%s\nbefore:\n%s", c, before)
	}
	// Without an answer, a restart brings the old program back.
	m.want(network.MigrateID, network.MigrateParams{Step: network.ToRenderer, CloudInit: true}, operation.Done)
	m.sh("root", "echo '\"status\":\"done\"' > /root/cut.out; sync")
	m.monitor("system_reset", map[string]any{})
	time.Sleep(5 * time.Second)
	m.reachable()
	m.sh("root", "systemctl is-system-running --wait >/dev/null || true; sleep 3")
	has(m.t, m.carriers(), "active\nenabled")
	m.returned(before, "the computer restarted before the change was confirmed")
	// A failure in the middle goes back as well.
	m.sh("root", "mv /usr/bin/nmcli /usr/bin/nmcli.real; printf '#!/bin/sh\\nsystemctl is-active -q systemd-networkd || exit 1\\nexec /usr/bin/nmcli.real \"$@\"\\n' > /usr/bin/nmcli; chmod 755 /usr/bin/nmcli")
	if o := m.do(network.MigrateID, network.MigrateParams{Step: network.ToRenderer, CloudInit: true}); o.Status == operation.RolledBack {
		has(m.t, m.carriers(), "active\nenabled")
	} else {
		m.t.Errorf("a failing NetworkManager gave %+v", o)
	}
	if c := m.config(); c != before {
		m.t.Errorf("not taken back after a failure:\n%s", c)
	}
}

func move(m *machine, debian bool) {
	m.install("network-manager")
	m.want(network.MigrateID, network.MigrateParams{Step: network.ToRenderer, CloudInit: true}, operation.Done)
	m.keep()
	m.reboot()
	has(m.t, m.carriers(), "inactive\ndisabled", "ens2:connected:netplan-ens2")
	if !debian {
		m.refused(network.MigrateID, network.MigrateParams{Step: network.ToProfiles}, "Ubuntu")
		return
	}
	m.want(network.MigrateID, network.MigrateParams{Step: network.ToProfiles}, operation.Done)
	m.keep()
	m.reboot()
	has(m.t, m.carriers(), "inactive\ndisabled", "ens2:connected:ens2")
	if l := m.sh("root", "ls /etc/netplan"); l != "" {
		m.t.Errorf("Netplan files are left: %s", l)
	}
}

// ifupdown sets a machine up as older Debian servers are.
func ifupdown(m *machine) {
	m.install("ifupdown bridge-utils ifenslave")
	m.sh("root", `rm /etc/netplan/*
systemctl disable systemd-networkd systemd-networkd.socket systemd-networkd-wait-online 2>/dev/null; systemctl enable networking 2>/dev/null
printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-off.cfg
printf '# kept comment\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n' > /etc/network/interfaces
for i in 2 4 5; do printf 'allow-hotplug ens%s\niface ens%s inet dhcp\n\n' $i $i; done >> /etc/network/interfaces`)
	m.reboot()
	m.settled("ens5", "10.8.0.15/24")
}

// networkScreens changes the link of this connection by hand, like a person.
func networkScreens(m *machine) {
	x := m.interactive("alice", "dumb", "dast --text")
	x.answer("Choice: ", menu("Network Management"))
	x.expect("your SSH connection")
	x.expect("New Bond")
	x.answer("Choice: ", lastItem(x, "Connection Test"))
	x.page("Connections to other computers work")
	x.answer("go back: ", "")
	x.expect("New Bond")
	x.answer("Choice: ", lastItem(x, "ens4"))
	x.expect("Change Addresses")
	x.answer("Choice: ", "2")
	x.answer("assword", password)
	for _, v := range []string{"Fixed addresses", "10.9.0.77/24", "", "Automatic", "", "", "", ""} {
		x.answer("]: ", v)
	}
	x.expect("Cancel")
	x.answer("Choice: ", "1") // cloud-init stays
	x.page("Change now?")
	x.answer("[no]: ", "yes")
	x.answer("go back: ", "")
	x.expect("Does everything still work?")
	if id := m.pending(); id == "" {
		m.t.Error("nothing waits for an answer")
	}
	has(m.t, m.ip("ens4"), "10.9.0.77/24")
	x.answer("Choice: ", lastItem(x, "Keep"))
	x.answer("go back: ", "")
	for end := time.Now().Add(30 * time.Second); m.pending() != ""; time.Sleep(time.Second) {
		if time.Now().After(end) {
			m.t.Fatal("the answer was not taken")
		}
	}
	x.stop()
	if s := m.sh("root", fmt.Sprintf("grep -c %q /var/log/dast/dast.log", network.ChangeID)); strings.TrimSpace(s) == "0" {
		m.t.Error("the change is not in the log")
	}
}

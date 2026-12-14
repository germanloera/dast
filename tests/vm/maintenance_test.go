//go:build vmtest && maintenance

package vm

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/journal"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/sshd"
)

type upkeepStep struct {
	name string
	run  func(*machine)
}

// Every step starts from the same state, so each can fail by itself.
var upkeepSteps = []upkeepStep{
	{"messages", upkeepLogs}, {"following", upkeepFollow}, {"ssh port", upkeepPort}, {"ssh port after a restart", upkeepPortRestart},
	{"ssh socket", upkeepSocket}, {"ssh port in the screens", upkeepPortScreens},
	{"cockpit", upkeepCockpit}, {"cockpit and a firewall", upkeepCockpitWall}, {"cockpit without dast", upkeepCockpitOwn},
	{"audit", upkeepAudit}, {"audit of a computer in order", upkeepAuditGood}, {"without systemd", upkeepWithoutSystemd},
	{"backups of areas", upkeepAreas}, {"restoring areas", upkeepRestore}, {"restoring people", upkeepPeople}, {"restoring in the screens", upkeepRestoreScreens}, {"restoring machines and projects", upkeepRestoreMachines}, {"carrying a backup away", upkeepMove}, {"restoring on another computer", upkeepElsewhere},
}

func TestMaintenance(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range images[:2] {
		t.Run(img.name, func(t *testing.T) {
			qmp := filepath.Join(t.TempDir(), "qmp")
			m := boot(t, img, "-m", "2048", "-qmp", "unix:"+qmp+",server=on,wait=off")
			m.qmp = qmp
			m.copy(bin, "/usr/local/bin/dast", "755")
			m.upkeep(upkeepSteps)
		})
	}
}

// dast is the program under test, also where the machine was made elsewhere.
func (m *machine) dast() string {
	m.t.Helper()
	p := filepath.Join(m.t.TempDir(), "dast")
	b, err := base64.StdEncoding.DecodeString(m.sh("root", "base64 -w0 /usr/local/bin/dast"))
	if err == nil {
		err = os.WriteFile(p, b, 0o700)
	}
	if err != nil {
		m.t.Fatal(err)
	}
	return p
}

func (m *machine) upkeep(l []upkeepStep) {
	m.sh("root", `exec 2>&1; systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service snapd.service snapd.socket >/dev/null || true
export DEBIAN_FRONTEND=noninteractive; apt-get -qq -o DPkg::Lock::Timeout=120 update >/dev/null
apt-get -qq -y -o DPkg::Lock::Timeout=120 install nftables curl >/dev/null`)
	m.copy(m.key, "/root/client", "600")
	m.networks()
	m.snapshot("upkeep")
	for _, s := range l {
		m.t.Run(s.name, func(t *testing.T) {
			c := *m
			c.t = t
			c.rewind("upkeep")
			s.run(&c)
		})
	}
}

func ask[T any](m *machine, id string, params any) (v T) {
	m.t.Helper()
	if err := json.Unmarshal(m.want(id, params, operation.Done).Data, &v); err != nil {
		m.t.Fatal(err)
	}
	return
}

func (m *machine) debian() bool {
	return strings.Contains(m.sh("root", "cat /etc/os-release"), "ID=debian")
}

// timeout lets the time for a confirmation end now, and waits for the return.
func (m *machine) timeout() {
	m.t.Helper()
	m.sh("root", `sed -i 's/"deadline":[0-9]*/"deadline":1/' /run/dast/trial.json
for i in $(seq 60); do [ -e /run/dast/trial.json ] || exit 0; sleep 1; done; echo "nothing returned"; tail -5 /var/log/dast/dast.log; exit 1`)
}

// over logs in from a network and runs a command.
func (m *machine) over(n, port int, user, command string) (string, bool) {
	out, err := m.try("root", fmt.Sprintf(`timeout 20 ip netns exec n%d ssh -i /root/client -p %d -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4 %s@10.99.%d.1 '%s' </dev/null 2>&1`, n, port, user, n, command))
	return out, err == nil
}

// stay opens a session that lasts and writes to a file as long as it lives.
func (m *machine) stay(n, port int, user string) (alive func() bool) {
	m.t.Helper()
	f := fmt.Sprintf("/tmp/alive-%d-%d", n, port)
	m.sh("root", fmt.Sprintf(`setsid nohup ip netns exec n%d ssh -i /root/client -p %d -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null %s@10.99.%d.1 'while date +%%s%%N > %s; do sleep 0.3; done' </dev/null >/root/stay.log 2>&1 &
for i in $(seq 20); do [ -s %s ] && exit 0; sleep 0.5; done; cat /root/stay.log; exit 1`, n, port, user, n, f, f))
	return func() bool {
		return m.sh("root", "a=$(cat "+f+"); sleep 1.5; [ \"$a\" = \"$(cat "+f+")\" ] || echo yes") == "yes\n"
	}
}

func upkeepPortSetup(m *machine) (wall string) {
	if m.debian() {
		m.sh("root", `exec 2>&1; DEBIAN_FRONTEND=noninteractive apt-get -qq -y install firewalld >/dev/null; firewall-cmd --permanent --add-port=2222/tcp; firewall-cmd --reload`)
		return "firewall-cmd --list-all --zone=public | sort"
	}
	m.sh("root", `ufw allow from 10.99.1.0/24 to any port 22 proto tcp; ufw allow from 10.99.3.0/24 to any port 22 proto tcp; ufw allow 22,2222/tcp; ufw delete allow 22,2222/tcp; ufw allow 2222/tcp; ufw --force enable`)
	return "ufw status | sort"
}

func upkeepPort(m *machine) {
	m.allowPasswords()
	wall := upkeepPortSetup(m)
	debian := m.debian()
	m.want(guard.SetID, guard.SetParams{Policy: guard.Default()}, operation.Done)
	others := func(want bool) { // a network that may not use port 22 may not use the new one either
		m.t.Helper()
		for _, p := range []int{22, 2022} {
			if got := m.reaches(2, "10.99.2.1", p); got != (want && debian) {
				m.t.Errorf("network 2 reaches port %d: %v", p, got)
			}
		}
	}
	rules := m.sh("root", wall)

	m.refused(sshd.PortID, sshd.PortParams{Port: 0}, "from 1 to 65535")
	m.refused(sshd.PortID, sshd.PortParams{Port: 22, Close: true}, "only port")
	m.refused(sshd.PortID, sshd.PortParams{Port: 2222}, "already uses port 2222")
	m.sh("root", "echo 'Port 22' > /etc/ssh/sshd_config.d/70-mine.conf")
	m.refused(sshd.PortID, sshd.PortParams{Port: 2022}, "70-mine.conf sets the port already")
	m.sh("root", "rm /etc/ssh/sshd_config.d/70-mine.conf")

	// Open, and lose the connection: everything returns.
	alive := m.stay(1, 22, "alice")
	text, _ := m.planText(sshd.PortID, sshd.PortParams{Port: 2022})
	m.contains(text, "beside port 22", "port 22 stays open", "return by themselves", "Firewall: port 2022/tcp")
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	if !m.reaches(1, "10.99.1.1", 2022) || !m.reaches(1, "10.99.1.1", 22) || !m.reaches(3, "10.99.3.1", 2022) || !alive() {
		m.t.Errorf("after opening: %s", m.sh("root", "ss -Hltnp; "+wall))
	}
	others(true)
	if v := m.guardView(); v.Status == nil || !slices.Equal(v.Status.Ports, []int{22, 2022}) {
		m.t.Errorf("%+v", v.Status)
	}
	m.timeout()
	if m.reaches(1, "10.99.1.1", 2022) || !m.reaches(1, "10.99.1.1", 22) || !alive() {
		m.t.Errorf("after the return: %s", m.sh("root", "ss -Hltnp"))
	}
	if got := m.sh("root", wall); got != rules {
		m.t.Errorf("the firewall differs:\n%s\n---\n%s", rules, got)
	}
	m.gives("ls /etc/ssh/sshd_config.d /etc/systemd/system/ssh.socket.d 2>/dev/null | grep -c dast || true", "0")

	// Open and keep. The old port stays until the new one was used.
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	m.keep()
	shut := sshd.PortParams{Port: 22, Close: true}
	m.refused(sshd.PortID, shut, "only while an administrator is logged in over port 2022")
	m.stay(3, 2022, "bob")
	m.refused(sshd.PortID, shut, "only while an administrator is logged in")
	// A login from this computer itself, or from a bridge of its own, does not
	// show that anybody outside gets in.
	bridge := "ufw %s allow proto tcp from 10.98.0.0/24 to any port 2022"
	if !debian { // UFW would keep it out
		m.sh("root", fmt.Sprintf(bridge, ""))
	}
	m.sh("root", `ip link add own0 type bridge; ip addr add 10.98.0.1/24 dev own0; ip link set own0 up; ip netns add own; ip link add o0 type veth peer name eth0 netns own; ip link set o0 master own0 up
ip -n own addr add 10.98.0.2/24 dev eth0; ip -n own link set eth0 up
for n in '' 'ip netns exec own'; do a=10.98.0.1; [ -n "$n" ] || a=127.0.0.1
setsid nohup $n ssh -i /root/client -p 2022 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null alice@$a 'sleep 600' </dev/null >>/root/own.log 2>&1 &
done; sleep 4; ss -Htn state established sport = :2022 | grep -q '10.98.0.2:'`)
	m.refused(sshd.PortID, shut, "keep both ports")
	if !debian {
		m.sh("root", fmt.Sprintf(bridge, "--force delete"))
	}
	held := m.stay(1, 2022, "alice")
	shown, _ := m.planText(sshd.PortID, shut)
	m.contains(shown, "alice from 10.99.1.2 over port 2022")
	m.want(sshd.PortID, shut, operation.Done)
	if !m.reaches(1, "10.99.1.1", 2022) || m.reaches(1, "10.99.1.1", 22) || !held() || !alive() {
		m.t.Errorf("after closing: %s", m.sh("root", "ss -Hltnp"))
	}
	m.timeout()
	if !m.reaches(1, "10.99.1.1", 2022) || !m.reaches(1, "10.99.1.1", 22) {
		m.t.Error("the old port did not return")
	}
	m.want(sshd.PortID, shut, operation.Done)
	m.keep()
	if out, ok := m.over(1, 2022, "alice", "echo in"); !ok || out != "in\n" {
		m.t.Errorf("no login over the new port: %s", out)
	}
	if strings.Contains(m.sh("root", wall), "ssh") {
		m.t.Errorf("the old port is still open in the firewall: %s", m.sh("root", wall))
	}

	// The protection follows.
	m.sh("root", "echo 'PerSourcePenalties no' > /etc/ssh/sshd_config.d/01-test.conf; systemctl try-reload-or-restart ssh; sleep 1")
	if v := m.guardView(); v.Status == nil || !slices.Equal(v.Status.Ports, []int{2022}) {
		m.t.Errorf("%+v", v.Status)
	}
	m.sh("root", `DISPLAY=x SSH_ASKPASS=/root/askpass SSH_ASKPASS_REQUIRE=force timeout 60 ip netns exec n3 ssh -p 2022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o NumberOfPasswordPrompts=5 -o ConnectTimeout=5 alice@10.99.3.1 true </dev/null >/root/attack.log 2>&1 || true; sleep 2`)
	if b := m.blocked(); b != "10.99.3.2/32" || m.reaches(3, "10.99.3.1", 2022) || !m.reaches(1, "10.99.1.1", 2022) {
		m.t.Errorf("blocked: %q\n%s", b, m.sh("root", "cat /root/attack.log"))
	}

	// And back.
	m.want(sshd.PortID, sshd.PortParams{Port: 22}, operation.Done)
	m.keep()
	m.stay(1, 22, "alice")
	m.want(sshd.PortID, sshd.PortParams{Port: 2022, Close: true}, operation.Done)
	m.keep()
	m.gives("ls /etc/ssh/sshd_config.d | grep -c dast-port || true", "0")
	if !m.reaches(1, "10.99.1.1", 22) || m.reaches(1, "10.99.1.1", 2022) {
		m.t.Error("the usual port is not back")
	}
}

func upkeepPortRestart(m *machine) {
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	m.reboot()
	m.networksAgain()
	for end := time.Now().Add(time.Minute); m.pending() != "" && time.Now().Before(end); time.Sleep(time.Second) {
	}
	if m.pending() != "" || m.reaches(1, "10.99.1.1", 2022) || !m.reaches(1, "10.99.1.1", 22) {
		m.t.Errorf("the change stayed after a restart: %s", m.sh("root", "ss -Hltnp; tail -5 /var/log/dast/dast.log"))
	}
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	m.keep()
	m.reboot()
	m.networksAgain()
	if !m.reaches(1, "10.99.1.1", 2022) || !m.reaches(1, "10.99.1.1", 22) {
		m.t.Errorf("the change is gone after a restart: %s", m.sh("root", "ss -Hltnp"))
	}
}

// networksAgain builds the networks if a restart removed them.
func (m *machine) networksAgain() {
	m.t.Helper()
	if m.sh("root", "ip netns list | wc -l") == "0\n" {
		m.networks()
	}
}

// upkeepSocket lets systemd listen without a program that tells it the ports.
func upkeepSocket(m *machine) {
	// The test's own server needs the directory that goes with the service.
	m.sh("root", `mkdir -p /etc/systemd/system/ssh.service.d; printf '[Service]\nRuntimeDirectoryPreserve=yes\n' > /etc/systemd/system/ssh.service.d/keep.conf; systemctl daemon-reload
systemctl disable --now ssh.service 2>&1; systemctl enable --now ssh.socket 2>&1
for d in /usr/lib/systemd /lib/systemd; do [ ! -e $d/system-generators/sshd-socket-generator ] || mv $d/system-generators/sshd-socket-generator /root/; done; systemctl daemon-reload; systemctl restart ssh.socket; sleep 2`)
	if !m.reaches(1, "10.99.1.1", 22) {
		m.t.Fatalf("the socket does not work: %s", m.sh("root", "ss -Hltnp; journalctl -q --no-pager -n 30 -u ssh.socket -u ssh.service"))
	}
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	if !m.reaches(1, "10.99.1.1", 22) || !m.reaches(1, "10.99.1.1", 2022) {
		m.t.Errorf("after opening: %s", m.sh("root", "ss -Hltnp; systemctl cat ssh.socket"))
	}
	m.timeout()
	if !m.reaches(1, "10.99.1.1", 22) || m.reaches(1, "10.99.1.1", 2022) {
		m.t.Errorf("after the return: %s", m.sh("root", "ss -Hltnp"))
	}
	m.gives("systemctl is-active ssh.socket", "active")

	// DAST is killed while systemd holds no port at all.
	m.sh("root", `mv /usr/bin/systemctl /usr/bin/systemctl.real; printf '#!/bin/sh\n[ "$1 $2" != "start ssh.socket" ] || { [ -e /root/died ] || { touch /root/died; pkill -9 -f "[_]_helper detached"; exit 1; }; }\nexec /usr/bin/systemctl.real "$@"\n' > /usr/bin/systemctl; chmod 755 /usr/bin/systemctl`)
	b, _ := json.Marshal(sshd.PortParams{Port: 2022})
	r := permissions.Request{Version: strings.Fields(m.sh("root", "dast --version"))[1], Action: permissions.ActionPlan, Operation: sshd.PortID, Params: b}
	r.Confirm = operation.Confirmation{Digest: m.call(r).Plan.Digest()}
	r.Action = permissions.ActionExecute
	j, _ := json.Marshal(r)
	m.try("root", "echo '"+string(j)+"' | dast __helper")
	m.sh("root", "mv /usr/bin/systemctl.real /usr/bin/systemctl; ls /root/died")
	if m.reaches(1, "10.99.1.1", 22) {
		m.t.Error("the interruption came too late to show anything")
	}
	m.timeout()
	if !m.reaches(1, "10.99.1.1", 22) || m.reaches(1, "10.99.1.1", 2022) {
		m.t.Errorf("after the interruption: %s", m.sh("root", "ss -Hltnp"))
	}
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	m.keep()
	m.stay(1, 2022, "alice")
	m.want(sshd.PortID, sshd.PortParams{Port: 22, Close: true}, operation.Done)
	m.keep()
	if m.reaches(1, "10.99.1.1", 22) || !m.reaches(1, "10.99.1.1", 2022) {
		m.t.Errorf("after closing: %s", m.sh("root", "ss -Hltnp"))
	}
}

// item chooses an entry of the menu that comes next.
func (x *terminal) item(label string) {
	x.t.Helper()
	x.expect("Choice: ")
	x.send(lastItem(x, label) + "\r")
}

func upkeepPortScreens(m *machine) {
	x := m.dialog("SSH Server")
	x.answer("assword", password)
	x.item("Ports")
	x.answer("Choice: ", "1")
	x.answer("Port []: ", "22")
	x.expect("listens there already")
	x.answer("Port []: ", "2022")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("ssh -p 2022")
	m.stay(1, 2022, "alice")
	x.answer("Choice: ", "1")
	x.expect("alice from 10.99.1.2")
	x.expect("over port 2022")
	x.answer("Choice: ", "2")
	x.page("The change stays in place")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.item("Ports")
	x.item("Close port 22 ")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("over another port than 22")
	x.answer("Choice: ", "2")
	x.page("The change stays in place")
	x.stop()
	if m.reaches(1, "10.99.1.1", 22) || !m.reaches(1, "10.99.1.1", 2022) {
		m.t.Errorf("%s", m.sh("root", "ss -Hltnp"))
	}
}

// --- messages

const logSecret = "planted-Secret-7"

// upkeepLogs gives every category an entry. Programs that are not installed
// are played by copies of a shell with their name, or by units with their name.
func upkeepLogs(m *machine) {
	m.allowPasswords()
	m.sh("root", "echo 'LogLevel VERBOSE' > /etc/ssh/sshd_config.d/01-test.conf; systemctl try-reload-or-restart ssh; sleep 1") // else it does not note copies
	m.attack(1, "10.99.1.1", "alice")
	m.sh("root", `exec 2>&1
say() { cp /bin/bash "/tmp/$1"; systemd-cat "/tmp/$1" -c "echo $2; sleep 1"; }
unit() { systemd-run -q --wait --unit "$1" sh -c "echo $2; sleep 1"; }
unit docker entry-of-docker; unit libvirtd entry-of-libvirt
systemd-run -q --wait --unit systemd-machined-test true; unit libvirt-guests entry-of-machines
say gnome-shell entry-of-desktops; say sddm entry-of-managers; say Xorg entry-of-sessions
unit cockpit entry-of-cockpit; unit bluetooth entry-of-hardware
echo '<4>entry-of-kernel' > /dev/kmsg
DEBIAN_FRONTEND=noninteractive apt-get -qq -y install hello >/dev/null
nft add table inet t; nft 'add chain inet t c { type filter hook input priority 0; }'; nft 'add rule inet t c tcp dport 7777 log prefix "nf_tables: entry-of-firewall "'
ip netns exec n1 timeout 2 nc -z 10.99.1.1 7777 || ip netns exec n1 timeout 2 bash -c '</dev/tcp/10.99.1.1/7777' || true
systemctl restart systemd-networkd || true
ip netns exec n1 scp -i /root/client -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null /etc/hostname alice@10.99.1.1:/tmp/copied
printf 'a\033[2Jb\007c\n' | systemd-cat -t hostile
printf 'password=`+logSecret+`1 and --token `+logSecret+`2\nAuthorization: Bearer `+logSecret+`3\n' > /root/planted; systemd-cat -t planted cat /root/planted; rm /root/planted
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\n`+logSecret+`4\n-----END OPENSSH PRIVATE KEY-----\n' | systemd-cat -t planted
systemd-cat -t failing -p err echo entry-of-errors
sleep 1; journalctl --sync`)
	get := func(p journal.Params) journal.Log {
		m.t.Helper()
		l := ask[journal.Log](m, journal.ReadID, p)
		if s := fmt.Sprint(l); strings.Contains(s, logSecret) || strings.ContainsAny(s, "\x1b\x07") {
			m.t.Errorf("%+v shows a secret or control characters: %s", p, s)
		}
		return l
	}
	found := func(p journal.Params, want string) {
		m.t.Helper()
		l := get(p)
		if !slices.ContainsFunc(l.Lines, func(x journal.Line) bool { return strings.Contains(x.Source+": "+x.Text, want) }) {
			m.t.Errorf("%+v: %q is not among %d messages %v", p, want, len(l.Lines), l.Notes)
		}
	}
	for c, want := range map[string]string{
		journal.System: "entry-of-docker", journal.Kernel: "entry-of-kernel", journal.Services: "docker.service", journal.APT: "hello", journal.Docker: "entry-of-docker",
		journal.Libvirt: "entry-of-libvirt", journal.Machines: "entry-of-machines", journal.Network: "systemd-network", journal.Firewall: "entry-of-firewall", journal.Security: "Failed password for alice",
		journal.SSH: "Failed password for alice", journal.SCP: "subsystem", journal.Hardware: "entry-of-hardware", journal.Desktops: "entry-of-desktops", journal.Managers: "entry-of-managers",
		journal.Sessions: "entry-of-sessions", journal.Cockpit: "entry-of-cockpit",
	} {
		found(journal.Params{Category: c}, want)
	}
	found(journal.Params{Name: "bluetooth"}, "entry-of-hardware")
	found(journal.Params{Category: journal.System, Text: "hostile"}, "ab?c")
	if l := get(journal.Params{Category: journal.System, Since: journal.SinceHour, Text: "planted"}); len(l.Lines) < 5 || l.Hidden < 5 {
		m.t.Errorf("%+v", l)
	}
	if l := get(journal.Params{Category: journal.System, Text: logSecret}); slices.ContainsFunc(l.Lines, func(x journal.Line) bool { return x.Source == "planted" }) {
		m.t.Error("the search found something that is hidden")
	}
	l := get(journal.Params{Category: journal.System, Since: journal.SinceStart, Level: journal.Errors})
	if !slices.ContainsFunc(l.Lines, func(x journal.Line) bool { return x.Text == "entry-of-errors" }) || slices.ContainsFunc(l.Lines, func(x journal.Line) bool { return x.Level > 3 }) {
		m.t.Errorf("%+v", l)
	}
	if l := get(journal.Params{Category: journal.System, Since: journal.SincePrevious}); slices.ContainsFunc(l.Lines, func(x journal.Line) bool { return x.Text == "entry-of-errors" }) {
		m.t.Error("new messages are shown as old ones")
	}

	// Through the screens, with a file at the end.
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Logs & Diagnostics"))
	x.item("Errors since the last start")
	x.answer("assword", password)
	x.page("It cannot know every secret")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.answer("Choice: ", "2")
	x.answer("File", "/home/alice/out.txt")
	x.page("Only you can read the file")
	x.stop()
	m.gives("stat -c '%U %a' /home/alice/out.txt; grep -c entry-of-errors /home/alice/out.txt", "alice 600\n1")
}

// upkeepFollow watches new messages until the person ends it.
func upkeepFollow(m *machine) {
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Logs & Diagnostics"))
	x.item("System")
	x.item("Follow")
	x.expect("Ctrl-C ends this")
	x.answer("assword", password)
	m.sh("root", `for i in $(seq 40); do pgrep -f "[j]ournalctl .*-f" >/dev/null && break; sleep 0.25; done; echo 'password=`+logSecret+` live-entry' > /root/p; systemd-cat -t live cat /root/p; rm /root/p`)
	x.expect("password=[REDACTED] live-entry")
	x.send("\x03")
	x.answer("Choice: ", "0")
	x.stop()
	m.gives(`sleep 1; pgrep -f "[j]ournalctl .*-f" | wc -l`, "0")

	// A lost connection ends it too.
	b, _ := json.Marshal(journal.Params{Category: journal.System})
	r, _ := json.Marshal(permissions.Request{Version: strings.Fields(m.sh("root", "dast --version"))[1], Action: permissions.ActionExecute, Operation: journal.FollowID, Params: b, Follow: true})
	y := m.interactive("root", "xterm", "true; stty -echo; { echo '"+string(r)+"'; sleep 300; } | dast __helper follow")
	m.sh("root", `for i in $(seq 40); do pgrep -f "[j]ournalctl .*-f" >/dev/null && exit 0; sleep 0.25; done; exit 1`)
	y.stop()
	m.gives(`for i in $(seq 40); do pgrep -f "[j]ournalctl .*-f" >/dev/null || break; sleep 0.5; done; pgrep -f "[j]ournalctl .*-f" | wc -l`, "0")
}

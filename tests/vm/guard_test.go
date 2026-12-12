//go:build vmtest

package vm

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/operation"
)

// networks creates computers with addresses of their own inside the machine:
// 10.99.N.2 and fd99:N::2 reach it as 10.99.N.1 and fd99:N::1.
func (m *machine) networks() {
	m.t.Helper()
	m.sh("root", `printf '#!/bin/sh\necho wrong\n' > /root/askpass
chmod 755 /root/askpass
for n in 1 2 3 4; do
 ip netns add n$n; ip link add v$n type veth peer name eth0 netns n$n
 ip addr add 10.99.$n.1/24 dev v$n; ip addr add fd99:$n::1/64 dev v$n nodad; ip link set v$n up
 ip -n n$n addr add 10.99.$n.2/24 dev eth0; ip -n n$n addr add fd99:$n::2/64 dev eth0 nodad; ip -n n$n link set eth0 up; ip -n n$n link set lo up
done; sleep 2`)
}

// attack tries five wrong passwords over one connection.
func (m *machine) attack(n int, host, user string) {
	m.t.Helper()
	m.sh("root", fmt.Sprintf(`DISPLAY=x SSH_ASKPASS=/root/askpass SSH_ASKPASS_REQUIRE=force timeout 60 ip netns exec n%d ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
 -o PreferredAuthentications=password -o NumberOfPasswordPrompts=5 -o ConnectTimeout=5 -l '%s' '%s' true </dev/null >/root/attack.log 2>&1 || true; sleep 1`, n, user, host))
}

// reaches reports whether the SSH server greets a computer.
func (m *machine) reaches(n int, host string, port int) bool {
	out, _ := m.try("root", fmt.Sprintf(`ip netns exec n%d python3 -c 'import socket
s=socket.create_connection(("%s",%d),3); s.settimeout(5); print(s.recv(20))'`, n, host, port))
	return strings.Contains(out, "SSH-")
}

func (m *machine) guardView() (v guard.View) {
	m.t.Helper()
	o := m.want(guard.ViewID, guard.ViewParams{Events: 500}, operation.Done)
	if err := json.Unmarshal(o.Data, &v); err != nil {
		m.t.Fatal(err)
	}
	return
}

func (m *machine) blocked() string {
	m.t.Helper()
	var l []string
	for _, b := range m.guardView().Bans {
		l = append(l, b.Net.String())
	}
	return strings.Join(l, " ")
}

func (m *machine) reboot() {
	m.t.Helper()
	old := m.sh("root", "cat /proc/sys/kernel/random/boot_id")
	_, _ = m.try("root", "systemctl reboot || reboot")
	for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(2 * time.Second) {
		// A connection opened during the shutdown would wait for minutes.
		out, err := exec.Command("timeout", append([]string{"10", "ssh"}, append(m.sshArgs("root"), "cat /proc/sys/kernel/random/boot_id")...)...).Output()
		if err == nil && string(out) != old {
			_, _ = m.try("root", "systemctl is-system-running --wait || sleep 10")
			return
		}
	}
	m.t.Fatal("the machine did not come back")
}

// others is everything in the firewall except DAST's own table.
const others = `nft -s list ruleset 2>/dev/null | awk '/^table inet dast_guard/{skip=1} !skip{print} /^}/{skip=0}'`

func bruteForce(t *testing.T, m *machine) {
	m.allowPasswords()
	m.sh("root", "command -v nft && command -v iptables || (apt-get -q update && DEBIAN_FRONTEND=noninteractive apt-get -qy install nftables iptables)")
	// The server's own penalties for failed logins would hide what is tested.
	m.sh("root", "echo 'PerSourcePenalties no' > /etc/ssh/sshd_config.d/01-test.conf; systemctl try-reload-or-restart ssh")
	m.networks()
	// Rules of other programs, which must not change.
	m.sh("root", `echo 'table inet mine { chain input { type filter hook input priority 5; policy accept; tcp dport 7777 drop; }; }' | nft -f -
iptables -A INPUT -p tcp --dport 7778 -j DROP
if command -v ufw; then ufw allow 22/tcp; ufw allow 2222/tcp; ufw --force enable; fi`)
	before := m.sh("root", others)

	// Switch on through the screens.
	x := m.dialog("Brute Force Protection")
	x.answer("assword", password)
	x.expect("Protection is not installed.")
	x.answer("Choice: ", "1")
	x.expect("private network of this computer")
	x.answer("0 to cancel: ", "")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("Protection is active on port 22.")
	x.stop()

	v := m.guardView()
	if v.Status == nil || !v.Status.Active || v.Outdated || len(v.Policy.Allow) != 0 {
		t.Fatalf("%+v", v)
	}
	if p := m.sh("root", `p=$(systemctl show -P MainPID dast-guard); stat -c 'runs as %U' /proc/$p; grep CapEff /proc/$p/status; grep NoNewPrivs /proc/$p/status; stat -c '%U %a' /usr/local/lib/dast/dast`); !strings.Contains(p, "runs as dast-guard") ||
		!strings.Contains(p, "0000000000001000") || !strings.Contains(p, "NoNewPrivs:\t1") || !strings.Contains(p, "root 755") {
		t.Errorf("the service has other rights than it should: %s", p)
	}
	policy := guard.Default()
	policy.Ban, policy.Forget = 1, 60
	m.want(guard.SetID, guard.SetParams{Policy: policy}, operation.Done)

	// An attack is stopped, only for the attacker and only for SSH.
	m.attack(1, "10.99.1.1", "alice")
	if b := m.blocked(); b != "10.99.1.2/32" {
		t.Fatalf("blocked: %q\n%s", b, m.sh("root", "cat /root/attack.log; journalctl -q -n 40 --no-pager"))
	}
	if m.reaches(1, "10.99.1.1", 22) || !m.reaches(1, "10.99.1.1", 2222) || !m.reaches(2, "10.99.2.1", 22) {
		t.Error("the wrong connections are blocked")
	}
	if a := m.sh("root", others); a != before {
		t.Errorf("other rules changed:\n%s\n---\n%s", before, a)
	}
	// It ends by itself; the next time takes twice as long.
	time.Sleep(62 * time.Second)
	if b := m.blocked(); b != "" || !m.reaches(1, "10.99.1.1", 22) {
		t.Errorf("still blocked: %q", b)
	}
	m.attack(1, "10.99.1.1", "nobody-here")
	if l := m.guardView().Bans; len(l) != 1 || l[0].Until.Sub(l[0].Since) != 2*time.Minute || l[0].User != "nobody-here" {
		t.Errorf("%+v", l)
	}
	// IPv6 as a network, and a user name that looks like a message.
	m.attack(2, "fd99:2::1", "x from 10.99.3.2 port 1")
	if b := m.blocked(); !strings.Contains(b, "fd99:2::/64") || strings.Contains(b, "10.99.3.2") || m.reaches(2, "fd99:2::1", 22) {
		t.Errorf("blocked: %q\n%s", b, m.sh("root", "cat /root/attack.log"))
	}

	// Other programs cannot get an address blocked.
	for _, user := range []string{"root", "bob"} {
		m.sh(user, `for i in $(seq 10); do logger -t sshd -p auth.info "Failed password for root from 10.99.3.2 port $i ssh2"; logger -t 'sshd-session[1]' "Failed password for root from 10.99.3.2 port $i ssh2"; done; sleep 2`)
	}
	if b := m.blocked(); strings.Contains(b, "10.99.3.2") {
		t.Error("forged messages blocked an address")
	}
	if out, _ := m.try("bob", `python3 -c 'import socket
s=socket.socket(socket.AF_UNIX); s.connect("`+guard.Socket+`"); s.sendall(b"{\"do\":\"block\",\"addr\":\"10.99.3.2\"}\n"); print(s.recv(999))'`); !strings.Contains(out, "only root") {
		t.Errorf("another user can control the service: %s", out)
	}

	// An administrator who is logged in is never blocked.
	m.sh("root", `rm -f /root/k /root/k.pub; ssh-keygen -q -t ed25519 -N '' -f /root/k; cp -p ~alice/.ssh/authorized_keys /root/alice-keys; cat /root/k.pub >> ~alice/.ssh/authorized_keys
nohup ip netns exec n3 ssh -i /root/k -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null alice@10.99.3.1 sleep 900 </dev/null >/dev/null 2>&1 &
echo $! > /root/admin.pid; sleep 3`)
	m.attack(3, "10.99.3.1", "root")
	m.refused(guard.BlockID, guard.BlockParams{Addr: "10.99.3.2", Minutes: 5}, "the administrator alice is logged in")
	m.refused(guard.BlockID, guard.BlockParams{Addr: "10.0.2.2"}, "is logged in")
	m.refused(guard.BlockID, guard.BlockParams{Addr: "127.0.0.1"}, "this computer itself")
	if v := m.guardView(); strings.Contains(m.blocked(), "10.99.3.2") || v.Events[0].Kind != guard.Spared || !strings.Contains(v.Events[0].Text, "alice") {
		t.Errorf("%+v", v.Events[0])
	}
	m.sh("root", "kill $(cat /root/admin.pid); sleep 3; cp -p /root/alice-keys ~alice/.ssh/authorized_keys")
	m.attack(3, "10.99.3.1", "root")
	if b := m.blocked(); !strings.Contains(b, "10.99.3.2") {
		t.Errorf("not blocked after the administrator left: %q", b)
	}

	// By hand, and through everything that removes rules.
	m.want(guard.BlockID, guard.BlockParams{Addr: "10.99.4.2", Minutes: 60, Reason: "test"}, operation.Done)
	if m.reaches(4, "10.99.4.1", 22) {
		t.Error("not blocked by hand")
	}
	still := func(what string) {
		t.Helper()
		if v := m.guardView(); !strings.Contains(m.blocked(), "10.99.4.2") || v.Status == nil || !v.Status.Active || m.reaches(4, "10.99.4.1", 22) {
			t.Errorf("after %s the block is gone: %+v", what, v.Status)
		}
	}
	m.sh("root", "nft flush ruleset; sleep 8")
	still("flushed rules")
	m.sh("root", "systemctl restart nftables; systemctl stop nftables; sleep 8")
	still("a restart of nftables")
	m.sh("root", "systemctl restart dast-guard")
	still("a restart of the service")
	m.sh("root", "systemctl kill -s KILL dast-guard; sleep 9")
	still("a crash")
	m.reboot()
	m.networks()
	still("a restart of the computer")
	m.want(guard.FreeID, guard.BlockParams{Addr: "10.99.4.2"}, operation.Done)
	if !m.reaches(4, "10.99.4.1", 22) {
		t.Error("not unblocked")
	}

	// An exception ends a block, and counts from then on.
	m.want(guard.BlockID, guard.BlockParams{Addr: "10.99.4.2", Minutes: 60}, operation.Done)
	policy.Allow = []string{"10.99.4.0/24"}
	m.want(guard.SetID, guard.SetParams{Policy: policy}, operation.Done)
	m.attack(4, "10.99.4.1", "root")
	if b := m.blocked(); strings.Contains(b, "10.99.4.2") {
		t.Errorf("blocked in spite of the exception: %q", b)
	}

	// firewalld keeps its own rules; its restart must not matter.
	m.sh("root", `if command -v ufw; then ufw --force disable; fi
export DEBIAN_FRONTEND=noninteractive; apt-get -q update; apt-get -qy install firewalld fail2ban
systemctl stop firewalld; firewall-offline-cmd --add-port=2222/tcp; firewall-offline-cmd --add-service=ssh || true; systemctl restart firewalld; sleep 5; systemctl stop fail2ban`)
	m.want(guard.BlockID, guard.BlockParams{Addr: "10.99.1.2", Minutes: 60}, operation.Done)
	has(t, m.sh("root", others), "firewalld")
	if m.reaches(1, "10.99.1.1", 22) || !m.reaches(2, "10.99.2.1", 22) {
		t.Error("beside firewalld the wrong connections are blocked")
	}
	m.sh("root", "firewall-cmd --reload; sleep 8")
	if m.reaches(1, "10.99.1.1", 22) {
		t.Error("the block is gone after firewalld was reloaded")
	}

	// Beside Fail2ban only if asked for.
	m.sh("root", "systemctl restart fail2ban; sleep 3; systemctl is-active fail2ban")
	policy.MaxFailures = 6
	m.refused(guard.SetID, guard.SetParams{Policy: policy}, "Fail2ban is already running")
	m.want(guard.SetID, guard.SetParams{Policy: policy, Beside: true}, operation.Done)
	m.sh("root", "systemctl disable --now fail2ban")

	// If the service cannot start, the old state returns.
	m.sh("root", "systemctl stop dast-guard; mkdir -p /etc/systemd/system/dast-guard.service.d; printf '[Service]\\nExecStartPre=/bin/false\\n' > /etc/systemd/system/dast-guard.service.d/x.conf")
	policy.MaxFailures = 7
	m.want(guard.SetID, guard.SetParams{Policy: policy}, operation.RolledBack)
	if s := m.sh("root", "cat "+guard.PolicyPath); !strings.Contains(s, `"max_failures": 6`) {
		t.Error("the policy did not return:", s)
	}
	m.sh("root", "rm -r /etc/systemd/system/dast-guard.service.d; systemctl daemon-reload; systemctl reset-failed dast-guard || true; systemctl start dast-guard")

	// Removal leaves nothing behind and touches nothing else.
	fw := m.sh("root", others)
	m.want(guard.RemoveID, struct{}{}, operation.Done)
	if out := m.sh("root", `ls -d /usr/local/lib/dast /var/lib/dast-guard /run/dast-guard /etc/dast/guard.json /etc/systemd/system/dast-guard* /etc/systemd/system/*/dast-guard* 2>/dev/null || true
getent passwd dast-guard || true; getent group dast-guard || true; nft list tables | grep dast || true; systemctl list-unit-files --no-legend 'dast-guard*' || true`); strings.TrimSpace(out) != "" {
		t.Errorf("left behind: %s", out)
	}
	if a := m.sh("root", others); a != fw {
		t.Errorf("other rules changed:\n%s\n---\n%s", fw, a)
	}
	if v := m.guardView(); v.Installed || v.Status != nil {
		t.Errorf("%+v", v)
	}
	m.sh("root", "systemctl disable --now firewalld; rm /etc/ssh/sshd_config.d/01-test.conf; systemctl try-reload-or-restart ssh")
}

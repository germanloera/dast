//go:build vmtest && maintenance

package vm

import (
	"fmt"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// knock tries to connect again and again and writes down every success.
const knock = `import os,socket,sys
out,port=sys.argv[1],int(sys.argv[2]); n=0
while not os.path.exists("/root/knock.stop"):
    for a in sys.argv[3:]:
        n+=1
        try:
            socket.create_connection((a,port),0.3).close()
            open(out,"a").write(a+"\n")
        except OSError: pass
open(out+".count","w").write(str(n))
`

var cockpitAddrs = "10.99.1.1 fd99:1::1 10.99.2.1 fd99:2::1"

// watched runs something while two other computers try to connect all the time.
func (m *machine) watched(port int, f func()) (seen string) {
	m.t.Helper()
	m.sh("root", "rm -f /root/knock*; printf %s '"+knock+"' > /root/knock.py")
	for n := 1; n <= 2; n++ {
		m.sh("root", fmt.Sprintf("setsid nohup ip netns exec n%d python3 /root/knock.py /root/knock%d %d %s </dev/null >/root/knock%d.log 2>&1 &", n, n, port, cockpitAddrs, n))
	}
	f()
	out := m.sh("root", `sleep 1; touch /root/knock.stop; sleep 4; cat /root/knock1.count /root/knock2.count >/dev/null; for n in 1 2; do [ "$(cat /root/knock$n.count)" -gt 20 ] || { echo "too few tries"; cat /root/knock$n.log; }; [ ! -e /root/knock$n ] || sort -u /root/knock$n | sed "s/^/n$n /"; done`)
	return strings.TrimSpace(out)
}

// web asks for a page of Cockpit from a network: "200", or "000" without an answer.
func (m *machine) web(n int, addr string, port int, args string) string {
	if strings.Contains(addr, ":") {
		addr = "[" + addr + "]"
	}
	out, _ := m.try("root", fmt.Sprintf("ip netns exec n%d curl -sk -m 8 -o /dev/null -w '%%{http_code}' %s https://%s:%d/cockpit/login", n, args, addr, port))
	return out[strings.LastIndexByte(strings.TrimSpace(out), '\n')+1:]
}

func cockpitStart(m *machine) {
	m.sh("root", `for n in 1 2 3; do ip -n n$n route add default via 10.99.$n.1; ip -n n$n route add default via fd99:$n::1; done; printf '%s\n' 'alice:`+password+`' | chpasswd`)
}

func (m *machine) cockpit() cockpit.View { return ask[cockpit.View](m, cockpit.ViewID, struct{}{}) }

func upkeepCockpit(m *machine) {
	cockpitStart(m)
	// The knocking works at all: an ordinary port is found.
	m.sh("root", "setsid nohup python3 -m http.server -b :: 9091 >/dev/null 2>&1 &")
	if seen := m.watched(9091, func() {}); strings.Count(seen, "n1 ") != 4 || strings.Count(seen, "n2 ") != 4 {
		m.t.Fatalf("the test cannot show anything: %q", seen)
	}
	m.refused(cockpit.InstallID, cockpit.InstallParams{Port: 9091}, "already uses port 9091")
	m.refused(cockpit.InstallID, cockpit.InstallParams{Parts: []string{"nginx"}}, "not a part of Cockpit")
	m.refused(cockpit.SetID, cockpit.Settings{Port: 9090}, "not installed")

	if seen := m.watched(9090, func() { m.want(cockpit.InstallID, cockpit.InstallParams{}, operation.Done) }); seen != "" {
		m.t.Errorf("reached during or right after the installation: %s", seen)
	}
	v := m.cockpit()
	if !v.Installed || !v.Active || v.Open || v.Startup != "enabled" || !slices.Equal(v.Listen, []string{"127.0.0.1:9090", "[::1]:9090"}) {
		m.t.Errorf("%+v", v)
	}
	m.gives("curl -sk -o /dev/null -w '%{http_code}' -u 'alice:"+password+"' https://127.0.0.1:9090/cockpit/login", "200")
	m.gives("curl -sk -o /dev/null -w '%{http_code}' -u 'alice:wrong' https://127.0.0.1:9090/cockpit/login", "401")

	// Open it for one network, over both protocols.
	set := cockpit.Settings{Port: 9090, Networks: []string{"10.99.1.0/24", "fd99:1::/64"}, Idle: 15}
	m.want(cockpit.SetID, set, operation.Done)
	only := func(port int) {
		m.t.Helper()
		for _, a := range []string{"10.99.1.1", "fd99:1::1"} {
			if got := m.web(1, a, port, "-u 'alice:"+password+"'"); got != "200" {
				m.t.Errorf("network 1 gets %q from %s port %d: %s", got, a, port, m.sh("root", "ss -Hltn; systemctl cat cockpit.socket"))
			}
		}
		for n := 2; n <= 3; n++ {
			for _, a := range append(strings.Fields(cockpitAddrs), "10.99.3.1", "fd99:3::1") {
				if got := m.web(n, a, port, ""); got != "000" {
					m.t.Errorf("network %d reaches %s: %q", n, a, got)
				}
			}
		}
	}
	only(9090)
	if got := m.web(1, "10.99.1.1", 9090, "-u alice:wrong"); got != "401" {
		m.t.Errorf("a wrong password gives %q", got)
	}
	if v := m.cockpit(); v.Open || v.Reach != "this computer and 10.99.1.0/24, fd99:1::/64" || v.Settings.Idle != 15 {
		m.t.Errorf("%+v", v)
	}
	c := ask[cockpit.Check](m, cockpit.CheckID, struct{}{})
	if len(c.Certificates) != 4 || len(c.Troubles) > 0 || !c.Certificates[0].Own || c.Certificates[0].Trusted || c.Plain != "are sent on to HTTPS" {
		m.t.Errorf("%+v", c)
	}
	m.gives("openssl x509 -in /etc/cockpit/ws-certs.d/0-self-signed.cert -noout -fingerprint -sha256 | cut -d= -f2", c.Certificates[0].Fingerprint)

	// Settings that do not work return.
	before := m.sh("root", "cat "+cockpit.Drop+" "+cockpit.Conf)
	still := func() {
		m.t.Helper()
		if got := m.sh("root", "cat "+cockpit.Drop+" "+cockpit.Conf); got != before {
			m.t.Errorf("the files did not return:\n%s", got)
		}
	}
	m.sh("root", "echo rubbish > /etc/cockpit/ws-certs.d/9-bad.cert; echo rubbish > /etc/cockpit/ws-certs.d/9-bad.key; systemctl stop cockpit.service")
	set.Port = 9443
	m.want(cockpit.SetID, set, operation.RolledBack)
	still()
	m.sh("root", "rm /etc/cockpit/ws-certs.d/9-bad.*; systemctl reset-failed; printf '[Socket]\\nListenStream=9999\\n' > /etc/systemd/system/cockpit.socket.d/95-mine.conf")
	m.want(cockpit.SetID, set, operation.RolledBack)
	still()
	m.sh("root", "rm /etc/systemd/system/cockpit.socket.d/95-mine.conf; systemctl daemon-reload; systemctl restart cockpit.socket")
	only(9090)
	m.refused(cockpit.SetID, cockpit.Settings{Port: 9091}, "already uses port 9091")
	m.refused(cockpit.SetID, cockpit.Settings{Port: 9090, Networks: []string{"0.0.0.0/0"}}, "everybody")
	m.refused(cockpit.SetID, cockpit.Settings{Port: 9090, Networks: []string{"10.50.0.0/16"}}, "no address in")

	m.want(cockpit.SetID, set, operation.Done)
	only(9443)
	if got := m.web(1, "10.99.1.1", 9090, ""); got != "000" {
		m.t.Errorf("the old port still answers: %q", got)
	}

	// Off and on, and a restart of the computer.
	m.want(cockpit.ServiceID, cockpit.ServiceParams{}, operation.Done)
	if v := m.cockpit(); v.Active || v.Reach != "nobody, because it is switched off" {
		m.t.Errorf("%+v", v)
	}
	if got := m.web(1, "10.99.1.1", 9443, ""); got != "000" {
		m.t.Errorf("it answers although it is off: %q", got)
	}
	m.want(cockpit.ServiceID, cockpit.ServiceParams{On: true}, operation.Done)
	m.reboot()
	m.networksAgain()
	cockpitStart(m)
	only(9443)

	// Everything goes; a hand-made setting stays.
	text, _ := m.planText(cockpit.RemoveID, struct{}{})
	m.contains(text, "cockpit-ws", "logged out", "stay", cockpit.Drop)
	m.want(cockpit.RemoveID, struct{}{}, operation.Done)
	m.gives("dpkg -l 'cockpit*' 2>/dev/null | grep -c ^ii || true; ls -d /etc/systemd/system/cockpit.socket.d 2>/dev/null || true; ss -Hltn sport = :9443; grep -c IdleTimeout "+cockpit.Conf, "0\n1")
}

// upkeepCockpitWall has a firewall, and libvirt among the parts.
func upkeepCockpitWall(m *machine) {
	cockpitStart(m)
	wall := upkeepPortSetup(m)
	if !m.debian() { // somebody else's rule
		m.sh("root", "ufw allow from 10.99.3.0/24 to any port 9090 proto tcp comment mine")
	}
	rules := m.sh("root", wall)
	groups := m.sh("root", "id -Gn alice")
	if seen := m.watched(9090, func() {
		text, _ := m.planText(cockpit.InstallID, cockpit.InstallParams{Parts: []string{"cockpit-machines", "cockpit-storaged"}})
		if strings.Contains(text, "listens for everybody") {
			m.t.Error("a warning that does not hold here")
		}
		m.contains(text, "group libvirt", cockpit.Drop, "only for this computer itself")
		m.want(cockpit.InstallID, cockpit.InstallParams{Parts: []string{"cockpit-machines", "cockpit-storaged"}}, operation.Done)
	}); seen != "" {
		m.t.Errorf("reached during the installation: %s", seen)
	}
	if got := m.sh("root", "id -Gn alice"); got != groups {
		m.t.Errorf("groups of alice: %s, before %s", got, groups)
	}
	m.gives("getent group libvirt | cut -d: -f4", strings.TrimSpace(m.sh("root", "getent passwd libvirtdbus | cut -d: -f1"))) // an account of the package
	m.refused(cockpit.InstallID, cockpit.InstallParams{Parts: []string{"cockpit-machines"}}, "installed already")
	if m.web(1, "10.99.1.1", 9090, "") != "000" {
		m.t.Error("open too early")
	}
	both := cockpit.Settings{Port: 9090, Networks: []string{"10.99.1.0/24", "fd99:1::/64"}}
	text, _ := m.planText(cockpit.SetID, both)
	m.contains(text, "9090", "10.99.1.0/24", "Firewall")
	m.want(cockpit.SetID, both, operation.Done)
	for _, a := range []string{"10.99.1.1", "fd99:1::1"} {
		if got := m.web(1, a, 9090, "-u 'alice:"+password+"'"); got != "200" {
			m.t.Errorf("network 1 at %s: %q\n%s", a, got, m.sh("root", wall))
		}
		for n := 2; n <= 3; n++ {
			if got := m.web(n, a, 9090, ""); got != "000" {
				m.t.Errorf("network %d at %s: %q", n, a, got)
			}
		}
	}
	// Another port takes the rules with it; the last network takes them away.
	m.want(cockpit.SetID, cockpit.Settings{Port: 9443, Networks: both.Networks[:1]}, operation.Done)
	if got := m.web(1, "10.99.1.1", 9443, ""); got == "000" {
		m.t.Errorf("port 9443: %q", got)
	}
	if got := m.sh("root", wall); strings.Contains(got, "fd99:1::") || strings.Count(got, "9443") != 1 {
		m.t.Errorf("%s", got)
	}
	m.want(cockpit.SetID, cockpit.Settings{Port: 9090}, operation.Done)
	if got := m.sh("root", wall); got != rules {
		m.t.Errorf("the firewall is not as before:\n%s\nbefore:\n%s", got, rules)
	}
	// An existing rule is used and stays.
	if !m.debian() {
		m.want(cockpit.SetID, cockpit.Settings{Port: 9090, Networks: []string{"10.99.3.0/24"}}, operation.Done)
		if got := m.sh("root", wall); got != rules {
			m.t.Errorf("%s", got)
		}
	}
	m.want(cockpit.SetID, both, operation.Done)
	m.want(cockpit.RemoveID, struct{}{}, operation.Done)
	if got := m.sh("root", wall); got != rules {
		m.t.Errorf("after the removal:\n%s\nbefore:\n%s", got, rules)
	}
}

// upkeepCockpitOwn finds a Cockpit that was installed without DAST.
func upkeepCockpitOwn(m *machine) {
	cockpitStart(m)
	text, _ := m.planText(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: []string{"cockpit"}})
	m.contains(text, "listens for everybody")
	m.sh("root", "DEBIAN_FRONTEND=noninteractive apt-get -qq -y install --no-install-recommends cockpit >/dev/null 2>&1")
	if m.web(2, "10.99.2.1", 9090, "") == "000" {
		m.t.Fatal("the package does not listen everywhere; the test cannot show anything")
	}
	if v := m.cockpit(); !v.Open || v.Managed {
		m.t.Errorf("%+v", v)
	}
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Cockpit"))
	x.answer("assword", password)
	x.expect("Limit them under")
	x.item("Who can connect")
	x.expect("10.99.1.0/24")
	x.expect("0 to cancel: ")
	x.send(lastItem(x, "[ ] 10.99.1.0/24") + "\r")
	x.answer("0 to cancel: ", "")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("this computer and 10.99.1.0/24")
	x.item("Connect to it")
	x.page("ssh -L 9090:127.0.0.1:9090 alice@")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.item("Check the certificate")
	x.page("Fingerprint")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.stop()
	if a, b := m.web(1, "10.99.1.1", 9090, ""), m.web(2, "10.99.2.1", 9090, ""); a == "000" || b != "000" {
		m.t.Errorf("%q %q", a, b)
	}
}

//go:build vmtest && maintenance

package vm

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/archive"
	"github.com/germanloera/dast/internal/audit"
	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/journal"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
	"github.com/germanloera/dast/internal/sshd"
)

func (m *machine) audit(user string) (r audit.Report) {
	m.t.Helper()
	if err := json.Unmarshal([]byte(m.sh(user, "dast --audit --json")), &r); err != nil {
		m.t.Fatal(err)
	}
	return
}

func (m *machine) found(r audit.Report, c audit.Class, area, what string) {
	m.t.Helper()
	var l []string
	for _, f := range r.Findings {
		if f.Area == area {
			if f.Class == c && strings.Contains(f.What, what) {
				return
			}
			l = append(l, f.Class.String()+": "+f.What)
		}
	}
	m.t.Errorf("%s %s: no %q in %q", c, area, what, l)
}

// upkeepAudit makes every mistake that the audit knows.
func upkeepAudit(m *machine) {
	m.sh("root", `exec 2>&1; export DEBIAN_FRONTEND=noninteractive
apt-get -qq -y install docker.io busybox-static cockpit >/dev/null 2>&1
mkdir -p /root/tiny/bin; cp "$(command -v busybox)" /root/tiny/bin/; tar -C /root/tiny -c . | docker import - tiny >/dev/null
docker run -d --privileged --name bad -p 8088:80 tiny /bin/busybox sleep 99999 >/dev/null
useradd -o -u 0 -g 0 -M -d /root -s /bin/bash toor; usermod -p '' bob; usermod -aG docker bob
echo 'bob ALL=(ALL:ALL) NOPASSWD: ALL' > /etc/sudoers.d/bob; chmod 440 /etc/sudoers.d/bob
printf 'root:`+password+`\n' | chpasswd
printf 'PermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 20\n' > /etc/ssh/sshd_config.d/00-aa.conf; systemctl reload-or-restart ssh
setsid nohup python3 -m http.server -b 0.0.0.0 3306 >/dev/null 2>&1 </dev/null &
chmod 644 /etc/shadow; echo '# x' > /etc/cron.d/open; chmod 666 /etc/cron.d/open
printf 'APT::Periodic::Unattended-Upgrade "0";\n' > /etc/apt/apt.conf.d/99zz-test
for v in 1 2; do mkdir -p /root/p$v/DEBIAN; printf 'Package: dast-probe\nVersion: %s\nArchitecture: all\nMaintainer: x <x@example.com>\nDescription: x\n' $v > /root/p$v/DEBIAN/control; dpkg-deb -b /root/p$v /root/probe$v.deb >/dev/null; done
dpkg -i /root/probe1.deb >/dev/null; mkdir -p /srv/sec; cp /root/probe2.deb /srv/sec/; cd /srv/sec
(cat /root/p2/DEBIAN/control; echo "Filename: ./probe2.deb"; echo "Size: $(stat -c %s probe2.deb)"; echo "SHA256: $(sha256sum probe2.deb | cut -d' ' -f1)") > Packages
printf 'Origin: Test\nLabel: Test-Security\nSuite: test-security\nSHA256:\n %s %s Packages\n' "$(sha256sum Packages | cut -d' ' -f1)" "$(stat -c %s Packages)" > Release
echo 'deb [trusted=yes] file:/srv/sec ./' > /etc/apt/sources.list.d/sec.list; apt-get -qq update >/dev/null
touch -d '10 days ago' /var/lib/apt/lists /var/lib/apt/lists/partial; touch /run/reboot-required; sleep 1`)
	m.attack(1, "10.99.1.1", "alice")
	before := m.sh("root", "ls -la /var/lib/dast /var/log/dast /etc/dast 2>&1 | md5sum")
	r := m.audit("root")
	if after := m.sh("root", "ls -la /var/lib/dast /var/log/dast /etc/dast 2>&1 | md5sum"); after != before {
		m.t.Error("the audit wrote something")
	}
	if !r.Root || r.Host == "" || len(r.Areas) != len(audit.Areas) {
		m.t.Errorf("%+v", r)
	}
	for _, x := range []struct {
		c          audit.Class
		area, what string
	}{
		{audit.Critical, audit.RootLogin, "toor has the user number 0"}, {audit.High, audit.RootLogin, "root can log in through SSH with a password"}, {audit.Information, audit.RootLogin, "root has a password"},
		{audit.Critical, audit.Admins, "bob has an empty password"}, {audit.Warning, audit.Admins, "members of the group docker: bob"}, {audit.Warning, audit.Admins, "bob"},
		{audit.Warning, audit.Policies, "20 attempts"}, {audit.Warning, audit.Passwords, "alice"}, {audit.Information, audit.Keys, "alice"},
		{audit.Information, audit.Failures, "5 failed logins from 1 addresses within a day, most from 10.99.1.2 (5)"}, {audit.Warning, audit.Blocked, "nothing stops the guessing"},
		{audit.Information, audit.Ports, "3306/tcp (python3)"}, {audit.High, audit.Exposed, "3306/tcp (python3) can be reached by everybody"}, {audit.Warning, audit.Firewall, "no firewall"},
		{audit.High, audit.Updates, "dast-probe"}, {audit.Warning, audit.Updates, "older than a week"}, {audit.Warning, audit.Updates, "must be restarted"}, {audit.Warning, audit.Unattended, "not installed by themselves"},
		{audit.High, audit.Containers, "container bad"}, {audit.Warning, audit.Containers, "port 8088/tcp is open"},
		{audit.Critical, audit.Permissions, "/etc/shadow can be read"}, {audit.Critical, audit.Permissions, "/etc/cron.d/open can be changed"},
		{audit.Warning, audit.Backups, "no backup"}, {audit.High, audit.Remote, "Cockpit can be reached by: everybody"},
	} {
		m.found(r, x.c, x.area, x.what)
	}
	for _, a := range r.Areas {
		if a.State != audit.Found {
			m.t.Errorf("%+v", a)
		}
	}
	m.contains(m.sh("root", "dast --audit"), "Security audit of", "Critical", "What to do:", "What was checked", "toor has the user number 0")

	// Without rights it says what it did not see. /etc/shadow is open here.
	m.sh("root", "chmod 640 /etc/shadow")
	r = m.audit("alice")
	if r.Root {
		m.t.Error("alice is not root")
	}
	for _, a := range r.Areas {
		if slices.Contains([]string{audit.Policies, audit.Passwords, audit.Keys, audit.Failures, audit.Firewall, audit.Permissions, audit.Backups}, a.Name) && a.State != audit.Unchecked && a.State != audit.Partly {
			m.t.Errorf("alice: %+v", a)
		}
		if a.State == audit.Fine {
			m.t.Errorf("alice is told that nothing is wrong: %+v", a)
		}
	}
	m.contains(m.sh("alice", "dast --audit"), "sudo dast --audit")

	// A part that cannot be read does not spoil the rest, and is named.
	m.sh("root", `mv "$(command -v ss)" /root/ss`)
	r = m.audit("root")
	m.found(r, audit.Critical, audit.RootLogin, "toor")
	for _, a := range r.Areas {
		if (a.Name == audit.Ports || a.Name == audit.Exposed) && (a.State != audit.Unchecked || len(a.Notes) == 0) {
			m.t.Errorf("without ss: %+v", a)
		}
	}

	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Security Audit"))
	x.answer("assword", password)
	x.expect("Not or only partly checked: Open ports")
	x.item("CRITICAL  Root login")
	x.expect("usual back door")
	x.item("Open Users & Groups")
	x.expect("Create a user")
	x.answer("Choice: ", "0")
	x.item("What was checked")
	x.page("not checked")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.item("Save the report")
	x.answer("File", "/home/alice/report.txt")
	x.expect("Saved")
	x.stop()
	m.gives("stat -c '%a %U' /home/alice/report.txt; grep -q toor /home/alice/report.txt && echo found", "600 alice\nfound")
}

// upkeepAuditGood does what the audit recommends, and expects peace.
func upkeepAuditGood(m *machine) {
	// Updates of the real system are not the matter here, so they are held.
	m.sh("root", `exec 2>&1; export DEBIAN_FRONTEND=noninteractive; apt-get -qq -y install unattended-upgrades ufw >/dev/null 2>&1
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/99zz-test
apt-get -s dist-upgrade | sed -n 's/^Inst \([^ ]*\) .*/\1/p' | xargs -r apt-mark hold >/dev/null
rm -f /run/reboot-required*; grep -l NOPASSWD /etc/sudoers.d/* | xargs -r rm; passwd -l root
printf 'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/00-aa.conf; systemctl reload-or-restart ssh
ufw allow 22/tcp; ufw allow 2222/tcp; ufw --force enable`)
	m.want(guard.SetID, guard.SetParams{Policy: guard.Default()}, operation.Done)
	m.want(builtin.BackupCreate, builtin.CreateParams{Roots: []string{"/etc/ssh", "/etc/fstab"}, Reason: "settings"}, operation.Done)
	r := m.audit("root")
	for _, f := range r.Findings {
		if f.Class != audit.Information {
			m.t.Errorf("false alarm: %+v", f)
		}
	}
	for _, a := range r.Areas {
		if a.State == audit.Unchecked || a.State == audit.Partly {
			m.t.Errorf("%+v", a)
		}
	}
}

// upkeepWithoutSystemd works on files instead of the journal, and says what is
// missing.
func upkeepWithoutSystemd(m *machine) {
	if !m.debian() {
		m.t.Skip("Ubuntu offers no other init system to try")
	}
	m.sysvinit()
	m.networks()
	m.allowPasswordsWithoutSystemd()
	m.attack(1, "10.99.1.1", "alice")

	l := ask[journal.Log](m, journal.ReadID, journal.Params{Category: journal.SSH, Lines: 500})
	if n := strings.Count(fmt.Sprint(l.Lines), "Failed password for alice"); n != 5 {
		m.t.Errorf("%d failed logins in the log files: %+v", n, l)
	}
	r := m.audit("root")
	m.found(r, audit.Information, audit.Failures, "5 failed logins")
	m.found(r, audit.Warning, audit.Firewall, "no firewall")
	m.found(r, audit.Information, audit.Ports, "22/tcp (sshd)")
	for _, a := range r.Areas {
		if a.State == audit.Unchecked || a.State == audit.Partly {
			m.t.Errorf("%+v", a)
		}
	}
	if v := m.cockpit(); v.Systemd {
		m.t.Errorf("%+v", v)
	}
	m.refused(cockpit.InstallID, cockpit.InstallParams{}, "needs systemd")
	m.want(sshd.PortID, sshd.PortParams{Port: 2022}, operation.Done)
	if !m.reaches(1, "10.99.1.1", 22) || !m.reaches(1, "10.99.1.1", 2022) {
		m.t.Error("the new port is not open")
	}
	m.timeout()
	if !m.reaches(1, "10.99.1.1", 22) || m.reaches(1, "10.99.1.1", 2022) {
		m.t.Error("the old state did not return")
	}

	m.sh("root", "echo 'Port 2022' > /etc/ssh/sshd_config.d/10-x.conf; echo 'vm.swappiness=10' > /etc/sysctl.d/90-x.conf; mkdir -p /etc/docker; echo '{}' > /etc/docker/daemon.json")
	id := m.saveAreas(archive.CreateParams{Areas: allAreas()})
	m.sh("root", "rm /etc/ssh/sshd_config.d/10-x.conf /etc/sysctl.d/90-x.conf /etc/docker/daemon.json; echo '# x' >> /etc/fstab")
	for _, a := range []string{"docker", "mounts", "policies"} {
		m.want(archive.RestoreID, archive.RestoreParams{ID: id, Area: a}, operation.Done)
	}
	m.keep()
	m.want(archive.RestoreID, archive.RestoreParams{ID: id, Area: "ssh"}, operation.Done)
	if !m.reaches(1, "10.99.1.1", 2022) || m.reaches(1, "10.99.1.1", 22) {
		m.t.Error("the restored port is not open")
	}
	m.timeout()
	if !m.reaches(1, "10.99.1.1", 22) || m.reaches(1, "10.99.1.1", 2022) {
		m.t.Error("the old port did not return")
	}
	m.gives("cat /etc/sysctl.d/90-x.conf; grep -c '# x' /etc/fstab || true", "vm.swappiness=10\n0")
}

//go:build vmtest && maintenance

package vm

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/archive"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
)

func (m *machine) compared(id, area string) archive.Comparison {
	m.t.Helper()
	return ask[archive.Comparison](m, archive.CompareID, archive.RestoreParams{ID: id, Area: area})
}

// upkeepRestore changes something in every area that works without further
// programs, and brings it back.
func upkeepRestore(m *machine) {
	debian := m.debian()
	m.sh("root", `exec 2>&1; export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/dast/patterns /etc/dconf/db/local.d /etc/cockpit /etc/docker /etc/sysctl.d /etc/lightdm /home/alice/.config /etc/netplan
echo '# one' > /etc/dast/patterns/one.yml; echo '{}' > /etc/dast/config.json; echo '[org/gnome]' > /etc/dconf/db/local.d/00-x; printf '[WebService]\nLoginTo = false\n' > /etc/cockpit/cockpit.conf
echo '{"log-driver":"json-file"}' > /etc/docker/daemon.json; echo 'vm.swappiness=10' > /etc/sysctl.d/90-x.conf; printf '[Seat:*]\n' > /etc/lightdm/lightdm.conf
printf '[x]\n' > /home/alice/.config/kwinrc; chown -R alice:alice /home/alice/.config; chmod 600 /home/alice/.config/kwinrc
echo '%alice ALL=(ALL) /bin/true' > /etc/sudoers.d/90-x; chmod 440 /etc/sudoers.d/90-x`)
	if debian {
		m.sh("root", "exec 2>&1; DEBIAN_FRONTEND=noninteractive apt-get -qq -y install ufw >/dev/null")
	}
	m.sh("root", "ufw allow 22/tcp; ufw allow 2222/tcp; ufw allow 8123/tcp; ufw --force enable")
	id := m.saveAreas(archive.CreateParams{Areas: allAreas(), Reason: "all"})
	for _, a := range archive.All() {
		if a.Restorable() {
			if c := m.compared(id, a.ID); len(c.Changes) > 0 {
				m.t.Errorf("%s differs at once: %+v", a.ID, c.Changes)
			}
		}
	}
	// Meta data count as well as contents.
	all := "cd /etc; for i in hosts dast/config.json dast/patterns/one.yml apt/apt.conf.d/90-x ufw/user.rules ssh/sshd_config sysctl.d/90-x.conf docker/daemon.json cockpit/cockpit.conf dconf/db/local.d/00-x lightdm/lightdm.conf fstab sudoers.d/90-x; do [ -e $i ] && stat -c '%n %a %U:%G' $i && sha256sum $i; done; stat -c '%n %a %U:%G' /home/alice/.config/kwinrc; cat /home/alice/.config/kwinrc"
	before := m.sh("root", all)
	m.sh("root", `echo x >> /etc/hosts; rm -r /etc/dast; echo 'APT::X "1";' > /etc/apt/apt.conf.d/91-new; echo 'X11Forwarding no # x' >> /etc/ssh/sshd_config; chmod 600 /etc/sysctl.d/90-x.conf; echo '{}' > /etc/docker/daemon.json
chown alice /etc/cockpit/cockpit.conf; rm /etc/dconf/db/local.d/00-x; echo x > /etc/lightdm/lightdm.conf; echo '# x' >> /etc/fstab; rm /etc/sudoers.d/90-x; echo other > /home/alice/.config/kwinrc; ufw delete allow 8123/tcp; ufw allow 9999/tcp`)
	for _, a := range []string{"dast", "network", "profiles", "apt", "firewall", "ssh", "policies", "docker", "cockpit", "desktop", "managers", "sessions", "mounts"} {
		c := m.compared(id, a)
		if a != "apt" && len(c.Changes) == 0 {
			m.t.Errorf("%s: no difference seen", a)
		}
		p := archive.RestoreParams{ID: id, Area: a, Exact: a == "apt"}
		o := m.want(archive.RestoreID, p, operation.Done)
		trial := slices.Contains([]string{"network", "firewall", "ssh", "policies"}, a)
		if (o.Trial != nil) != trial {
			m.t.Errorf("%s: trial %v", a, o.Trial)
		}
		if trial {
			m.keep()
		}
		if c := m.compared(id, a); len(c.Changes) > 0 {
			m.t.Errorf("%s differs after the restore: %+v", a, c.Changes)
		}
	}
	if now := m.sh("root", all); now != before {
		m.t.Errorf("not as before:\n%s\n%s", before, now)
	}
	m.gives("ls /etc/apt/apt.conf.d/91-new 2>/dev/null || true", "")
	if s := m.sh("root", "ufw status"); !strings.Contains(s, "8123") || strings.Contains(s, "9999") || !strings.Contains(s, "Status: active") {
		m.t.Error(s)
	}

	// What the programs refuse returns at once, also in the home of a user.
	m.sh("root", "echo 'PubkeyAuthentication maybe' > /etc/ssh/sshd_config.d/99-bad.conf; echo 'this is wrong(' > /etc/sudoers.d/99-bad; chmod 440 /etc/sudoers.d/99-bad; echo '{ no' > /etc/docker/daemon.json")
	bad := m.saveAreas(archive.CreateParams{Areas: []string{"ssh", "policies"}})
	m.sh("root", "rm /etc/ssh/sshd_config.d/99-bad.conf /etc/sudoers.d/99-bad")
	m.want(archive.RestoreID, archive.RestoreParams{ID: bad, Area: "ssh"}, operation.RolledBack)
	m.want(archive.RestoreID, archive.RestoreParams{ID: bad, Area: "policies"}, operation.RolledBack)
	m.gives("ls /etc/ssh/sshd_config.d/99-bad.conf /etc/sudoers.d/99-bad 2>/dev/null || true; sudo -l -U alice | grep -c bin/true", "1")

	// Nobody confirms a port that does not fit: the old one returns.
	m.sh("root", "echo 'Port 2200' > /etc/ssh/sshd_config.d/10-port.conf")
	far := m.saveAreas(archive.CreateParams{Areas: []string{"ssh"}})
	m.sh("root", "rm /etc/ssh/sshd_config.d/10-port.conf")
	m.want(archive.RestoreID, archive.RestoreParams{ID: far, Area: "ssh"}, operation.Done)
	m.gives("for i in $(seq 10); do ss -Hltn 'sport = :2200' | grep -q . && echo open && exit; sleep 1; done", "open")
	m.timeout()
	m.gives("ls /etc/ssh/sshd_config.d/10-port.conf 2>/dev/null || true; ss -Hltn 'sport = :2200'; ss -Hltn 'sport = :22' | grep -q . && echo 22", "22")

	// A firewall that keeps SSH out, or is off: the plan says it.
	m.sh("root", "ufw delete allow 22/tcp")
	shut := m.saveAreas(archive.CreateParams{Areas: []string{"firewall"}})
	m.sh("root", "ufw allow 22/tcp; cp /etc/ufw/ufw.conf /root/; sed -i s/ENABLED=yes/ENABLED=no/ /etc/ufw/ufw.conf")
	off := m.saveAreas(archive.CreateParams{Areas: []string{"firewall"}})
	m.sh("root", "cp /root/ufw.conf /etc/ufw/")
	text, _ := m.planText(archive.RestoreID, archive.RestoreParams{ID: shut, Area: "firewall"})
	m.contains(text, "AFTER THIS NOBODY CAN LOG IN OVER SSH ON PORT 22")
	text, _ = m.planText(archive.RestoreID, archive.RestoreParams{ID: off, Area: "firewall"})
	m.contains(text, "the files from the backup switch it off")
	m.want(archive.RestoreID, archive.RestoreParams{ID: shut, Area: "firewall"}, operation.Done)
	m.timeout()
	text, _ = m.planText(archive.RestoreID, archive.RestoreParams{ID: far, Area: "ssh"})
	m.contains(text, "ON PORT 2200")

	// A user who puts a link in the way reaches nothing.
	m.sh("root", "echo other > /home/alice/.config/kwinrc; mkdir /etc/victim; echo precious > /etc/victim/kwinrc")
	r, resp := m.plan(archive.RestoreID, archive.RestoreParams{ID: id, Area: "sessions"})
	m.sh("alice", "mv ~/.config ~/old; ln -s /etc/victim ~/.config")
	r.Action, r.Confirm = permissions.ActionExecute, operation.Confirmation{Digest: resp.Plan.Digest()}
	if o := m.call(r).Outcome; o == nil || o.Status != operation.Refused {
		m.t.Errorf("%+v", o)
	}
	m.gives("cat /etc/victim/kwinrc; ls /etc/victim | wc -l; stat -c %U /etc/victim", "precious\n1\nroot")
}

// upkeepPeople restores accounts on a computer that does not know them, and
// plays another computer.
func upkeepPeople(m *machine) {
	m.sh("root", `groupadd -g 4321 club; useradd -m -u 4322 -G club,sudo -c "Carol C" -s /bin/bash carol; useradd -m -u 4323 dave`)
	m.sh("root", "printf 'carol:planted-Login-7\\n' | chpasswd")
	shadow := m.sh("root", "getent shadow carol | cut -d: -f2")
	with := m.saveAreas(archive.CreateParams{Areas: []string{"users", "ssh", "network", "apt", "mounts"}, Secrets: true})
	without := m.saveAreas(archive.CreateParams{Areas: []string{"users", "ssh"}})
	files := "cat /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/subuid /etc/subgid | sha256sum; ls /home"
	m.sh("root", `userdel -r carol 2>/dev/null; userdel -r dave 2>/dev/null; groupdel club; echo 00000000000000000000000000000001 > /etc/machine-id; useradd -m -u 4323 erin; echo '# x' >> /etc/hosts; echo '# x' >> /etc/fstab; echo '# x' >> /etc/ssh/sshd_config; hostname other`)
	before := m.sh("root", files)
	for _, a := range []string{"network", "mounts"} {
		m.refused(archive.RestoreID, archive.RestoreParams{ID: with, Area: a}, "does not fit another one")
	}
	if l := ask[[]archive.Info](m, archive.ListID, struct{}{}); !l[0].Other {
		m.t.Errorf("%+v", l)
	}
	text, _ := m.planText(archive.RestoreID, archive.RestoreParams{ID: with, Area: "users"})
	m.contains(text, "carol becomes an administrator", "another computer", "dave gets a new number, because 4323", "dave has no password", "carol gets the password from the backup")
	if strings.Contains(text, strings.TrimSpace(shadow)) {
		m.t.Error("the plan shows a hash")
	}

	// Something fails halfway: nothing of it stays.
	m.sh("root", "mv /usr/sbin/chpasswd /usr/sbin/chpasswd.real; printf '#!/bin/sh\\nexit 1\\n' > /usr/sbin/chpasswd; chmod 755 /usr/sbin/chpasswd")
	m.want(archive.RestoreID, archive.RestoreParams{ID: with, Area: "users"}, operation.RolledBack)
	if now := m.sh("root", files); now != before {
		m.t.Errorf("not as before:\n%s\n%s", before, now)
	}
	m.sh("root", "mv /usr/sbin/chpasswd.real /usr/sbin/chpasswd")

	m.want(archive.RestoreID, archive.RestoreParams{ID: with, Area: "users"}, operation.Done)
	m.gives("id -u carol; id -Gn carol | tr ' ' '\\n' | sort | xargs; getent group club | cut -d: -f3; stat -c %U /home/carol /home/dave; getent passwd carol | cut -d: -f5; [ $(id -u dave) != 4323 ] && echo new", "4322\ncarol club sudo\n4321\ncarol\ndave\nCarol C\nnew")
	if m.sh("root", "getent shadow carol | cut -d: -f2") != shadow {
		m.t.Error("the password is another one")
	}
	if c := m.compared(with, "users"); len(c.Changes) > 0 {
		m.t.Errorf("%+v", c)
	}
	if strings.Contains(m.sh("root", "journalctl --no-pager -o cat; cat /var/log/dast/dast.log"), strings.TrimSpace(shadow)) {
		m.t.Error("a log holds a hash")
	}

	// The private host keys are not in the backup, so the public ones stay too.
	keys := m.sh("root", "cat /etc/ssh/ssh_host_*")
	text, _ = m.planText(archive.RestoreID, archive.RestoreParams{ID: without, Area: "ssh"})
	m.contains(text, "holds secrets. It stays as it is here")
	m.want(archive.RestoreID, archive.RestoreParams{ID: without, Area: "ssh"}, operation.Done)
	m.keep()
	if m.sh("root", "cat /etc/ssh/ssh_host_*") != keys {
		m.t.Error("the host keys changed")
	}
}

// upkeepRestoreScreens goes through the screens.
func upkeepRestoreScreens(m *machine) {
	m.sh("root", "mkdir -p /etc/dast/patterns; echo one > /etc/dast/patterns/one.yml")
	m.saveAreas(archive.CreateParams{Areas: []string{"profiles", "desktop"}, Reason: "with a name"})
	m.sh("root", "echo two > /etc/dast/patterns/one.yml")
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Backup & Restore"))
	x.item("Backups of areas")
	x.answer("assword", password)
	x.expect("with a name")
	x.answer("Choice: ", "1")
	x.item("Restore: Patterns and desktop profiles")
	x.item("Show the differences")
	x.page("- two")
	x.page("+ one")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.item("Restore what is in the backup")
	x.page("/etc/dast/patterns/one.yml")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.stop()
	m.gives("cat /etc/dast/patterns/one.yml", "one")
}

// upkeepRestoreMachines brings back definitions of libvirt, projects of
// Docker Compose, and what a killed restore left half done.
func upkeepRestoreMachines(m *machine) {
	m.sh("root", `exec 2>&1; export DEBIAN_FRONTEND=noninteractive
apt-get -qq -y install libvirt-daemon-system libvirt-clients docker.io busybox-static >/dev/null 2>&1
apt-get -qq -y install docker-compose-v2 >/dev/null 2>&1 || apt-get -qq -y install docker-compose >/dev/null 2>&1
for i in $(seq 30); do virsh -c qemu:///system list >/dev/null 2>&1 && docker info >/dev/null 2>&1 && break; sleep 1; done
tar -c -C / bin/busybox | docker import - box:1 >/dev/null
mkdir -p /srv/shop /home/alice/blog; printf 'services:\n  a:\n    image: box:1\n    command: ["/bin/busybox", "sleep", "9999"]\n' | tee /srv/shop/compose.yaml > /home/alice/blog/compose.yaml
echo 'DB_PASSWORD=`+planted+`' > /srv/shop/.env; chown -R alice:alice /home/alice/blog
docker compose -f /srv/shop/compose.yaml create >/dev/null 2>&1; docker compose -f /home/alice/blog/compose.yaml create
cat > /root/lab.xml <<'X'
<network><name>lab</name><bridge name="virbr77"/><ip address="192.168.177.1" netmask="255.255.255.0"/></network>
X
cat > /root/pool.xml <<'X'
<pool type="dir"><name>extra</name><target><path>/srv/pool</path></target></pool>
X
cat > /root/vm.xml <<'X'
<domain type="qemu"><name>web</name><memory unit="MiB">256</memory><vcpu>1</vcpu><os><type arch="x86_64">hvm</type></os><devices><disk type="file"><source file="/srv/pool/web.img"/><target dev="vda" bus="virtio"/></disk><graphics type="vnc" passwd="secret77"/></devices></domain>
X
virsh -q net-define /root/lab.xml; virsh -q pool-define /root/pool.xml; virsh -q define /root/vm.xml; rm /root/*.xml`)
	areas := []string{"libvirt", "machines", "compose", "disks"}
	with := m.saveAreas(archive.CreateParams{Areas: areas, Secrets: true})
	without := m.saveAreas(archive.CreateParams{Areas: areas})
	out := m.sh("root", "zcat "+areaFile(without)+" | tr -d '\\000'")
	for _, w := range []string{"<name>web</name>", "<name>lab</name>", "<name>extra</name>", "files/srv/shop/compose.yaml", "files/home/alice/blog/compose.yaml"} {
		if !strings.Contains(out, w) {
			m.t.Errorf("%s is not in the backup", w)
		}
	}
	if strings.Contains(out, planted) || strings.Contains(out, "secret77") {
		m.t.Error("the backup holds a secret")
	}
	defs := "virsh -q net-dumpxml --inactive lab; virsh -q pool-dumpxml extra; virsh -q dumpxml --inactive --security-info web"
	before := m.sh("root", defs)
	m.sh("root", `virsh -q net-undefine lab; virsh -q pool-undefine extra; virsh -q dumpxml --inactive --security-info web | sed 's/262144/524288/' > /root/w; virsh -q define /root/w; rm /root/w
echo '# x' >> /srv/shop/compose.yaml; echo 'DB_PASSWORD=new' > /srv/shop/.env; echo '# x' >> /home/alice/blog/compose.yaml`)

	// Without the secrets the password of the screen would be lost, and the
	// plan says so.
	text, _ := m.planText(archive.RestoreID, archive.RestoreParams{ID: without, Area: "machines"})
	m.contains(text, "the password of the screen of web", "/srv/pool/web.img, which does not exist here", "nothing is started or stopped")
	b, _ := json.Marshal(m.compared(with, "machines"))
	if strings.Contains(string(b), "secret77") || !strings.Contains(string(b), "524288") {
		m.t.Errorf("%s", b)
	}
	for _, a := range areas[:3] {
		m.want(archive.RestoreID, archive.RestoreParams{ID: with, Area: a}, operation.Done)
		if c := m.compared(with, a); len(c.Changes) > 0 {
			m.t.Errorf("%s differs after the restore: %+v", a, c.Changes)
		}
	}
	if now := m.sh("root", defs); now != before {
		m.t.Errorf("not as before:\n%s\n%s", before, now)
	}
	m.gives("cat /srv/shop/.env; grep -c '# x' /srv/shop/compose.yaml || true; stat -c %U /home/alice/blog/compose.yaml; tail -1 /home/alice/blog/compose.yaml", "DB_PASSWORD="+planted+"\n0\nalice\n    command: [\"/bin/busybox\", \"sleep\", \"9999\"]")
	m.refused(archive.RestoreID, archive.RestoreParams{ID: with, Area: "disks"}, "restored there")

	// libvirt refuses the second of two definitions: the first one goes too.
	m.sh("root", "virsh -q undefine web; virsh -q net-undefine lab; virsh -q pool-undefine extra")
	m.sh("root", "mv /usr/bin/virsh /usr/bin/virsh.real; printf '#!/bin/sh\\ncase \"$*\" in *pool-define*) echo no >&2; exit 1;; esac\\nexec /usr/bin/virsh.real \"$@\"\\n' > /usr/bin/virsh; chmod 755 /usr/bin/virsh")
	m.want(archive.RestoreID, archive.RestoreParams{ID: with, Area: "libvirt"}, operation.RolledBack)
	m.gives("virsh -q -c qemu:///system net-list --all --name | grep -c lab || true", "0")
	m.sh("root", "mv /usr/bin/virsh.real /usr/bin/virsh")

	// Killed while a program looks at the files. What can lock somebody out
	// returns by itself, and for the rest there is the backup.
	m.sh("root", "echo '%alice ALL=(ALL) /bin/true' > /etc/sudoers.d/90-x; chmod 440 /etc/sudoers.d/90-x; mkdir -p /etc/dconf/db/local.d; echo old > /etc/dconf/db/local.d/x")
	half := m.saveAreas(archive.CreateParams{Areas: []string{"policies", "desktop"}})
	m.sh("root", "rm /etc/sudoers.d/90-x; echo new > /etc/dconf/db/local.d/x")
	for _, x := range []struct{ area, tool, file string }{{"policies", "/usr/sbin/visudo", "/etc/sudoers.d/90-x"}, {"desktop", "/usr/bin/dconf", "/etc/dconf/db/local.d/x"}} {
		m.sh("root", "[ ! -e "+x.tool+" ] || mv "+x.tool+" "+x.tool+".real; printf '#!/bin/sh\\ntouch /run/reached; exec sleep 60\\n' > "+x.tool+"; chmod 755 "+x.tool+"; rm -f /run/reached")
		r, resp := m.plan(archive.RestoreID, archive.RestoreParams{ID: half, Area: x.area})
		if resp.Plan == nil {
			m.t.Fatal(resp.Error)
		}
		r.Action, r.Confirm = permissions.ActionExecute, operation.Confirmation{Digest: resp.Plan.Digest()}
		r.Version = strings.Fields(m.sh("root", "dast --version"))[1]
		j, _ := json.Marshal(r)
		m.sh("root", "echo '"+string(j)+"' > /root/req; (dast __helper < /root/req >/dev/null 2>&1 &); for i in $(seq 100); do [ -e /run/reached ] && break; sleep 0.1; done; [ -e /run/reached ]; pkill -9 -f '[_]_helper detached'; sleep 0.5; rm "+x.tool+"; [ ! -e "+x.tool+".real ] || mv "+x.tool+".real "+x.tool)
		m.gives("cat "+x.file, map[string]string{"policies": "%alice ALL=(ALL) /bin/true", "desktop": "old"}[x.area])
		if x.area == "policies" {
			m.timeout()
			m.gives("ls "+x.file+" 2>/dev/null || true", "")
			continue
		}
		l := ask[[]backup.Manifest](m, "backup.list", struct{}{})
		m.want("backup.restore", map[string]string{"id": l[0].ID}, operation.Done)
		m.gives("cat "+x.file, "new")
	}

	// A full disk: nothing changes.
	m.sh("root", "echo other > /home/alice/blog/compose.yaml; mkdir /root/real; cp -a /var/lib/dast/backups/. /root/real/; mount -t tmpfs -o size=2m,mode=700 x /var/lib/dast/backups; cp /root/real/areas-"+with+".tar.gz /var/lib/dast/backups/; head -c 5000000 /dev/zero > /var/lib/dast/backups/filler || true")
	m.want(archive.RestoreID, archive.RestoreParams{ID: with, Area: "compose"}, operation.RolledBack)
	m.gives("cat /home/alice/blog/compose.yaml; ls -A /var/lib/dast/backups | grep -c partial || true", "other\n0")
}

// upkeepMove carries a backup away and back, with and without age.
func upkeepMove(m *machine) {
	const pass = "planted words for a file"
	m.sh("root", `exec 2>&1; DEBIAN_FRONTEND=noninteractive apt-get -qq -y install age python3 >/dev/null; echo "`+planted+`" > /etc/ssh/ssh_host_test_key; chmod 600 /etc/ssh/ssh_host_test_key; mkdir /mnt/stick; dd if=/dev/zero of=/root/stick bs=1M count=8 status=none; mkfs.vfat /root/stick >/dev/null; mount -o loop /root/stick /mnt/stick`)
	id := m.saveAreas(archive.CreateParams{Areas: []string{"ssh", "users"}, Secrets: true})
	m.refused(archive.ExportID, archive.ExportParams{ID: id, To: "/root/a.tar.gz"}, "only with a passphrase")
	p := archive.ExportParams{ID: id, To: "/root/a.tar.gz.age", Passphrase: pass}
	if text, _ := m.planText(archive.ExportID, p); strings.Contains(text, pass) {
		m.t.Error("the plan shows the passphrase")
	}
	m.want(archive.ExportID, p, operation.Done)
	p.To = "/mnt/stick/a.tar.gz.age"
	m.want(archive.ExportID, p, operation.Done)
	m.gives("stat -c '%a %U' /root/a.tar.gz.age; grep -c "+planted+" /root/a.tar.gz.age || true", "600 root\n0")
	m.refused(archive.ExportID, p, "exists already")
	p.To = "/home/alice/a.tar.gz.age"
	m.sh("alice", "ln -s /etc/new "+p.To)
	m.refused(archive.ExportID, p, "exists already")
	m.gives("ls /etc/new 2>/dev/null || true", "")

	// The program age asks on a terminal, so it gets one.
	asks := filepath.Join(m.t.TempDir(), "asks.py")
	if err := os.WriteFile(asks, []byte(`import os, pty, sys
out = b""
pid, fd = pty.fork()
if pid == 0:
    os.execvp("age", sys.argv[1:])
for _ in range(int(os.environ["ASKS"])):
    while b"assphrase" not in out:
        out += os.read(fd, 1000)
    out = b""
    os.write(fd, b"`+pass+`\n")
try:
    while os.read(fd, 1000):
        pass
except OSError:
    pass
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
`), 0o600); err != nil {
		m.t.Fatal(err)
	}
	m.copy(asks, "/root/asks.py", "600")
	m.gives("ASKS=1 python3 /root/asks.py age -d -o /root/a.tar.gz /root/a.tar.gz.age && cmp /root/a.tar.gz "+areaFile(id)+" && echo same", "same")
	m.sh("root", "ASKS=2 python3 /root/asks.py age -p -o /root/b.tar.gz.age /root/a.tar.gz")

	m.want(archive.DeleteID, archive.DeleteParams{IDs: []string{id}}, operation.Done)
	m.refused(archive.ImportID, archive.ImportParams{Path: "/root/b.tar.gz.age"}, "Enter its passphrase")
	m.refused(archive.ImportID, archive.ImportParams{Path: "/root/b.tar.gz.age", Passphrase: "not this one at all"}, "passphrase is wrong")
	m.sh("root", "head -c 3000 /root/b.tar.gz.age > /root/cut.age; mkfifo /root/pipe; ln -s /root/b.tar.gz.age /root/link")
	for _, f := range []string{"/root/cut.age", "/root/pipe", "/root/link", "/dev/zero", "/etc/passwd"} {
		if _, r := m.plan(archive.ImportID, archive.ImportParams{Path: f, Passphrase: pass}); r.Plan != nil {
			m.t.Errorf("%s was accepted", f)
		}
	}
	m.want(archive.ImportID, archive.ImportParams{Path: "/root/b.tar.gz.age", Passphrase: pass}, operation.Done)
	m.gives("cmp /root/a.tar.gz "+areaFile(id)+" && stat -c '%a %U' "+areaFile(id), "600 root")
	if s := m.sh("root", "journalctl --no-pager -o cat; cat /var/log/dast/dast.log"); strings.Contains(s, pass) || strings.Contains(s, planted) {
		m.t.Error("a log holds a secret")
	}

	// A full disk leaves no half file.
	m.sh("root", "rm /mnt/stick/*; cat /dev/zero > /mnt/stick/filler 2>/dev/null || true")
	p.To = "/mnt/stick/c.tar.gz.age"
	m.want(archive.ExportID, p, operation.RolledBack)
	m.gives("ls /mnt/stick", "filler")
	m.sh("root", "umount /mnt/stick")

	// The screens, as an ordinary user. The copy belongs to that user.
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Backup & Restore"))
	x.item("Backups of areas")
	x.answer("assword", password)
	x.answer("Choice: ", "1")
	x.item("Copy to a file")
	x.answer("Directory", "/home/alice")
	x.answer("Encrypt it", "")
	x.answer("Passphrase (not shown): ", pass)
	x.answer("Repeat passphrase (not shown): ", pass)
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.stop()
	m.gives("stat -c '%a %U' /home/alice/dast-*.tar.gz.age", "600 alice")
}

// upkeepElsewhere restores on another computer with another distribution.
func upkeepElsewhere(m *machine) {
	m.sh("root", `groupadd -g 4321 club; useradd -m -u 4322 -G club -s /bin/bash carol; printf 'carol:planted-Login-7\n' | chpasswd
mkdir -p /etc/dast/patterns; echo '# one' > /etc/dast/patterns/one.yml; echo 'LoginGraceTime 33' > /etc/ssh/sshd_config.d/10-x.conf
install -d -o carol -g carol /home/carol/.config; echo '[x]' > /home/carol/.config/kwinrc; chown carol /home/carol/.config/kwinrc`)
	id := m.saveAreas(archive.CreateParams{Areas: allAreas()[:8], Secrets: true})
	desk := m.saveAreas(archive.CreateParams{Areas: []string{"sessions"}})
	const pass = "planted words for a file"
	m.want(archive.ExportID, archive.ExportParams{ID: id, To: "/root/a.tar.gz.age", Passphrase: pass}, operation.Done)
	m.want(archive.ExportID, archive.ExportParams{ID: desk, To: "/root/b.tar.gz"}, operation.Done)

	img := images[0]
	if m.debian() {
		img = images[1]
	}
	n := boot(m.t, img, "-m", "1024")
	n.copy(m.dast(), "/usr/local/bin/dast", "755")
	for _, f := range []string{"/root/a.tar.gz.age", "/root/b.tar.gz"} {
		b, err := base64.StdEncoding.DecodeString(m.sh("root", "base64 -w0 "+f))
		l := filepath.Join(m.t.TempDir(), "file")
		if err == nil {
			err = os.WriteFile(l, b, 0o600)
		}
		if err != nil {
			m.t.Fatal(err)
		}
		n.copy(l, f, "600")
	}
	n.want(archive.ImportID, archive.ImportParams{Path: "/root/a.tar.gz.age", Passphrase: pass}, operation.Done)
	n.want(archive.ImportID, archive.ImportParams{Path: "/root/b.tar.gz"}, operation.Done)
	if l := ask[[]archive.Info](n, archive.ListID, struct{}{}); len(l) != 2 || !l[0].Other || !l[1].Other {
		n.t.Errorf("%+v", l)
	}
	n.refused(archive.RestoreID, archive.RestoreParams{ID: id, Area: "apt"}, "does not fit")
	n.refused(archive.RestoreID, archive.RestoreParams{ID: id, Area: "network"}, "does not fit another one")
	// Her settings wait until she is there.
	if _, r := n.plan(archive.RestoreID, archive.RestoreParams{ID: desk, Area: "sessions"}); r.Plan == nil || len(r.Plan.Files) > 0 {
		n.t.Errorf("%+v", r)
	}
	for _, a := range []string{"profiles", "users", "ssh"} {
		n.want(archive.RestoreID, archive.RestoreParams{ID: id, Area: a}, operation.Done)
	}
	n.keep()
	n.want(archive.RestoreID, archive.RestoreParams{ID: desk, Area: "sessions"}, operation.Done)
	n.gives("cat /etc/dast/patterns/one.yml; sshd -T | grep logingracetime; id -u carol; id -nG carol; stat -c %U /home/carol/.config/kwinrc; cat /home/carol/.config/kwinrc", "# one\nlogingracetime 33\n4322\ncarol club\ncarol\n[x]")
	keys := "cat /etc/ssh/ssh_host_*; getent shadow carol | cut -d: -f2"
	if m.sh("root", keys) != n.sh("root", keys) {
		n.t.Error("the host keys or the password are not the same")
	}
}

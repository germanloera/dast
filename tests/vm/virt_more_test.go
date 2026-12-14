//go:build vmtest && virt

package vm

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/virt"
)

// fill makes a filesystem in a machine and puts a word into it.
func (m *machine) fill(name, word string) {
	m.t.Helper()
	m.guest(name, "mke2fs /dev/vda >/dev/null 2>&1; mount /dev/vda /mnt && echo "+word+" > /mnt/file && sync")
}

func (m *machine) holds(name, word string) {
	m.t.Helper()
	m.guestGives(name, "mount /dev/vda /mnt 2>/dev/null; cat /mnt/file", word)
}

func virtCopies(m *machine) {
	p := tiny("org")
	p.Firmware, p.TPM = virt.UEFI, true
	m.make(p)
	m.fill("org", "precious")
	id := m.dom("org").UUID
	m.refused(virt.CloneID, virt.CloneParams{UUID: id, Name: "org-2", Pool: "default"}, "shut the machine down")
	m.guest("org", "umount /mnt")
	m.acts("org", virt.PowerOff, operation.Done)
	before := m.virsh("dumpxml org --inactive")
	m.refused(virt.CloneID, virt.CloneParams{UUID: id, Name: "org", Pool: "default"}, "")
	s, _ := m.planText(virt.CloneID, virt.CloneParams{UUID: id, Name: "org-2", Pool: "default"})
	m.contains(s, "org-2", "SSH", "machine-id")
	m.t.Cleanup(func() { m.wipe("org-2") })
	m.want(virt.CloneID, virt.CloneParams{UUID: id, Name: "org-2", Pool: "default"}, operation.Done)
	if m.virsh("dumpxml org --inactive") != before {
		m.t.Error("the old machine changed")
	}
	a, b := m.dom("org"), m.dom("org-2")
	if a.UUID == b.UUID || a.Next.NICs[0].MAC == b.Next.NICs[0].MAC || a.Next.NVRAM == b.Next.NVRAM || a.Next.Disks[0].Path == b.Next.Disks[0].Path {
		m.t.Errorf("shared identity:\n%+v\n%+v", a.Next, b.Next)
	}
	m.acts("org", virt.Start, operation.Done)
	m.acts("org-2", virt.Start, operation.Done)
	m.holds("org-2", "precious")
	m.guest("org-2", "echo other > /mnt/file; sync")
	m.holds("org", "precious")
	m.acts("org-2", virt.PowerOff, operation.Done)

	// A copy that fails leaves nothing.
	m.acts("org", virt.PowerOff, operation.Done)
	left1 := m.sh("root", left)
	r, resp := m.plan(virt.CloneID, virt.CloneParams{UUID: id, Name: "org-3", Pool: "default"})
	mend := m.breaks(`*define*`, ``)
	m.confirmed(r, resp, operation.RolledBack)
	mend()
	if after := m.sh("root", left); after != left1 {
		m.t.Errorf("left something:\n%s\nbefore:\n%s", after, left1)
	}
}

func virtBackups(m *machine) {
	p := tiny("bak")
	p.Firmware, p.TPM = virt.UEFI, true
	m.make(p)
	m.fill("bak", "first")
	old := m.dom("bak")
	save := func() virt.Saved {
		m.t.Helper()
		var s virt.Saved
		if err := json.Unmarshal(m.want(virt.BackupID, virt.BackupParams{UUID: old.UUID}, operation.Done).Data, &s); err != nil || s.Dir == "" {
			m.t.Fatalf("%+v %v", s, err)
		}
		return s
	}
	live := save()
	if !live.Live || live.Frozen {
		m.t.Errorf("%+v", live)
	}
	m.guestGives("bak", "echo second > /mnt/file; sync; cat /mnt/file", "second")
	m.guest("bak", "umount /mnt")
	m.acts("bak", virt.PowerOff, operation.Done)
	off := save()
	m.gives("find "+virt.BackupDir+" -type f -perm /077 | wc -l; stat -c %a "+off.Dir, "0\n700")
	var l []virt.Saved
	m.asks(virt.BackupsID, virt.BackupsParams{}, &l)
	if len(l) != 2 || l[0].Name != "bak" || l[0].Damaged != "" {
		m.t.Errorf("%+v", l)
	}

	// The same machine again only if the old one is gone.
	same := virt.RestoreParams{Dir: live.Dir, Name: "bak", Pool: "default", Same: true}
	m.refused(virt.RestoreID, same, "still there")
	m.want(virt.DeleteID, virt.DeleteParams{UUID: old.UUID, Disks: []string{old.Next.Disks[0].Path}}, operation.Done)
	m.want(virt.RestoreID, same, operation.Done)
	now := m.dom("bak")
	if now.UUID != old.UUID || now.Next.NICs[0].MAC != old.Next.NICs[0].MAC {
		m.t.Errorf("%+v", now)
	}
	m.acts("bak", virt.Start, operation.Done)
	m.holds("bak", "first")
	m.guestGives("bak", "ls /sys/class/tpm; [ -d /sys/firmware/efi ] && echo uefi", "tpm0\nuefi")

	// Another one beside it
	m.t.Cleanup(func() { m.wipe("bak-2") })
	m.refused(virt.RestoreID, virt.RestoreParams{Dir: off.Dir, Name: "bak", Pool: "default"}, "")
	m.want(virt.RestoreID, virt.RestoreParams{Dir: off.Dir, Name: "bak-2", Pool: "default"}, operation.Done)
	if x := m.dom("bak-2"); x.UUID == old.UUID || x.Next.NICs[0].MAC == old.Next.NICs[0].MAC {
		m.t.Errorf("%+v", x)
	}
	m.acts("bak-2", virt.Start, operation.Done)
	m.holds("bak-2", "second")
	m.acts("bak-2", virt.PowerOff, operation.Done)

	// A changed byte is found before anything is made.
	m.sh("root", "printf X | dd of="+off.Dir+"/vda.qcow2 bs=1 seek=200000 conv=notrunc 2>/dev/null")
	m.refused(virt.RestoreID, virt.RestoreParams{Dir: off.Dir, Name: "bak-3", Pool: "default"}, "checksum is wrong")
	_, pl := m.planText(virt.RestoreID, virt.RestoreParams{Dir: off.Dir, Remove: true})
	if pl.Phrase == "" {
		m.t.Error("deleting a backup needs no typed confirmation")
	}
	m.refused(virt.RestoreID, virt.RestoreParams{Dir: "/etc", Remove: true}, "")
	m.want(virt.RestoreID, virt.RestoreParams{Dir: off.Dir, Remove: true}, operation.Done)
	m.sh("root", "test ! -e "+off.Dir+"; test -e "+live.Dir)
	m.sh("root", "rm -rf "+virt.BackupDir)
}

// pick chooses an entry of a menu by its label.
func (x *terminal) pick(label string) {
	x.t.Helper()
	x.mu.Lock()
	from := x.pos
	x.mu.Unlock()
	x.expect("Choice: ")
	x.mu.Lock()
	s := x.buf.String()[from:x.pos]
	x.mu.Unlock()
	f := regexp.MustCompile(`(?m)^ *(\d+)\. ` + regexp.QuoteMeta(label) + `(  |\r?$)`).FindStringSubmatch(s)
	if f == nil {
		x.t.Fatalf("no entry %q in:\n%s", label, s)
	}
	x.send(f[1] + "\r")
}

// agree reads a plan to its end and confirms it.
func (x *terminal) agree(want ...string) {
	x.t.Helper()
	for _, s := range want {
		x.page(s)
	}
	x.page("Type yes to continue")
	x.send("yes\r")
}

// virtUser drives the screens as a person would, with sudo.
func virtUser(m *machine) {
	m.sh("root", "install -d -m 755 /srv/iso; cp /srv/tiny.iso /srv/iso/")
	m.t.Cleanup(func() { m.wipe("typed") })
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Virtualization"))
	x.answer("[sudo] password for alice: ", password)
	x.pick("Create a machine")
	x.pick("Another system, or not known")
	x.pick("An installation CD (ISO file)")
	x.answer("Name [machine]: ", "typed")
	x.answer("Processors [2]: ", "1")
	x.expect("are available now")
	x.answer("Memory [2G]: ", "320M")
	x.answer("Network (", "network default")
	x.answer("Storage pool (", "default")
	x.answer("Size of the disk [20G]: ", "1G")
	x.answer("ISO file []: ", "/srv/iso/tiny.iso")
	x.pick("More: firmware")
	x.answer("Firmware (", "bios")
	x.answer("TPM 2.0 (", "")
	x.answer("Start order (", "")
	x.pick("More: screen and start")
	x.answer("Screen (", "none")
	for _, s := range []string{"Others may reach it (", "Serial console (", "Start with the computer (", "Start it now ("} {
		x.answer(s, "")
	}
	x.pick("Create the machine")
	x.agree("Make the machine typed")
	x.expect("Press Enter to go back: ")
	x.send("\r")
	if d := m.dom("typed"); !d.Active() || d.Next.CPUs != 1 || d.Next.Memory != 320*mib || d.Next.Firmware != virt.BIOS || len(d.Next.Displays) != 0 {
		m.t.Errorf("%+v", d)
	}
	m.gives("qemu-img info -U "+dir+"typed.qcow2 | grep -c '(1073741824 bytes)'", "1")

	// The console: what is typed arrives in the machine, also Ctrl-C, and
	// afterwards the terminal and DAST work as before.
	x.pick("Machines")
	x.pick("typed")
	x.pick("Console")
	x.expect("Ctrl-] ends it")
	time.Sleep(time.Second)
	ready := func() {
		m.t.Helper()
		for range 40 {
			x.send("\r")
			time.Sleep(time.Second)
			x.mu.Lock()
			s := x.buf.String()[x.pos:]
			x.mu.Unlock()
			if strings.Contains(s, "~ # ") {
				return
			}
		}
		m.t.Fatal("the console does not answer")
	}
	ready()
	x.send("echo con''sole-$((6*7)); printf '\\033]0;evil\\007\\033[?1000hshown\\n'\r")
	x.expect("console-42")
	x.mu.Lock()
	at := x.pos
	x.mu.Unlock()
	x.expect("shown")
	x.mu.Lock()
	if s := x.buf.String()[at:]; strings.Contains(s, "\x1b]0;") || strings.Contains(s, "\x1b[?1000h") {
		m.t.Errorf("harmful output reached the terminal: %q", s)
	}
	x.mu.Unlock()
	x.send("sleep 100\r")
	time.Sleep(500 * time.Millisecond)
	x.send("\x03")
	x.send("echo in''terrupted\r")
	x.expect("interrupted")
	x.send("\x1d")
	x.expect("\x1b[?25h")
	x.expect("Choice: ")
	x.send("/nothing\r") // the terminal shows what is typed, and only once
	x.expect("/nothing")
	x.expect("0 of")
	x.expect("Choice: ")
	x.send("/\r")
	x.pick("Details and usage")
	x.page("Processor")
	x.page("of one processor")
	x.page("Press Enter to go back: ")
	x.send("\r")
	// The machine ends while its console is open.
	x.pick("Console")
	x.expect("Ctrl-] ends it")
	ready()
	m.virsh("destroy typed")
	x.pick("Delete")
	x.expect("Delete disks as well?")
	x.stop()
	m.gives("pgrep -af 'virsh.*consol[e]' || true", "")
	m.gives("grep -c 'console opened' /var/log/dast/*.log | grep -vc ':0$'", "1")

	// Nobody but a person at a terminal gets a console, and a plain user none.
	if out, err := m.try("bob", "echo '{}' | dast __helper follow"); err == nil {
		m.t.Errorf("bob: %s", out)
	}
	m.wipe("typed")

	// The full screen, with the same console
	p := tiny("full")
	m.make(p)
	x = m.interactive("alice", "xterm", "dast")
	x.see("Virtualization")
	x.send(key("Virtualization"))
	x.expect("[sudo] password for alice: ")
	x.send(password + "\r")
	x.see("Create a machine")
	x.send("1")
	x.see("full")
	x.send("1")
	x.see("Console")
	x.send("2")
	x.expect("Ctrl-] ends it")
	ready()
	x.send("echo full-$((6*7))\r")
	x.expect("full-42")
	x.send("\x1d")
	x.see("Details and usage")
	x.stop()
}

func virtDownload(m *machine) {
	m.sh("root", `exec 2>&1; mkdir -p /root/web; cd /root/web
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=images.test -addext subjectAltName=DNS:images.test -keyout key.pem -out cert.pem 2>/dev/null
cp cert.pem /usr/local/share/ca-certificates/images-test.crt; update-ca-certificates >/dev/null; grep -q images.test /etc/hosts || echo 127.0.0.1 images.test >> /etc/hosts
qemu-img create -q -f qcow2 good.qcow2 50M; qemu-img create -q -f qcow2 -F raw -b /etc/shadow bad.qcow2 50M`)
	m.sh("root", `cat > /root/web/serve.py <<'E'
import http.server,ssl
class H(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/away':
            self.send_response(302); self.send_header('Location','http://images.test/good.qcow2'); self.end_headers(); return
        super().do_GET()
s=http.server.ThreadingHTTPServer(('127.0.0.1',443),H)
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('cert.pem','key.pem')
s.socket=c.wrap_socket(s.socket,server_side=True); s.serve_forever()
E
systemd-run -q --unit web-test --working-directory=/root/web python3 serve.py; sleep 2`)
	m.t.Cleanup(func() { _, _ = m.try("root", "systemctl stop web-test") })
	sum := func(f string) string { return strings.Fields(m.sh("root", "sha256sum /root/web/"+f))[0] }
	p := virt.DownloadParams{URL: "https://images.test/good.qcow2", Sum: sum("good.qcow2"), Pool: "default", Name: "good.qcow2"}
	with := func(f func(*virt.DownloadParams)) virt.DownloadParams { q := p; f(&q); return q }
	m.refused(virt.DownloadID, with(func(p *virt.DownloadParams) { p.URL = "http://images.test/good.qcow2" }), "https://")
	m.refused(virt.DownloadID, with(func(p *virt.DownloadParams) { p.Sum = "" }), "SHA-256")
	m.refused(virt.DownloadID, with(func(p *virt.DownloadParams) { p.Pool = "lvm" }), "directory")
	for why, q := range map[string]virt.DownloadParams{
		"checksum is wrong":  with(func(p *virt.DownloadParams) { p.Sum = strings.Repeat("0", 64) }),
		"without encryption": with(func(p *virt.DownloadParams) { p.URL = "https://images.test/away" }),
		"needs another file": with(func(p *virt.DownloadParams) { p.URL, p.Sum = "https://images.test/bad.qcow2", sum("bad.qcow2") }),
	} {
		m.contains(m.want(virt.DownloadID, q, operation.RolledBack).Error, why)
		m.gives("ls -A "+dir, "")
	}
	m.want(virt.DownloadID, p, operation.Done)
	m.gives("sha256sum < "+dir+"good.qcow2 | cut -d' ' -f1; stat -c '%a %U' "+dir+"good.qcow2; ls -A "+dir, p.Sum+"\n600 root\ngood.qcow2")
	m.refused(virt.DownloadID, p, "")
	m.sh("root", "rm -f "+dir+"good.qcow2")
}

// outside reaches a server beyond this computer from a machine or a container.
const outside = "ping -c 2 -W 3 " + gateway + " >/dev/null && echo reached"

func (m *machine) bothReach() {
	m.t.Helper()
	m.guestGives("nat", "udhcpc -q -n -t 10 -i eth0 -s /etc/dhcp >/dev/null 2>&1; "+outside, "reached")
	m.gives("docker run --rm tiny:1 /bin/sh -c '"+outside+"'", "reached")
}

func virtDocker(m *machine) {
	p := tiny("nat")
	p.Autostart = true
	m.want(virt.CreateID, p, operation.Done) // it stays for the restart
	if !m.net("default").Autostart {
		m.network(virt.Auto, "default", operation.Done)
	}
	m.sh("root", "systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true")
	m.want(docker.InstallID, docker.InstallParams{}, operation.Done)
	m.sh("root", `mkdir -p /root/img/bin /root/img/etc; cp $(command -v busybox) /root/img/bin/busybox; ln -sf busybox /root/img/bin/sh; ln -sf busybox /root/img/bin/ping
echo root:x:0:0:root:/:/bin/sh > /root/img/etc/passwd; tar -C /root/img -c . | docker import - tiny:1 >/dev/null`)
	m.bothReach()

	// Neither takes the addresses of the other.
	m.refused(docker.NetworkID, docker.NetworkParams{Action: docker.Create, Name: "clash", Subnet: "192.168.122.0/25"}, "virbr0")
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "clash", Kind: virt.NAT, Subnet: "172.17.3.0/24"}, "Docker")
	m.sh("root", "docker network create --subnet 10.66.0.0/16 theirs >/dev/null")
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "clash", Kind: virt.Isolated, Subnet: "10.66.7.0/24"}, "theirs")
	var s virt.Suggestion
	m.asks(virt.FreeID, struct{}{}, &s)
	if s.Subnet == "" || strings.HasPrefix(s.Subnet, "10.66.") {
		m.t.Errorf("%+v", s)
	}
}

func virtReboot(m *machine) {
	// The small guest does not know the power button, and libvirt would wait
	// five minutes for it.
	m.sh("root", "echo SHUTDOWN_TIMEOUT=10 >> /etc/default/libvirt-guests")
	m.reboot()
	for range 60 {
		if out, _ := m.try("root", "virsh -q -c qemu:///system domstate nat"); strings.TrimSpace(out) == "running" {
			break
		}
		time.Sleep(time.Second)
	}
	m.bothReach()
	d := m.dom("nat")
	if !d.Active() || !d.Autostart || !m.net("default").Active || !m.pool("default").Active {
		m.t.Errorf("%+v", d)
	}
	m.wipe("nat")
}

// TestVirtMove sends machines between Debian and Ubuntu, in both directions.
func TestVirtMove(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	ms := make([]*machine, 2)
	var wg sync.WaitGroup
	for i, img := range images[:2] {
		wg.Go(func() { ms[i] = boot(t, img, "-m", "2560", "-smp", "2") })
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, m := range ms {
		wg.Go(func() {
			m.copy(bin, "/usr/local/bin/dast", "755")
			m.allowPasswords()
			m.sh("root", "apt-get -qq update >/dev/null 2>&1; systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true")
			m.want(virt.InstallID, virt.InstallParams{UEFI: true, TPM: true}, operation.Done)
			m.want(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "default", Type: virt.DirPool, Path: filepath.Clean(dir)}, operation.Done)
			if n := m.net("default"); !n.Active {
				m.network(virt.Start, "default", operation.Done)
			}
			virtGuest(m)
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for i := range ms {
		t.Run("from "+images[i].name, func(t *testing.T) {
			a, b := *ms[i], *ms[1-i]
			a.t, b.t = t, t
			p := pair{t, &a, &b}
			p.prepare()
			virtMove(p, i == 1)
		})
	}
}

// sendDialog goes through the screens up to the form with the place there.
func (p pair) sendDialog(name string, first bool) *terminal {
	p.t.Helper()
	x := p.here.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Virtualization"))
	x.answer("[sudo] password for alice: ", password)
	x.pick("Machines")
	x.pick(name)
	x.pick("Move to another computer")
	x.pick("peer")
	if first {
		x.agree("First contact with this server")
	}
	x.pick("Key id_test")
	x.answer("Password of alice (not shown): ", password)
	return x
}

func virtMove(p pair, older bool) {
	a, b := p.here, p.server
	a.want(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "odd", Kind: virt.Isolated, Subnet: "10.91.0.0/24", From: "10.91.0.100", To: "10.91.0.200"}, operation.Done)
	p.t.Cleanup(func() { _, _ = a.try("root", "virsh net-destroy odd; virsh net-undefine odd") })
	q := tiny("trav")
	q.Firmware, q.TPM, q.Autostart, q.CPU.Count = virt.UEFI, true, true, 2
	q.Disks = append(q.Disks, virt.DiskParams{Pool: "default", Name: "trav-2.img", Size: 60 * mib, Format: "raw"})
	q.NICs = append(q.NICs, virt.NICParams{Network: "odd"})
	q.Screen = virt.ScreenParams{Type: virt.VNC, Listen: "0.0.0.0", Password: "Vnc-8153"}
	a.make(q)
	p.t.Cleanup(func() { b.wipe("trav"); b.wipe("moved") })
	a.fill("trav", "precious")
	a.guest("trav", "umount /mnt; printf raw-data | dd of=/dev/vdb bs=1 seek=40000000 2>/dev/null; sync")

	// A machine that runs is not moved.
	x := a.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Virtualization"))
	x.answer("[sudo] password for alice: ", password)
	x.pick("Machines")
	x.pick("trav")
	x.pick("Move to another computer")
	x.expect("Shut the machine down first")
	x.stop()
	a.acts("trav", virt.PowerOff, operation.Done)
	if older {
		// The older program for TPMs there cannot read what the newer one wrote.
		x = p.sendDialog("trav", true)
		x.answer("Name there [trav]: ", "")
		for _, s := range []string{"Pool there (", "Instead of default (", "Instead of odd ("} {
			x.answer(s, "default")
		}
		x.page("is older than the one here")
		x.page("Nothing was sent")
		x.stop()
		a.want(virt.EditID, virt.EditParams{UUID: a.dom("trav").UUID, TPM: ptr(false)}, operation.Done)
	}
	here := a.virsh("dumpxml trav --inactive --security-info")
	old := a.dom("trav")

	// The other side fails at the very end, and nothing stays there.
	before := b.sh("root", left)
	x = p.sendDialog("trav", !older)
	x.answer("Name there [trav]: ", "moved")
	x.answer("Pool there (", "default")
	x.answer("Instead of default (", "default")
	x.expect("there is no network odd there")
	x.answer("Instead of odd (", "default")
	x.agree("never start both", "the network odd becomes default", "the password of the screen is not sent", "tiny.iso stays here")
	x.expect("Sending the disk vda")
	// Libvirt there takes the machine, but the answer is lost.
	mend := b.breaks(`*" define "*`, `/usr/bin/virsh.real "$@"; echo no such luck >&2; `)
	x.page("Not moved")
	x.page("The machine here is unchanged.")
	x.stop()
	mend()
	if after := b.sh("root", left); after != before {
		p.t.Errorf("left there:\n%s\nbefore:\n%s", after, before)
	}

	// This time it works.
	x = p.sendDialog("trav", false)
	x.answer("Name there [trav]: ", "moved")
	x.answer("Pool there (", "default")
	x.answer("Instead of default (", "default")
	x.answer("Instead of odd (", "default")
	x.agree("Delete it yourself")
	x.page("All checksums are right")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.page("so that the two never run at once")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.agree()
	x.page("Press Enter to go back: ")
	x.stop()
	if now := a.virsh("dumpxml trav --inactive --security-info"); now != here {
		p.t.Error("the machine here changed")
	}
	if a.dom("trav").Autostart {
		p.t.Error("the machine here still starts with the computer")
	}
	d := b.dom("moved")
	if d.UUID != old.UUID || d.Active() || d.Autostart || d.Next.NICs[0].MAC != old.Next.NICs[0].MAC || d.Next.NICs[1].Source != "default" || len(d.Next.Displays) != 1 || !d.Next.Displays[0].Local() || d.Next.Displays[0].Password {
		p.t.Errorf("%+v", d)
	}
	p.t.Logf("mainboard %s here, %s there", old.Next.Model, d.Next.Model)
	tpm := "cd /var/lib/libvirt/swtpm/" + old.UUID + " && find . -type f -name '*permall*' | xargs sha256sum"
	inside := "raw-data\nuefi"
	if !older {
		if x, y := a.sh("root", tpm), b.sh("root", tpm); x != y || x == "" {
			p.t.Errorf("TPM: %q %q", x, y)
		}
		inside += "\ntpm0"
	}
	// The guest has its kernel on the CD.
	b.want(virt.DiskID, virt.DiskChange{UUID: d.UUID, Action: virt.Insert, Target: "sda", Path: "/srv/tiny.iso"}, operation.Done)
	b.acts("moved", virt.Start, operation.Done)
	b.holds("moved", "precious")
	b.guestGives("moved", "dd if=/dev/vdb bs=1 skip=40000000 count=8 2>/dev/null; echo; [ -d /sys/firmware/efi ] && echo uefi; ls /sys/class/tpm 2>/dev/null", inside)
	b.gives("grep -rlsa 'Vnc-815[3]' /etc /var /run /tmp /root /home --exclude-dir=images || true", "")

	// It is there now, so it cannot come a second time.
	x = p.sendDialog("trav", false)
	x.answer("Name there [trav]: ", "moved")
	x.answer("Pool there (", "")
	x.answer("Instead of default (", "")
	x.answer("Instead of odd (", "")
	x.page("it already has a machine moved")
	x.page("the same UUID")
	x.page("Nothing was sent")
	x.stop()
	for _, m := range []*machine{a, b} {
		if out := m.sh("root", "grep -rlsa 'dast-vm-tes[t]' /home/alice/.local /home/alice/.config /var/log/dast /var/lib/dast || true"); out != "" {
			p.t.Errorf("the password for sudo is in %s", out)
		}
	}
	a.wipe("trav")
	b.wipe("moved")
}

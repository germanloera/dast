//go:build vmtest && virt

package vm

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/virt"
)

func virtCreate(m *machine) {
	// The plain way
	p := tiny("plain")
	p.Autostart = true
	s, _ := m.planText(virt.CreateID, p)
	m.contains(s, "plain.qcow2", "in the network default", "BIOS")
	m.make(p)
	x := m.virsh("dumpxml plain")
	m.contains(x, "<domain type='kvm'", "machine='pc-q35", "<vcpu placement='static'>1</vcpu>", "<memory unit='KiB'>327680</memory>", "type='qcow2' discard='unmap'", "bus='virtio'", "<interface type='network'>", "<serial type='pty'>", "org.qemu.guest_agent.0", "mode='host-passthrough'")
	if strings.Contains(x, "<graphics") {
		m.t.Error("there is a screen")
	}
	m.gives("virsh -q -c qemu:///system list --autostart --name | xargs", "plain")
	m.guestGives("plain", "cat /sys/block/vda/size; [ -d /sys/firmware/efi ] || echo bios; grep -c ^processor /proc/cpuinfo", "2097152\nbios\n1")
	// It gets an address, and reaches this computer and what is behind it.
	m.guest("plain", "udhcpc -q -n -t 10 -i eth0 -s /etc/dhcp >/dev/null 2>&1; ping -c 1 -W 3 192.168.122.1 >/dev/null; ping -c 1 -W 5 10.0.2.2 >/dev/null")
	if d := m.dom("plain"); len(d.Current().NICs) != 1 || len(d.Current().NICs[0].Addresses) != 1 {
		m.t.Errorf("no address: %+v", d.Current().NICs)
	}
	var d virt.Details
	m.asks(virt.DetailsID, virt.IDParams{UUID: m.dom("plain").UUID}, &d)
	if d.Machine.Use == nil || d.Machine.Use.Resident < 50*mib || d.Machine.Current().Disks[0].Size != gib {
		m.t.Errorf("details %+v", d)
	}
	m.wipe("plain")

	// Everything else at once
	osID := "http://debian.org/debian/13"
	if strings.Contains(m.sh("root", "cat /etc/os-release"), "ubuntu") {
		osID = "http://ubuntu.com/ubuntu/24.04"
	}
	m.sh("root", "echo 220 > /proc/sys/vm/nr_hugepages; qemu-img create -q -f raw /var/lib/libvirt/images/own.img 20M; chmod 600 /var/lib/libvirt/images/own.img")
	p = tiny("full")
	p.System, p.CPU = osID, virt.CPUParams{Count: 2, Max: 4, Sockets: 1, Cores: 2, Threads: 2, Pin: "0-3", Model: virt.Similar}
	p.Memory = virt.MemoryParams{Size: 320 * mib, Max: 400 * mib, Balloon: true, Huge: true}
	p.Disks = append(p.Disks, virt.DiskParams{Pool: "default", Name: "full.raw", Size: 100 * mib, Format: "raw"}, virt.DiskParams{Pool: "lvm", Name: "full", Size: 64 * mib},
		virt.DiskParams{Path: dir + "own.img"}, virt.DiskParams{Pool: "default", Name: "full-sata.qcow2", Size: 200 * mib, Format: "qcow2", Plain: true})
	p.Firmware, p.TPM = virt.Secure, true
	p.Start, p.ISO = false, "" // the test's CD has no signature that Secure Boot knows
	p.NICs = []virt.NICParams{{Network: "lab", MAC: "52:54:00:aa:bb:01"}, {Bridge: "br0", Plain: true}, {Bridge: "br1", VLAN: 7}}
	p.Screen = virt.ScreenParams{Type: virt.VNC}
	p.Boot = []string{virt.BootNet, virt.BootDisk}
	m.make(p)
	x = m.virsh("dumpxml full")
	m.contains(x, osID, "current='2'>4</vcpu>", "sockets='1' dies='1'", "cores='2' threads='2'", "<vcpupin vcpu='3' cpuset='3'/>", "mode='host-model'", "<memory unit='KiB'>409600</memory>", "<currentMemory unit='KiB'>327680</currentMemory>", "<hugepages/>",
		"<smm state='on'/>", "secure='yes'", "full_VARS.qcow2", "<tpm model='tpm-crb'>", "version='2.0'", "<source bridge='br0'/>", "type='e1000e'", "<tag id='7'/>", "bus='sata'", "listen='127.0.0.1'", "/dev/vmdata/full", "own.img", "52:54:00:aa:bb:01")
	if c := m.dom("full").Next; c.Firmware != virt.Secure || c.CPUs != 2 || c.MaxCPUs != 4 || !c.Huge || c.TPM != "2.0" || len(c.Disks) != 5 || c.NICs[2].VLAN != "7" || c.Displays[0].Type != virt.VNC {
		m.t.Errorf("%+v", c)
	}
	m.acts("full", virt.Start, operation.Done)
	m.sh("root", "bridge vlan show | grep -A1 vnet | grep -w 7")
	m.gives("ss -ltnH '( sport >= :5900 and sport <= :5999 )' | awk '{print $4}'", "127.0.0.1:5900")
	m.acts("full", virt.PowerOff, operation.Done)
	m.wipe("full")
	m.sh("root", "echo 0 > /proc/sys/vm/nr_hugepages; lvremove -qy vmdata/full 2>&1; rm -f "+dir+"own.img; ls "+dir+" /var/lib/libvirt/qemu/nvram")

	// UEFI with a TPM, seen by the guest, with its fixed address
	p = tiny("efi")
	p.CPU = virt.CPUParams{Count: 2}
	p.Firmware, p.TPM = virt.UEFI, true
	p.Disks[0].Plain = true
	p.NICs = []virt.NICParams{{Network: "lab", MAC: "52:54:00:aa:bb:01"}}
	m.make(p)
	m.guestGives("efi", "[ -d /sys/firmware/efi ] && echo uefi; cat /sys/class/tpm/tpm0/tpm_version_major; cat /sys/block/sda/size; grep -c ^processor /proc/cpuinfo; grep 'cpu cores' /proc/cpuinfo | sort -u | awk '{print $4}'", "uefi\n2\n2097152\n2\n2")
	m.guestGives("efi", "udhcpc -q -n -t 10 -i eth0 -s /etc/dhcp >/dev/null 2>&1; ip -4 addr show eth0 | awk '/inet/{print $2}'", "192.168.150.50/24")
	m.wipe("efi")

	virtCloud(m)
}

// virtCloud starts the test's own system as a machine, which reads its
// cloud-init data.
func virtCloud(m *machine) {
	base := "/srv/in/cloud.qcow2"
	if _, err := m.try("root", "test -e "+base); err != nil {
		f, err := os.Open(fetch(m.t, images[0]))
		if err != nil {
			m.t.Fatal(err)
		}
		defer f.Close()
		cmd := exec.Command("ssh", append(m.sshArgs("root"), "mkdir -p /srv/in; cat > "+base)...)
		cmd.Stdin = f
		if out, err := cmd.CombinedOutput(); err != nil {
			m.t.Fatalf("%v %s", err, out)
		}
	}
	m.sh("root", "[ -e /root/.ssh/id_vm ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_vm")
	hash := virt.Scramble("Wolken-5512-abc")
	p := tiny("cloud")
	// With a BIOS this image starts again and again inside nested KVM.
	p.ISO, p.Memory.Size, p.CPU.Count, p.Firmware = "", 700*mib, 2, virt.UEFI
	p.Disks = []virt.DiskParams{{Pool: "default", Name: "cloud.qcow2", Format: "qcow2", From: base, Size: 5 * gib}}
	p.Cloud = &virt.Cloud{Host: "wolke", User: "carla", Keys: []string{strings.TrimSpace(m.sh("root", "cat /root/.ssh/id_vm.pub"))}, Hash: hash}
	s, _ := m.planText(virt.CreateID, p)
	m.contains(s, "the user carla on wolke", "scrambled form")
	if strings.Contains(s, hash) || strings.Contains(s, hash[20:40]) {
		m.t.Error("the plan shows the hash")
	}
	m.make(p)
	m.gives("stat -c %a "+dir+"cloud-seed.iso", "600")
	ip := ""
	for end := time.Now().Add(4 * time.Minute); ip == "" && time.Now().Before(end); time.Sleep(3 * time.Second) {
		if l := m.dom("cloud").Current().NICs[0].Addresses; len(l) > 0 {
			ip = l[0]
		}
	}
	ssh := fmt.Sprintf("ssh -i /root/.ssh/id_vm -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 carla@%s ", ip)
	m.sh("root", "for i in $(seq 60); do "+ssh+"cloud-init status --wait >/dev/null; [ $? != 255 ] && exit 0; sleep 3; done; exit 1")
	m.gives(ssh+"'hostname; sudo -n true 2>/dev/null || echo asks; lsblk -bdno SIZE /dev/vda; df --output=size -BG / | tail -1 | xargs'", "wolke\nasks\n5368709120\n5G")
	m.gives(ssh+"\"echo Wolken-5512-abc | sudo -S -p '' id -u\"", "0")
	// The hash is only where libvirt needs it, and gone after the data are removed.
	// The system in the machine keeps it as well, in its own /etc/shadow.
	find := "grep -rlsa --exclude=cloud.qcow2 -e '[" + hash[25:26] + "]" + hash[26:60] + "' /etc /var/lib/libvirt /var/log /var/lib/dast /run /root/helper.err /home || true"
	if got := strings.TrimSpace(m.sh("root", find)); got != dir+"cloud-seed.iso" {
		m.t.Errorf("the hash is in: %s", got)
	}
	id := m.dom("cloud").UUID
	m.want(virt.SeedID, virt.IDParams{UUID: id}, operation.Done)
	m.want(virt.SeedID, virt.IDParams{UUID: id}, operation.Nothing)
	m.gives(find+"; ls "+dir, "cloud.qcow2")
	m.acts("cloud", virt.Shutdown, operation.Done)
	m.acts("cloud", virt.Start, operation.Done)
	m.sh("root", "for i in $(seq 60); do "+ssh+"true && exit 0; sleep 3; done; exit 1")
	m.frozen(id, ssh)
	m.acts("cloud", virt.PowerOff, operation.Done)
	m.wipe("cloud")
}

// left is everything that a machine could leave behind.
const left = "find /etc/libvirt/qemu /var/lib/libvirt/images /var/lib/libvirt/qemu/nvram /var/lib/libvirt/swtpm -mindepth 1 ! -path '*/networks*' 2>/dev/null | sort; lvs --noheadings -o name vmdata 2>/dev/null || true; virsh -q -c qemu:///system list --all --name; ip -br link | grep -c vnet || true"

func virtFailures(m *machine) {
	before := m.sh("root", left)
	p := tiny("broken")
	p.Firmware, p.TPM, p.Autostart = virt.UEFI, true, true
	p.Disks = append(p.Disks, virt.DiskParams{Pool: "lvm", Name: "broken", Size: 64 * mib})
	p.Cloud = &virt.Cloud{User: "carla", Hash: virt.Scramble("irrelevant")}
	same := func(what string) {
		m.t.Helper()
		if after := m.sh("root", left); after != before {
			m.t.Errorf("%s left something:\n%s\nbefore:\n%s", what, after, before)
		}
	}
	// QEMU fails at the very end, when the machine starts.
	m.sh("root", "cp -p /usr/bin/swtpm /root/swtpm; printf '#!/bin/sh\\nexit 1\\n' > /usr/bin/swtpm")
	o := m.want(virt.CreateID, p, operation.RolledBack)
	m.sh("root", "cat /root/swtpm > /usr/bin/swtpm")
	if o.Error == "" {
		m.t.Error("no reason")
	}
	same("a failed start")
	// The second disk fails after the first was made: somebody takes the space.
	p.Disks[1].Size = 2 * gib
	m.sh("root", `cp -p /usr/sbin/lvcreate /root/lvcreate 2>/dev/null; mv /usr/sbin/lvcreate /usr/sbin/lvcreate.real; printf '#!/bin/sh\nexit 5\n' > /usr/sbin/lvcreate; chmod 755 /usr/sbin/lvcreate`)
	m.want(virt.CreateID, p, operation.RolledBack)
	m.sh("root", "mv /usr/sbin/lvcreate.real /usr/sbin/lvcreate")
	same("a failed disk")

	bad := func(why string, f func(*virt.CreateParams)) {
		m.t.Helper()
		p := tiny("broken")
		f(&p)
		m.refused(virt.CreateID, p, why)
	}
	bad("letters", func(p *virt.CreateParams) { p.Name = "a b" })
	bad("must give", func(p *virt.CreateParams) { p.CPU = virt.CPUParams{Count: 3, Sockets: 1, Cores: 2, Threads: 1} })
	bad("no processor", func(p *virt.CreateParams) { p.CPU.Pin = "77" })
	bad("this computer has only", func(p *virt.CreateParams) { p.Memory.Size = 900 * gib })
	bad("large pages", func(p *virt.CreateParams) { p.Memory.Huge = true })
	bad("no network", func(p *virt.CreateParams) { p.NICs[0].Network = "nothing" })
	bad("no bridge", func(p *virt.CreateParams) { p.NICs[0] = virt.NICParams{Bridge: "eth99"} })
	bad("no storage pool", func(p *virt.CreateParams) { p.Disks[0].Pool = "nothing" })
	bad("needs a password", func(p *virt.CreateParams) { p.Screen = virt.ScreenParams{Type: virt.VNC, Listen: "0.0.0.0"} })
	bad("could log in", func(p *virt.CreateParams) { p.Cloud = &virt.Cloud{User: "carla"} })
	bad("never in plain text", func(p *virt.CreateParams) { p.Cloud = &virt.Cloud{User: "carla", Hash: "secret"} })
	bad("free in the pool", func(p *virt.CreateParams) { p.Disks[0].Format, p.Disks[0].Size = "raw", 500*gib })
	// QEMU may not enter the directory.
	m.sh("root", "mkdir -p /home/alice/iso; cp /srv/tiny.iso /home/alice/iso/; chmod 700 /home/alice /home/alice/iso; chown -R alice: /home/alice/iso")
	bad("may not enter", func(p *virt.CreateParams) { p.ISO = "/home/alice/iso/tiny.iso" })
	bad("may not enter", func(p *virt.CreateParams) { p.Disks[0] = virt.DiskParams{Path: "/home/alice/iso/tiny.iso"} })
	// A file that is swapped after the plan
	m.sh("root", "cp /srv/tiny.iso /srv/in/swap.iso")
	p = tiny("broken")
	p.ISO = "/srv/in/swap.iso"
	r, resp := m.plan(virt.CreateID, p)
	m.sh("root", "ln -sfn /srv/in/raw.img /srv/in/swap.iso")
	m.confirmed(r, resp, operation.Refused)
	same("a refusal")
}

func virtActions(m *machine) {
	m.make(tiny("act"))
	pid := "cat /run/libvirt/qemu/act.pid"
	m.guest("act", "echo hello > /tmp-mark")
	first := m.sh("root", pid)
	m.acts("act", virt.Start, operation.Nothing)
	m.acts("act", virt.Pause, operation.Done)
	m.gives("virsh -c qemu:///system domstate act", "paused")
	m.refused(virt.ActionID, virt.ActionParams{UUID: m.dom("act").UUID, Action: virt.Shutdown}, "Resume it first")
	m.acts("act", virt.Resume, operation.Done)
	m.guestGives("act", "cat /tmp-mark", "hello")
	m.acts("act", virt.Auto, operation.Done)
	m.sh("root", "test -L /etc/libvirt/qemu/autostart/act.xml")
	m.acts("act", virt.Manual, operation.Done)
	m.sh("root", "test ! -e /etc/libvirt/qemu/autostart/act.xml")

	// The memory is saved by another program; a start goes on there, and
	// forgetting it needs a typed confirmation.
	m.virsh("managedsave act")
	m.refused(virt.EditID, virt.EditParams{UUID: m.dom("act").UUID, Memory: &virt.MemoryParams{Size: 300 * mib, Balloon: true}}, "memory of the machine is saved")
	m.acts("act", virt.Start, operation.Done)
	m.guestGives("act", "cat /tmp-mark", "hello")
	if first == m.sh("root", pid) {
		m.t.Error("it did not stop")
	}
	m.virsh("managedsave act")
	s, pl := m.planText(virt.ActionID, virt.ActionParams{UUID: m.dom("act").UUID, Action: virt.Forget})
	if pl.Phrase != "act" {
		m.t.Errorf("forgetting is not destructive: %s", s)
	}
	m.acts("act", virt.Forget, operation.Done)
	m.sh("root", "test ! -e /var/lib/libvirt/qemu/save/act.save")
	m.acts("act", virt.Start, operation.Done)

	// The busybox has no daemon for the power button, so it does not react,
	// and DAST must say so.
	m.guest("act", "true")
	o := m.acts("act", virt.Shutdown, operation.PartlyDone)
	m.contains(o.Error, "still running")
	m.acts("act", virt.Restart, operation.Done)

	s, pl = m.planText(virt.ActionID, virt.ActionParams{UUID: m.dom("act").UUID, Action: virt.PowerOff})
	if pl.Phrase != "act" || !strings.Contains(s, "pulling the plug") {
		m.t.Errorf("%s", s)
	}
	m.acts("act", virt.PowerOff, operation.Done)
	m.acts("act", virt.PowerOff, operation.Nothing)

	id := m.dom("act").UUID
	m.refused(virt.RenameID, virt.RenameParams{UUID: id, Name: "a/b"}, "letters")
	m.want(virt.RenameID, virt.RenameParams{UUID: id, Name: "acted"}, operation.Done)
	m.gives("virsh -q -c qemu:///system domname "+id, "acted")
	m.acts("acted", virt.Start, operation.Done)
	m.refused(virt.RenameID, virt.RenameParams{UUID: id, Name: "again"}, "switched off")
	m.wipe("acted")

	// A missing disk is named before QEMU fails.
	p := tiny("gone")
	p.Start = false
	m.make(p)
	m.sh("root", "mv "+dir+"gone.qcow2 /srv/")
	m.refused(virt.ActionID, virt.ActionParams{UUID: m.dom("gone").UUID, Action: virt.Start}, "is missing")
	m.sh("root", "rm /srv/gone.qcow2")
}

// foreign are parts of a definition that DAST does not know.
const foreign = `virsh -c qemu:///system dumpxml chg --inactive > /root/chg.xml
python3 - <<'E'
s=open('/root/chg.xml').read()
s=s.replace("<domain type='kvm'","<domain xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0' type='kvm'")
s=s.replace("</domain>","<qemu:commandline><qemu:env name='MARK' value='a &lt; b'/></qemu:commandline></domain>")
s=s.replace("<metadata>","<metadata><x:y xmlns:x='https://example.invalid/' z='1'>keep me</x:y>") if "<metadata>" in s else s.replace("<memory ","<metadata><x:y xmlns:x='https://example.invalid/' z='1'>keep me</x:y></metadata><memory ",1)
s=s.replace("</os>","<bootmenu enable='yes' timeout='100'/><smbios mode='sysinfo'/></os><sysinfo type='smbios'><system><entry name='serial'>SN-77</entry></system></sysinfo>")
open('/root/chg.xml','w').write(s)
E
virsh -c qemu:///system define /root/chg.xml`

func (m *machine) editing(name string, p virt.EditParams, s operation.Status) operation.Outcome {
	m.t.Helper()
	p.UUID = m.dom(name).UUID
	return m.want(virt.EditID, p, s)
}

func virtChanges(m *machine) {
	p := tiny("chg")
	p.Start = false
	p.CPU = virt.CPUParams{Count: 1, Max: 3, Pin: "0-2"}
	p.Memory.Max = 480 * mib
	m.make(p)
	m.sh("root", foreign)
	keeps := func() {
		m.t.Helper()
		m.contains(m.virsh("dumpxml chg --inactive"), "keep me", "name='MARK' value='a &lt; b'", "SN-77", "timeout='100'")
	}
	keeps()
	m.acts("chg", virt.Start, operation.Done)
	m.guest("chg", "true")

	// Now and for the next start
	m.editing("chg", virt.EditParams{CPU: &virt.CPUParams{Count: 2, Max: 3, Pin: virt.Keep}, Now: true}, operation.Done)
	m.guestGives("chg", "sleep 2; for c in /sys/devices/system/cpu/cpu[1-9]; do echo 1 > $c/online; done 2>/dev/null; grep -c ^processor /proc/cpuinfo", "2")
	m.contains(m.virsh("dumpxml chg --inactive"), "current='2'>3</vcpu>", "<vcpupin vcpu='2' cpuset='2'/>")
	// The balloon changes only how much the system has.
	was := m.guest("chg", "awk '/MemTotal/{print $2}' /proc/meminfo")
	m.editing("chg", virt.EditParams{Memory: &virt.MemoryParams{Size: 400 * mib, Max: 480 * mib, Balloon: true}, Now: true}, operation.Done)
	if now := m.guest("chg", "awk '/MemTotal/{print $2}' /proc/meminfo"); now == was {
		m.t.Errorf("the memory stayed at %s kB", was)
	}
	keeps()
	// Only for the next start: the running machine and the stored one differ.
	m.editing("chg", virt.EditParams{CPU: &virt.CPUParams{Count: 3, Pin: ""}}, operation.Done)
	d := m.dom("chg")
	if d.Now.CPUs != 2 || d.Next.CPUs != 3 || !slices.Contains(d.Waiting(), "processors") {
		m.t.Errorf("now %d, next %d, waiting %v", d.Now.CPUs, d.Next.CPUs, d.Waiting())
	}
	m.refused(virt.EditID, virt.EditParams{UUID: d.UUID, CPU: &virt.CPUParams{Count: 8}, Now: true}, "at most 3 processors")
	m.refused(virt.EditID, virt.EditParams{UUID: d.UUID, Memory: &virt.MemoryParams{Size: gib, Balloon: true}, Now: true}, "at most")
	m.acts("chg", virt.PowerOff, operation.Done)
	m.editing("chg", virt.EditParams{Boot: []string{"sda", "vda"}}, operation.Done)
	m.refused(virt.EditID, virt.EditParams{UUID: d.UUID, Boot: []string{"vdz"}}, "no device")
	m.editing("chg", virt.EditParams{Memory: &virt.MemoryParams{Size: 330 * mib}}, operation.Done)
	m.acts("chg", virt.Start, operation.Done)
	m.guestGives("chg", "grep -c ^processor /proc/cpuinfo", "3")
	m.contains(m.virsh("dumpxml chg"), "<memballoon model='none'/>")
	keeps()
	m.acts("chg", virt.PowerOff, operation.Done)

	// Somebody else changes it after the plan.
	r, resp := m.plan(virt.EditID, virt.EditParams{UUID: d.UUID, CPU: &virt.CPUParams{Count: 1}})
	m.virsh("setvcpus chg 2 --config")
	m.confirmed(r, resp, operation.Refused)
	// Nothing to do, and a backup that brings the old definition back
	m.editing("chg", virt.EditParams{Boot: []string{"sda", "vda"}}, operation.Nothing)
	m.sh("root", "ls /var/lib/dast/backups/*/ >/dev/null")
}

func virtDisks(m *machine) {
	p := tiny("dsk")
	m.make(p)
	id := m.dom("dsk").UUID
	m.guest("dsk", "mke2fs /dev/vda >/dev/null 2>&1; mount /dev/vda /mnt && echo precious > /mnt/file && umount /mnt")
	act := func(p virt.DiskChange, s operation.Status) operation.Outcome {
		m.t.Helper()
		p.UUID = id
		return m.want(virt.DiskID, p, s)
	}
	// Into the running machine, and out again
	act(virt.DiskChange{Action: virt.Add, Disk: virt.DiskParams{Pool: "default", Name: "dsk-2.qcow2", Size: 100 * mib, Format: "qcow2"}, Now: true}, operation.Done)
	m.guestGives("dsk", "sleep 1; cat /sys/block/vdb/size", "204800")
	act(virt.DiskChange{Action: virt.Grow, Target: "vdb", Size: 150 * mib}, operation.Done)
	m.guestGives("dsk", "sleep 1; cat /sys/block/vdb/size", "307200")
	act(virt.DiskChange{Action: virt.Detach, Target: "vdb", Now: true}, operation.Done)
	m.guestGives("dsk", "sleep 1; ls -d /sys/block/vdb 2>/dev/null || true", "")
	m.sh("root", "test -e "+dir+"dsk-2.qcow2")
	// Only for the next start
	act(virt.DiskChange{Action: virt.Add, Disk: virt.DiskParams{Path: dir + "dsk-2.qcow2", Plain: true}}, operation.Done)
	if d := m.dom("dsk"); len(d.Now.Disks) != 2 || len(d.Next.Disks) != 3 {
		m.t.Errorf("now %+v next %+v", d.Now.Disks, d.Next.Disks)
	}
	act(virt.DiskChange{Action: virt.Detach, Target: "sdb"}, operation.Done)
	m.refused(virt.DiskID, virt.DiskChange{UUID: id, Action: virt.Grow, Target: "vda", Size: mib}, "only makes disks larger")
	m.refused(virt.DiskID, virt.DiskChange{UUID: id, Action: virt.Move, Target: "vda", Disk: virt.DiskParams{Pool: "lvm", Name: "dsk"}}, "shut the machine down")
	// The CD, now and later
	act(virt.DiskChange{Action: virt.Insert, Target: "sda", Path: "", Now: true}, operation.Done)
	m.contains(m.virsh("domblklist dsk"), "sda")
	if strings.Contains(m.virsh("domblklist dsk"), "tiny.iso") {
		m.t.Error("the CD is still there")
	}
	act(virt.DiskChange{Action: virt.Insert, Target: "sda", Path: "/srv/tiny.iso", Now: true}, operation.Done)
	m.acts("dsk", virt.PowerOff, operation.Done)

	m.t.Cleanup(func() { _, _ = m.try("root", "umount /srv/small; rm -f /srv/small.img") })
	// A move that runs out of space leaves everything as it was: the pool is
	// filled while the copy is made.
	m.sh("root", `mkdir -p /srv/small; truncate -s 200M /srv/small.img; mkfs.ext4 -q /srv/small.img; mount -o loop /srv/small.img /srv/small`)
	m.want(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "small", Type: virt.DirPool, Path: "/srv/small/machines"}, operation.Done)
	m.acts("dsk", virt.Start, operation.Done)
	m.guest("dsk", "dd if=/dev/urandom of=/dev/vda bs=1M seek=500 count=120 2>/dev/null; sync")
	m.acts("dsk", virt.PowerOff, operation.Done)
	before := m.virsh("dumpxml dsk --inactive --security-info")
	r, resp := m.plan(virt.DiskID, virt.DiskChange{UUID: id, Action: virt.Move, Target: "vda", Disk: virt.DiskParams{Pool: "small", Name: "dsk.qcow2", Format: "qcow2"}})
	m.sh("root", "mv /usr/bin/qemu-img /usr/bin/qemu-img.real; printf '#!/bin/sh\\n[ \"$1\" = convert ] && fallocate -l 100M /srv/small/filler\\nexec /usr/bin/qemu-img.real \"$@\"\\n' > /usr/bin/qemu-img; chmod 755 /usr/bin/qemu-img")
	o := m.confirmed(r, resp, operation.RolledBack)
	m.sh("root", "mv /usr/bin/qemu-img.real /usr/bin/qemu-img; rm -f /srv/small/filler")
	m.contains(o.Error, "No space left")
	m.gives("ls /srv/small/machines", "")
	if after := m.virsh("dumpxml dsk --inactive --security-info"); after != before {
		m.t.Errorf("the definition changed:\n%s", after)
	}
	// Too little space is also seen before.
	m.refused(virt.DiskID, virt.DiskChange{UUID: id, Action: virt.Move, Target: "vda", Disk: virt.DiskParams{Pool: "small", Name: "dsk.img", Format: "raw"}}, "free in the pool")

	// Into LVM and back
	act(virt.DiskChange{Action: virt.Move, Target: "vda", Disk: virt.DiskParams{Pool: "lvm", Name: "dsk"}}, operation.Done)
	m.sh("root", "test -e "+dir+"dsk.qcow2")
	m.acts("dsk", virt.Start, operation.Done)
	m.guestGives("dsk", "mount /dev/vda /mnt && cat /mnt/file && umount /mnt", "precious")
	act(virt.DiskChange{Action: virt.Grow, Target: "vda", Size: gib + 256*mib}, operation.Done)
	m.guestGives("dsk", "sleep 1; cat /sys/block/vda/size", "2621440")
	m.acts("dsk", virt.PowerOff, operation.Done)
	act(virt.DiskChange{Action: virt.Move, Target: "vda", Disk: virt.DiskParams{Pool: "default", Name: "dsk-new.qcow2", Format: "qcow2"}, Delete: true}, operation.Done)
	m.sh("root", "lvs vmdata/dsk 2>/dev/null && exit 1; true")
	act(virt.DiskChange{Action: virt.Grow, Target: "vda", Size: 2 * gib}, operation.Done)
	m.acts("dsk", virt.Start, operation.Done)
	m.guestGives("dsk", "cat /sys/block/vda/size; mount /dev/vda /mnt && cat /mnt/file", "4194304\nprecious")
	m.want(virt.PoolID, virt.PoolChange{Action: virt.Remove, UUID: m.pool("small").UUID}, operation.Done)
	m.sh("root", "umount /srv/small; rm -f /srv/small.img")
}

func virtCards(m *machine) {
	m.make(tiny("nic"))
	id := m.dom("nic").UUID
	first := m.dom("nic").Next.NICs[0].MAC
	m.guest("nic", "true")
	m.want(virt.NICID, virt.NICChange{UUID: id, Action: virt.Add, NIC: virt.NICParams{Network: "lab", MAC: "52:54:00:aa:bb:01"}, Now: true}, operation.Done)
	m.guestGives("nic", "sleep 2; ip link set eth1 up; udhcpc -q -n -t 10 -i eth1 -s /etc/dhcp >/dev/null 2>&1; ip -4 addr show eth1 | awk '/inet/{print $2}'", "192.168.150.50/24")
	m.refused(virt.NICID, virt.NICChange{UUID: id, Action: virt.Add, NIC: virt.NICParams{Network: "lab", MAC: "52:54:00:aa:bb:01"}}, "already has the address")
	// Another network for the first card, while the machine runs
	m.want(virt.NICID, virt.NICChange{UUID: id, Action: virt.Change, MAC: first, NIC: virt.NICParams{Network: "lab"}, Now: true}, operation.Done)
	// The bridge lets the card through after some seconds, and dnsmasq looks
	// first whether the address is free.
	m.guestGives("nic", "udhcpc -q -n -t 10 -i eth0 -s /etc/dhcp >/dev/null 2>&1; ip -4 addr show eth0 | grep -c 192.168.150", "1")
	m.want(virt.NICID, virt.NICChange{UUID: id, Action: virt.Detach, MAC: "52:54:00:aa:bb:01", Now: true}, operation.Done)
	m.guestGives("nic", "sleep 1; ls /sys/class/net | grep -c eth", "1")
	// A bridge only from the next start
	m.want(virt.NICID, virt.NICChange{UUID: id, Action: virt.Change, MAC: first, NIC: virt.NICParams{Bridge: "br0"}}, operation.Done)
	d := m.dom("nic")
	if d.Now.NICs[0].Source != "lab" || d.Next.NICs[0].Source != "br0" || !slices.Contains(d.Waiting(), "network cards") {
		m.t.Errorf("now %+v next %+v %v", d.Now.NICs, d.Next.NICs, d.Waiting())
	}
	// A network in use stays.
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Stop, UUID: m.net("lab").UUID}, "nic")
	m.acts("nic", virt.PowerOff, operation.Done)
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Remove, UUID: m.net("tagged").UUID}, "")
}

func virtFirmware(m *machine) {
	p := tiny("fw")
	p.Start = false
	m.make(p)
	m.editing("fw", virt.EditParams{Firmware: virt.UEFI, TPM: ptr(true)}, operation.Done)
	m.acts("fw", virt.Start, operation.Done)
	m.guestGives("fw", "[ -d /sys/firmware/efi ] && echo uefi; ls /sys/class/tpm", "uefi\ntpm0")
	m.refused(virt.EditID, virt.EditParams{UUID: m.dom("fw").UUID, Firmware: virt.BIOS}, "shut the machine down")
	m.acts("fw", virt.PowerOff, operation.Done)
	s, _ := m.planText(virt.EditID, virt.EditParams{UUID: m.dom("fw").UUID, Firmware: virt.BIOS, TPM: ptr(false)})
	m.contains(s, "usually does not start", "recovery key", "fw_VARS.qcow2")
	m.editing("fw", virt.EditParams{Firmware: virt.Secure}, operation.Done)
	if c := m.dom("fw").Next; c.Firmware != virt.Secure {
		m.t.Errorf("%+v", c)
	}
	m.editing("fw", virt.EditParams{Firmware: virt.BIOS, TPM: ptr(false)}, operation.Done)
	m.acts("fw", virt.Start, operation.Done)
	m.guestGives("fw", "[ -d /sys/firmware/efi ] || echo bios", "bios")
	m.sh("root", "rm -f /var/lib/libvirt/qemu/nvram/fw_*")
}

func ptr[T any](v T) *T { return &v }

func virtScreens(m *machine) {
	// The address that others would use
	m.sh("root", "ip addr add 10.77.0.1/24 dev br0 2>/dev/null || true")
	p := tiny("scr")
	p.Screen = virt.ScreenParams{Type: virt.VNC}
	m.make(p)
	port := m.dom("scr").Now.Displays[0].Port
	if port < 5900 {
		m.t.Fatalf("no port: %+v", m.dom("scr").Now.Displays)
	}
	probe := func(ip string) string {
		return strings.TrimSpace(m.sh("root", fmt.Sprintf("python3 -c \"import socket;s=socket.create_connection(('%s',%d),3);print(s.recv(3).decode())\" 2>/dev/null || echo closed", ip, port)))
	}
	if a, b := probe("127.0.0.1"), probe("10.77.0.1"); a != "RFB" || b != "closed" {
		m.t.Errorf("inside %q, outside %q", a, b)
	}
	// Open it for others, with a password
	const pw = "Vnc-8153"
	const pattern = "Vnc-815[3]"
	e := virt.EditParams{UUID: m.dom("scr").UUID, Screen: &virt.ScreenParams{Type: virt.VNC, Listen: "0.0.0.0"}}
	m.refused(virt.EditID, e, "needs a password")
	e.Screen.Password = "too long for vnc"
	m.refused(virt.EditID, e, "6 to 8")
	e.Screen.Password = pw
	s, _ := m.planText(virt.EditID, e)
	if strings.Contains(s, pw) {
		m.t.Error("the plan shows the password")
	}
	m.want(virt.EditID, e, operation.Done)
	if !slices.Contains(m.dom("scr").Waiting(), "screen") || probe("10.77.0.1") != "closed" {
		m.t.Error("the running machine changed")
	}
	m.acts("scr", virt.PowerOff, operation.Done)
	m.acts("scr", virt.Start, operation.Done)
	port = m.dom("scr").Now.Displays[0].Port
	if b := probe("10.77.0.1"); b != "RFB" {
		m.t.Errorf("outside %q", b)
	}
	// Only a security type with a password (2) is offered.
	m.gives(fmt.Sprintf("python3 -c \"import socket;s=socket.create_connection(('10.77.0.1',%d),3);s.recv(12);s.send(b'RFB 003.008\\\\n');print(list(s.recv(16)))\"", port), "[1, 2]")
	// Other changes keep the password, also one that fails and is undone.
	m.editing("scr", virt.EditParams{Memory: &virt.MemoryParams{Size: 340 * mib, Balloon: true}}, operation.Done)
	pass := "virsh -c qemu:///system dumpxml scr --inactive --security-info | grep -c \"passwd=['\\\"]" + pattern + "\""
	m.gives(pass, "1")
	mend := m.breaks(`*--live*`, ``)
	o := m.do(virt.DiskID, virt.DiskChange{UUID: e.UUID, Action: virt.Add, Disk: virt.DiskParams{Pool: "default", Name: "scr-2.qcow2", Size: 10 * mib, Format: "qcow2"}, Now: true})
	mend()
	if o.Status != operation.RolledBack {
		m.t.Errorf("%+v", o)
	}
	m.gives(pass, "1")
	m.gives("ls "+dir+" | grep -c scr-2 || true", "0")
	m.editing("scr", virt.EditParams{Screen: &virt.ScreenParams{Type: virt.VNC, Listen: "0.0.0.0", Keep: true}}, operation.Nothing)
	// The password is nowhere except in libvirt's own files for root.
	found := strings.Fields(m.sh("root", "grep -rlsa '"+pattern+"' /etc /var /run /tmp /root /home /dev/shm --exclude-dir=images; for f in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < $f 2>/dev/null | grep -qa '"+pattern+"' && echo $f; done; journalctl -q --no-pager | grep -q '"+pattern+"' && echo journal || true"))
	for _, f := range found {
		if !strings.HasPrefix(f, "/etc/libvirt/qemu/") && !strings.HasPrefix(f, "/run/libvirt/qemu/") {
			m.t.Errorf("the password is in %s", f)
		}
	}
	m.gives("find /etc/libvirt/qemu/scr.xml /run/libvirt/qemu/scr.xml -perm /077 2>/dev/null | wc -l", "0")
	m.editing("scr", virt.EditParams{Screen: &virt.ScreenParams{Type: virt.NoScreen}}, operation.Done)
	m.gives("virsh -c qemu:///system dumpxml scr --inactive --security-info | grep -c graphics || true", "0")
	if _, r := m.plan(virt.EditID, virt.EditParams{UUID: e.UUID, Screen: &virt.ScreenParams{Type: virt.SPICE}}); r.Error != "" {
		m.t.Logf("SPICE: %s", r.Error)
	} else {
		m.editing("scr", virt.EditParams{Screen: &virt.ScreenParams{Type: virt.SPICE}}, operation.Done)
		m.acts("scr", virt.PowerOff, operation.Done)
		m.acts("scr", virt.Start, operation.Done)
		if d := m.dom("scr").Now.Displays; len(d) != 1 || d[0].Type != virt.SPICE || !d[0].Local() {
			m.t.Errorf("%+v", d)
		}
	}
}

func virtSnapshots(m *machine) {
	for _, fw := range []string{virt.BIOS, virt.UEFI} {
		name := "snap" + fw
		p := tiny(name)
		p.Firmware = fw
		m.make(p)
		id := m.dom(name).UUID
		snap := func(action, s, note string, st operation.Status) operation.Outcome {
			m.t.Helper()
			return m.want(virt.SnapshotID, virt.SnapshotParams{UUID: id, Action: action, Name: s, Note: note}, st)
		}
		m.guest(name, "mke2fs /dev/vda >/dev/null 2>&1; mount /dev/vda /mnt && echo one > /mnt/file && sync && echo memory > /ram")
		snap(virt.Create, "running", "before <the> change", operation.Done)
		m.guest(name, "echo two > /mnt/file; sync; rm /ram")
		m.refused(virt.SnapshotID, virt.SnapshotParams{UUID: id, Action: virt.Create, Name: "running"}, "already a snapshot")
		m.refused(virt.SnapshotID, virt.SnapshotParams{UUID: id, Action: virt.Create, Name: "a b"}, "letters")
		var d virt.Details
		m.asks(virt.DetailsID, virt.IDParams{UUID: id}, &d)
		if len(d.Snapshots) != 1 || !d.Snapshots[0].Memory || d.Snapshots[0].Note != "before <the> change" {
			m.t.Errorf("%+v", d.Snapshots)
		}
		snap(virt.Revert, "running", "", operation.Done)
		m.guestGives(name, "cat /ram /mnt/file", "memory\none")
		m.guest(name, "umount /mnt")
		m.acts(name, virt.PowerOff, operation.Done)
		snap(virt.Create, "off", "", operation.Done)
		m.acts(name, virt.Start, operation.Done)
		m.guest(name, "mount /dev/vda /mnt; echo three > /mnt/file; umount /mnt")
		m.refused(virt.RenameID, virt.RenameParams{UUID: id, Name: "other"}, "")
		m.refused(virt.DiskID, virt.DiskChange{UUID: id, Action: virt.Grow, Target: "vda", Size: 2 * gib}, "snapshots")
		snap(virt.Revert, "off", "", operation.Done)
		m.gives("virsh -c qemu:///system domstate "+name, "shut off")
		m.acts(name, virt.Start, operation.Done)
		m.guestGives(name, "mount /dev/vda /mnt; cat /mnt/file; umount /mnt", "one")
		snap(virt.Remove, "running", "", operation.Done)
		snap(virt.Remove, "off", "", operation.Done)
		m.guestGives(name, "mount /dev/vda /mnt; cat /mnt/file", "one")
		m.gives("qemu-img snapshot -U -l "+dir+name+".qcow2 | wc -l", "0")

		// One of another program is shown and left alone.
		if fw == virt.BIOS {
			m.virsh("snapshot-create-as " + name + " theirs --disk-only --diskspec vda,snapshot=external --diskspec sda,snapshot=no")
			m.refused(virt.SnapshotID, virt.SnapshotParams{UUID: id, Action: virt.Revert, Name: "theirs"}, "another program")
			m.refused(virt.SnapshotID, virt.SnapshotParams{UUID: id, Action: virt.Create, Name: "mine"}, "another program")
			m.acts(name, virt.PowerOff, operation.Done)
			m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: []string{m.dom(name).Next.Disks[0].Path}}, "another program")
		}
		m.wipe(name)
	}
}

func virtDeletion(m *machine) {
	p := tiny("del")
	p.Start, p.Firmware, p.TPM = false, virt.UEFI, true
	p.Cloud = &virt.Cloud{User: "carla", Hash: virt.Scramble("irrelevant")}
	p.Disks = append(p.Disks, virt.DiskParams{Pool: "default", Name: "del-2.qcow2", Size: 50 * mib, Format: "qcow2"})
	m.make(p)
	m.acts("del", virt.Start, operation.Done)
	id := m.dom("del").UUID
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id}, "Switch it off first")
	m.acts("del", virt.PowerOff, operation.Done)

	// Others need the disks: another machine, also by a second name of the
	// same file, and one of a single user that is based on it.
	q := tiny("other")
	q.Start = false
	m.make(q)
	m.sh("root", "ln "+dir+"del-2.qcow2 "+dir+"other-link.qcow2")
	share := func(path string) {
		m.sh("root", "virsh -c qemu:///system dumpxml other --inactive | sed 's#"+dir+"other[^\"'\"'\"']*qcow2#"+path+"#' > /root/o.xml; virsh -c qemu:///system define /root/o.xml")
	}
	share(dir + "other-link.qcow2")
	both := []string{dir + "del.qcow2", dir + "del-2.qcow2"}
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: both}, "used by other")
	m.sh("root", "qemu-img create -q -f qcow2 -F qcow2 -b "+dir+"del-2.qcow2 "+dir+"other-over.qcow2; rm "+dir+"other-link.qcow2")
	share(dir + "other-over.qcow2")
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: both}, "used by other")
	m.sh("root", "install -d -o alice -g alice /home/alice/.config /home/alice/.config/libvirt /home/alice/.config/libvirt/qemu; mv "+dir+"other-over.qcow2 /home/alice/over.qcow2; sed 's#"+dir+"other-over.qcow2#/home/alice/over.qcow2#' /root/o.xml > /home/alice/.config/libvirt/qemu/hers.xml")
	share(dir + "other.qcow2")
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: both}, "of the user alice")
	m.sh("root", "echo broken > /home/alice/.config/libvirt/qemu/hers.xml")
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: both}, "cannot tell")
	m.sh("root", "rm -rf /home/alice/.config/libvirt /home/alice/over.qcow2")
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: []string{"/srv/tiny.iso"}}, "not a disk of this machine")

	// Another program has the disk and the data for the first start open.
	m.sh("root", "systemd-run -q --unit hold tail -f "+dir+"del.qcow2 "+dir+"del-seed.iso; sleep 1")
	m.refused(virt.DeleteID, virt.DeleteParams{UUID: id, Disks: both}, "open in tail")
	if s, _ := m.planText(virt.DeleteID, virt.DeleteParams{UUID: id}); !strings.Contains(s, "del-seed.iso is open in tail") {
		m.t.Errorf("the open seed is not named:\n%s", s)
	}
	m.sh("root", "systemctl stop hold")

	// Without the disks first, then all of it
	s, pl := m.planText(virt.DeleteID, virt.DeleteParams{UUID: id})
	m.contains(s, "del.qcow2", "stays", "del-seed.iso", "del_VARS.qcow2", "TPM")
	if pl.Phrase != "del" {
		m.t.Errorf("phrase %q", pl.Phrase)
	}
	m.want(virt.DeleteID, virt.DeleteParams{UUID: id}, operation.Done)
	m.gives("ls "+dir+" | xargs; ls /var/lib/libvirt/qemu/nvram /var/lib/libvirt/swtpm | grep -c del || true", "del-2.qcow2 del.qcow2 other.qcow2\n0")
	m.sh("root", "test ! -e /var/lib/libvirt/swtpm/"+id)
	m.wipe("other")
	m.sh("root", "rm -f "+dir+"*")
	p.Start = false
	m.make(p)
	m.want(virt.DeleteID, virt.DeleteParams{UUID: m.dom("del").UUID, Disks: both}, operation.Done)
	m.gives("ls "+dir, "")
}

// frozen backs up a machine with a guest agent. Whatever happens, its
// filesystems have to go on afterwards.
func (m *machine) frozen(id, ssh string) {
	m.t.Helper()
	m.sh("root", ssh+"\"echo Wolken-5512-abc | sudo -S -p '' sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq -y install qemu-guest-agent && systemctl start qemu-guest-agent'\" >/dev/null 2>&1")
	state := "virsh -c qemu:///system qemu-agent-command cloud '{\"execute\":\"guest-fsfreeze-status\"}' | grep -o 'thawed\\|frozen'"
	write := "timeout 20 " + ssh + "'echo goes-on > file && sync && cat file'"
	m.gives("for i in $(seq 20); do "+state+" && exit 0; sleep 1; done", "thawed")
	var s virt.Saved
	m.asks(virt.BackupID, virt.BackupParams{UUID: id}, &s)
	if !s.Live || !s.Frozen {
		m.t.Errorf("the agent was not used: %+v", s)
	}
	m.gives(state+"; "+write, "thawed\ngoes-on")
	// The freeze works, but its answer is lost; then the first thaw fails.
	for what, before := range map[string]string{"*domfsfreeze*": `/usr/bin/virsh.real "$@" >/dev/null; `, "*domfsthaw*": "[ -e /run/once ] && exec /usr/bin/virsh.real \"$@\"; touch /run/once; "} {
		m.sh("root", "rm -f /run/once")
		mend := m.breaks(what, before)
		m.want(virt.BackupID, virt.BackupParams{UUID: id}, operation.Done)
		mend()
		m.gives(state+"; "+write, "thawed\ngoes-on")
	}
	m.sh("root", "rm -rf "+virt.BackupDir)
}

//go:build vmtest && virt

package vm

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/virt"
)

// The machines in the machine start from a CD with the kernel of the
// distribution and a busybox that answers on the serial console. Only the test
// of cloud-init uses a real image.

type virtStep struct {
	name string
	run  func(*machine)
}

var virtSteps = []virtStep{
	{"installation", virtInstall}, {"guest", virtGuest}, {"networks", virtNetworks}, {"pools", virtPools},
	{"creation", virtCreate}, {"failed creation", virtFailures}, {"actions", virtActions}, {"changes", virtChanges}, {"disks", virtDisks},
	{"network cards", virtCards}, {"firmware", virtFirmware}, {"screens and passwords", virtScreens}, {"snapshots", virtSnapshots}, {"deletion", virtDeletion},
	{"copies", virtCopies}, {"backups", virtBackups}, {"download", virtDownload}, {"person", virtUser}, {"with Docker", virtDocker}, {"restart", virtReboot},
}

func TestVirt(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	// One after the other: each needs several GB of memory.
	for _, img := range images[:2] {
		t.Run(img.name, func(t *testing.T) {
			m := boot(t, img, append(spareDisks(t), "-m", "3072", "-smp", "4")...)
			m.copy(bin, "/usr/local/bin/dast", "755")
			m.virtSteps(virtSteps)
		})
	}
}

// spareDisks are arguments for two more disks, at places that move no others.
func spareDisks(t *testing.T) (args []string) {
	for i, d := range []struct{ name, size string }{{"group", "3G"}, {"files", "400M"}} {
		p := filepath.Join(t.TempDir(), d.name)
		run(t, "qemu-img", "create", "-q", "-f", "qcow2", p, d.size)
		args = append(args, "-drive", "file="+p+",if=none,id="+d.name, "-device", fmt.Sprintf("virtio-blk-pci,drive=%s,serial=%s,addr=0x1%c", d.name, d.name, 'a'+i))
	}
	return
}

func (m *machine) virtSteps(l []virtStep) {
	for _, s := range l {
		m.t.Run(s.name, func(t *testing.T) {
			c := *m
			c.t = t
			s.run(&c)
		})
	}
}

const (
	gib = int64(1) << 30
	mib = int64(1) << 20
	dir = "/var/lib/libvirt/images/"
)

func (m *machine) asks(id string, params, to any) {
	m.t.Helper()
	reflect.ValueOf(to).Elem().SetZero()
	if err := json.Unmarshal(m.want(id, params, operation.Done).Data, to); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) virt() (v virt.View) {
	m.t.Helper()
	m.asks(virt.ViewID, virt.ViewParams{Ask: true}, &v)
	if !v.Asked {
		m.t.Fatalf("libvirt did not answer: %s", v.Trouble)
	}
	return
}

func (m *machine) dom(name string) virt.Machine {
	m.t.Helper()
	v := m.virt()
	i := slices.IndexFunc(v.Machines, func(x virt.Machine) bool { return x.Name == name })
	if i < 0 {
		m.t.Fatalf("no machine %s", name)
	}
	return v.Machines[i]
}

func (m *machine) net(name string) virt.Network {
	m.t.Helper()
	v := m.virt()
	i := slices.IndexFunc(v.Networks, func(x virt.Network) bool { return x.Name == name })
	if i < 0 {
		m.t.Fatalf("no network %s", name)
	}
	return v.Networks[i]
}

func (m *machine) pool(name string) virt.Pool {
	m.t.Helper()
	v := m.virt()
	i := slices.IndexFunc(v.Pools, func(x virt.Pool) bool { return x.Name == name })
	if i < 0 {
		m.t.Fatalf("no pool %s", name)
	}
	return v.Pools[i]
}

func (m *machine) acts(name, action string, s operation.Status) operation.Outcome {
	m.t.Helper()
	return m.want(virt.ActionID, virt.ActionParams{UUID: m.dom(name).UUID, Action: action}, s)
}

// confirmed carries out a plan that was made earlier.
func (m *machine) confirmed(r permissions.Request, resp permissions.Response, s operation.Status) operation.Outcome {
	m.t.Helper()
	if resp.Plan == nil {
		m.t.Fatalf("no plan: %s", resp.Error)
	}
	r.Action = permissions.ActionExecute
	r.Confirm = operation.Confirmation{Digest: resp.Plan.Digest(), Typed: resp.Plan.Phrase}
	resp = m.call(r)
	if resp.Outcome == nil || resp.Outcome.Status != s {
		m.t.Fatalf("%s: %+v %s, want %s", r.Operation, resp.Outcome, resp.Error, s)
	}
	return *resp.Outcome
}

// guest runs a command in a machine, over its serial console.
func (m *machine) guest(name, command string) string {
	m.t.Helper()
	out, err := m.try("root", fmt.Sprintf("python3 /root/guest.py %s '%s'", name, strings.ReplaceAll(command, "'", `'\''`)))
	if err != nil {
		why, _ := m.try("root", fmt.Sprintf("virsh -c qemu:///system domstate %[1]s --reason; date; tail -n 30 /var/log/libvirt/qemu/%[1]s.log; journalctl --no-pager -n 60 | cut -c1-220", name))
		m.t.Fatalf("in %s: %s\n%v\n%s\n%s", name, command, err, out, why)
	}
	return strings.TrimSpace(out)
}

func (m *machine) guestGives(name, command, want string) {
	m.t.Helper()
	if got := m.guest(name, command); got != want {
		m.t.Errorf("in %s: %s\ngives %q, want %q", name, command, got, want)
	}
}

// tiny is a machine that starts from the test's CD.
func tiny(name string) virt.CreateParams {
	return virt.CreateParams{Name: name, CPU: virt.CPUParams{Count: 1}, Memory: virt.MemoryParams{Size: 320 * mib, Balloon: true}, Firmware: virt.BIOS, Serial: true,
		Disks: []virt.DiskParams{{Pool: "default", Name: name + ".qcow2", Size: gib, Format: "qcow2"}}, ISO: "/srv/tiny.iso",
		NICs: []virt.NICParams{{Network: "default"}}, Screen: virt.ScreenParams{Type: virt.NoScreen}, Start: true}
}

func (m *machine) make(p virt.CreateParams) {
	m.t.Helper()
	m.want(virt.CreateID, p, operation.Done)
	m.t.Cleanup(func() { m.wipe(p.Name) })
}

// wipe removes a machine without DAST, so that one test does not disturb the
// next.
func (m *machine) wipe(name string) {
	_, _ = m.try("root", fmt.Sprintf(`export LIBVIRT_DEFAULT_URI=qemu:///system; virsh destroy %[1]s; virsh undefine %[1]s --nvram --tpm --managed-save --snapshots-metadata --checkpoints-metadata; rm -f /var/lib/libvirt/images/%[1]s[.-]*`, name))
}

// breaks lets virsh fail where its arguments match, until the returned function
// is called or the test ends.
func (m *machine) breaks(pattern, before string) func() {
	m.t.Helper()
	m.sh("root", "mv /usr/bin/virsh /usr/bin/virsh.real; printf '%s\\n' '#!/bin/sh' 'case \"$*\" in "+pattern+") "+before+"exit 1;; esac' 'exec /usr/bin/virsh.real \"$@\"' > /usr/bin/virsh; chmod 755 /usr/bin/virsh")
	mend := func() { _, _ = m.try("root", "[ ! -e /usr/bin/virsh.real ] || mv /usr/bin/virsh.real /usr/bin/virsh") }
	m.t.Cleanup(mend)
	return mend
}

// virsh asks libvirt without DAST.
func (m *machine) virsh(args string) string {
	m.t.Helper()
	return strings.TrimSpace(m.sh("root", "virsh -q -c qemu:///system "+args))
}

const guestPy = `import os,sys,re,time,select,subprocess,termios,tty
name,cmd=sys.argv[1],sys.argv[2]
dev=subprocess.run(['virsh','-c','qemu:///system','ttyconsole',name],capture_output=True,text=True).stdout.strip()
if not dev: sys.exit('no console: '+name)
fd=os.open(dev,os.O_RDWR|os.O_NOCTTY)
tty.setraw(fd)
buf=b''
def read(until,limit):
    global buf
    end=time.time()+limit; last=0
    while time.time()<end:
        m=re.search(until,buf,re.S)
        if m: buf=buf[m.end():]; return m
        if until==rb'~ # ' and time.time()-last>3: os.write(fd,b'\n'); last=time.time()
        if select.select([fd],[],[],0.5)[0]: buf+=os.read(fd,65536)
    sys.exit('no answer (%r): %r'%(until,buf[-800:]))
read(rb'~ # ',90)
os.write(fd,("echo BEG''IN; "+cmd+"; echo E''ND$?\n").encode())
m=read(rb'BEGIN\r?\n(.*?)END(\d+)',60)
out=re.sub(rb'\x1b\[[0-9;?]*[A-Za-z]',b'',m.group(1)).decode(errors='replace').replace('\r','')
sys.stdout.write(out)
sys.exit(int(m.group(2)))
`

const makeGuest = `exec 2>&1
export DEBIAN_FRONTEND=noninteractive
[ -e /srv/tiny.iso ] && exit 0
apt-get -qq -y -o DPkg::Lock::Timeout=120 --no-install-recommends install busybox-static grub-pc-bin grub-efi-amd64-bin grub-common xorriso mtools cpio zstd e2fsprogs >/dev/null
K=$(uname -r); B=/boot/vmlinuz-$K; M=/lib/modules/$K
case $K in *cloud*) # that one has no driver for CDs
  V=${K%-cloud-amd64}-amd64
  mkdir -p /root/kernel; cd /root/kernel; apt-get -qq download linux-image-$V || { V=$(apt-cache depends linux-image-amd64 | awk '/Depends: linux-image/{print $2}' | sed s/linux-image-//); apt-get -qq download linux-image-$V; }
  dpkg -x linux-image-*.deb . ; B=/root/kernel/boot/vmlinuz-$V; M=$(echo /root/kernel/usr/lib/modules/$V /root/kernel/lib/modules/$V | tr ' ' '\n' | while read d; do [ -d $d ] && echo $d; done | head -1) ;;
esac
T=/root/tiny; rm -rf $T /root/iso; mkdir -p $T/bin $T/proc $T/sys $T/dev $T/mnt $T/mod $T/etc /root/iso/boot/grub
cp $(command -v busybox) $T/bin/busybox; ln -s busybox $T/bin/sh
for m in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk failover net_failover virtio_net virtio_balloon crc32c_generic libcrc32c crc16 mbcache jbd2 ext4 scsi_common scsi_mod libata libahci ahci sd_mod cdrom sr_mod isofs tpm tpm_crb e1000e acpiphp; do
  f=$(find $M/kernel -name "$m.ko*" | head -1); [ -n "$f" ] || continue
  case $f in *.xz) xz -dc $f ;; *.zst) zstd -qdc $f ;; *) cat $f ;; esac > $T/mod/$m.ko
  echo $m >> $T/mod/order
done
printf '%s\n' '#!/bin/sh' 'deconfig() { ip addr flush dev $interface; }' 'case $1 in bound|renew) ip addr flush dev $interface; ip addr add $ip/$mask dev $interface; [ -n "$router" ] && ip route add default via $router;; esac' > $T/etc/dhcp; chmod 755 $T/etc/dhcp
printf '%s\n' '#!/bin/sh' '/bin/busybox --install -s /bin' 'export PATH=/bin' 'mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev' \
 'while read m; do insmod /mod/$m.ko 2>/dev/null; done < /mod/order' 'dmesg -n 1' \
 'for i in /sys/class/net/e*; do [ -e $i ] && ip link set ${i##*/} up; done' \
 '(while true; do read -r x < /dev/null; [ -e /dev/input/event0 ]; sleep 5; done) &' \
 'echo; echo "GUEST READY"' 'cd /; while true; do HOME=/ setsid cttyhack sh; done' > $T/init
chmod 755 $T/init; mkdir -p $T/root
(cd $T && find . | cpio -o -H newc 2>/dev/null | gzip) > /root/iso/boot/initrd; cp $B /root/iso/boot/vmlinuz
printf 'set timeout=0\nmenuentry t {\n linux /boot/vmlinuz console=ttyS0 quiet panic=-1\n initrd /boot/initrd\n}\n' > /root/iso/boot/grub/grub.cfg
grub-mkrescue -o /srv/tiny.iso /root/iso >/dev/null; ls -l /srv/tiny.iso; rm -rf /root/kernel /root/iso $T`

func virtInstall(m *machine) {
	m.sh("root", "command -v virsh && exit 1; apt-get -qq update >/dev/null 2>&1; true")
	var v virt.View
	m.asks(virt.ViewID, virt.ViewParams{Ask: true}, &v)
	if v.Daemon.Known() || v.Asked || !v.Host.KVM || v.Host.Inside == "" || v.Host.Technology == "" {
		m.t.Errorf("before: %+v", v.Host)
	}
	p := virt.InstallParams{UEFI: true, TPM: true, Systems: true, LVM: true}
	s, _ := m.planText(virt.InstallID, p)
	m.contains(s, "libvirt-daemon-system", "almost like root", "ovmf")
	m.want(virt.InstallID, p, operation.Done)
	m.gives("virsh -c qemu:///system uri", "qemu:///system")
	m.gives("id -nG alice | tr ' ' '\\n' | grep -c '^libvirt$\\|^kvm$' || true", "0")
	v = m.virt()
	if !v.Complete() || v.Lacks() != (virt.InstallParams{}) || v.Host.Systems < 100 {
		m.t.Errorf("after: %+v lacks %+v", v.Host, v.Lacks())
	}
	m.refused(virt.InstallID, p, "already")
	for _, secure := range []bool{false, true} {
		if _, ok := v.Host.UEFI(secure); !ok {
			m.t.Errorf("no firmware, secure %v: %+v", secure, v.Host.Firmware)
		}
	}

	// Looking starts nothing; a service that was stopped is not asked.
	m.want(virt.ServiceID, virt.ServiceParams{Action: services.Stop}, operation.Done)
	m.refused(virt.ServiceID, virt.ServiceParams{Action: "explode"}, "unknown")
	m.asks(virt.ViewID, virt.ViewParams{Ask: true}, &v)
	if v.Asked || len(v.Networks) == 0 {
		m.t.Errorf("stopped: asked %v, networks %v", v.Asked, v.Networks)
	}
	m.refused(virt.FreeID, struct{}{}, "")
	m.gives("(systemctl is-active libvirtd.service libvirtd.socket || true) | sort -u", "inactive")
	m.want(virt.ServiceID, virt.ServiceParams{Action: services.Start}, operation.Done)
	m.want(virt.ServiceID, virt.ServiceParams{Action: services.Start}, operation.Nothing)
	m.want(virt.ServiceID, virt.ServiceParams{Action: services.Disable}, operation.Done)
	m.gives("(systemctl is-enabled libvirtd.service libvirtd.socket || true) | sort -u", "disabled")
	m.want(virt.ServiceID, virt.ServiceParams{Action: services.Enable}, operation.Done)
	m.want(virt.ServiceID, virt.ServiceParams{Action: services.Restart}, operation.Done)
	// With only the socket, the plain view reads files.
	m.sh("root", "systemctl stop libvirtd.service; systemctl is-active libvirtd.socket")
	m.asks(virt.ViewID, virt.ViewParams{}, &v)
	if v.Asked {
		m.t.Error("a plain look asked libvirt")
	}
	m.gives("systemctl is-active libvirtd.service || true", "inactive")
}

func virtGuest(m *machine) {
	m.sh("root", "cat > /root/guest.py <<'EOF'\n"+guestPy+"EOF\n"+"rm -f /srv/tiny.iso; chmod 755 /srv")
	m.t.Log(m.sh("root", makeGuest))
}

func (m *machine) network(action, name string, s operation.Status) {
	m.t.Helper()
	m.want(virt.NetworkID, virt.NetworkParams{Action: action, UUID: m.net(name).UUID}, s)
}

func virtNetworks(m *machine) {
	v := m.virt()
	i := slices.IndexFunc(v.Networks, func(n virt.Network) bool { return n.Name == "default" })
	if i < 0 {
		m.t.Fatalf("%+v", v.Networks)
	}
	if n := v.Networks[i]; n.Active {
		m.network(virt.Stop, "default", operation.Done)
		m.network(virt.Manual, "default", operation.Done)
	}
	// The same addresses on another link make a start dangerous.
	m.sh("root", "ip link add clash type dummy; ip addr add 192.168.122.77/25 dev clash; ip link set clash up")
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Start, UUID: v.Networks[i].UUID}, "already used by")
	m.sh("root", "ip link del clash")
	m.network(virt.Start, "default", operation.Done)
	m.network(virt.Start, "default", operation.Nothing)
	m.network(virt.Auto, "default", operation.Done)
	m.gives("virsh -q -c qemu:///system net-list --autostart --name | xargs", "default")

	var free virt.Suggestion
	m.asks(virt.FreeID, struct{}{}, &free)
	if free.Subnet != "192.168.150.0/24" {
		m.t.Errorf("suggestion %+v", free)
	}
	p := virt.NetworkParams{Action: virt.Create, Name: "lab", Kind: virt.NAT, Subnet: "192.168.150.0/24", From: "192.168.150.100", To: "192.168.150.200", Domain: "lab.test"}
	bad := p
	bad.Subnet = "192.168.122.0/23"
	m.refused(virt.NetworkID, bad, "already used by")
	bad = p
	bad.Subnet = "8.8.8.0/24"
	m.refused(virt.NetworkID, bad, "private")
	bad = p
	bad.From = "192.168.150.1"
	m.refused(virt.NetworkID, bad, "cannot be given out")
	bad = p
	bad.Name = "../lab"
	m.refused(virt.NetworkID, bad, "letters")
	bad = p
	bad.Name = "default"
	m.refused(virt.NetworkID, bad, "already a network")
	m.want(virt.NetworkID, p, operation.Done)
	m.contains(m.virsh("net-dumpxml lab"), "<forward mode='nat'>", "address='192.168.150.1'", "start='192.168.150.100' end='192.168.150.200'", "localOnly='yes'")
	m.want(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "closed", Kind: virt.Isolated, Subnet: "192.168.151.0/24", From: "192.168.151.10", To: "192.168.151.20"}, operation.Done)
	if n := m.net("closed"); n.Kind != virt.Isolated || !n.Active || !n.Autostart {
		m.t.Errorf("%+v", n)
	}

	// Entries in a running network
	lab := m.net("lab").UUID
	h := virt.HostParams{UUID: lab, MAC: "52:54:00:aa:bb:01", IP: "192.168.150.50", Name: "fixed"}
	m.want(virt.HostID, h, operation.Done)
	m.refused(virt.HostID, h, "already a fixed address")
	bh := h
	bh.MAC, bh.IP = "52:54:00:aa:bb:02", "192.168.150.1"
	m.refused(virt.HostID, bh, "belongs to the network")
	bh.IP = "10.0.0.1"
	m.refused(virt.HostID, bh, "not an address of the network")
	m.want(virt.HostID, virt.HostParams{UUID: lab, IP: "192.168.150.60", Name: "printer.lab.test"}, operation.Done)
	m.contains(m.virsh("net-dumpxml lab --inactive"), "52:54:00:aa:bb:01", "printer.lab.test")
	m.gives("python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(5);s.sendto(b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07printer\\x03lab\\x04test\\x00\\x00\\x01\\x00\\x01',('192.168.150.1',53));print('.'.join(map(str,s.recv(512)[-4:])))\"", "192.168.150.60")
	m.want(virt.HostID, virt.HostParams{UUID: lab, IP: "192.168.150.60", Name: "printer.lab.test", Remove: true}, operation.Done)

	// A bridge of this computer. Docker and libvirt bridges are not offered.
	m.sh("root", "ip link add br0 type bridge; ip link set br0 up; ip link add br1 type bridge vlan_filtering 1; ip link set br1 up")
	m.asks(virt.FreeID, struct{}{}, &free)
	if len(free.Bridges) != 2 || free.Bridges[0].Tags || !free.Bridges[1].Tags {
		m.t.Errorf("bridges %+v", free.Bridges)
	}
	m.want(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "bridged", Kind: virt.Bridged, Bridge: "br0"}, operation.Done)
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "x", Kind: virt.Bridged, Bridge: "br0", VLAN: 5}, "vlan_filtering")
	m.refused(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "x", Kind: virt.Bridged, Bridge: "virbr0"}, "no bridge")
	m.want(virt.NetworkID, virt.NetworkParams{Action: virt.Create, Name: "tagged", Kind: virt.Bridged, Bridge: "br1", VLAN: 42}, operation.Done)
	m.network(virt.Remove, "bridged", operation.Done)

	// Removing one that libvirt cannot start again would not be undone, so a
	// stopped one is removed as well.
	m.network(virt.Stop, "closed", operation.Done)
	m.network(virt.Remove, "closed", operation.Done)
	m.gives("virsh -q -c qemu:///system net-list --all --name | sort | xargs", "default lab tagged")
}

func virtPools(m *machine) {
	mk := virt.PoolChange{Action: virt.Create, Name: "default", Type: virt.DirPool, Path: "/var/lib/libvirt/images"}
	m.want(virt.PoolID, mk, operation.Done)
	for _, x := range []struct{ path, why string }{{"/etc/x", "not a place"}, {"/var/lib/libvirt/images/sub", "belongs to the storage pool"}, {"relative", "full path"}, {"/home", "directory of its own"}} {
		m.refused(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "bad", Type: virt.DirPool, Path: x.path}, x.why)
	}
	m.sh("root", "ln -sfn /etc /srv/link")
	m.refused(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "bad", Type: virt.DirPool, Path: "/srv/link/x"}, "not a place")
	m.want(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "second", Type: virt.DirPool, Path: "/srv/more/machines"}, operation.Done)
	m.gives("stat -c '%a %U' /srv/more/machines", "711 root")

	// A volume group and a filesystem on the two extra disks
	m.sh("root", `exec 2>&1; export DEBIAN_FRONTEND=noninteractive; apt-get -qq -y install lvm2 >/dev/null
vgcreate -q vmdata /dev/disk/by-id/virtio-group; mkfs.ext4 -q /dev/disk/by-id/virtio-files; udevadm settle`)
	dev := strings.TrimSpace(m.sh("root", "readlink -f /dev/disk/by-id/virtio-files"))
	m.want(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "lvm", Type: virt.LVMPool, Source: "vmdata"}, operation.Done)
	m.want(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "disk", Type: virt.FSPool, Source: dev, Path: "/srv/disk"}, operation.Done)
	m.gives("findmnt -no SOURCE /srv/disk", dev)
	m.refused(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "bad", Type: virt.FSPool, Source: dev, Path: "/srv/disk2"}, "in use")
	m.refused(virt.PoolID, virt.PoolChange{Action: virt.Create, Name: "bad", Type: virt.LVMPool, Source: "nothing"}, "no volume group")

	// Disks in them
	vol := func(p virt.VolumeParams, pool string, s operation.Status) {
		m.t.Helper()
		p.Pool = m.pool(pool).UUID
		m.want(virt.VolumeID, p, s)
	}
	vol(virt.VolumeParams{Action: virt.Create, Name: "a.qcow2", Size: gib, Format: "qcow2"}, "default", operation.Done)
	vol(virt.VolumeParams{Action: virt.Create, Name: "a.img", Size: 64 * mib, Format: "raw"}, "disk", operation.Done)
	vol(virt.VolumeParams{Action: virt.Create, Name: "a", Size: 64 * mib}, "lvm", operation.Done)
	m.gives("lvs --noheadings -o lv_size --units m vmdata/a | xargs", "64.00m")
	m.gives("stat -c %a /srv/disk/a.img", "600")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Create, Pool: m.pool("disk").UUID, Name: "big.img", Size: gib, Format: "raw"}, "free in the pool")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Create, Pool: m.pool("default").UUID, Name: "a.qcow2", Size: gib, Format: "qcow2"}, "already")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Create, Pool: m.pool("lvm").UUID, Name: "b", Size: gib, Format: "qcow2"}, "no format")
	vol(virt.VolumeParams{Action: virt.Grow, Name: "a.qcow2", Size: 2 * gib}, "default", operation.Done)
	m.gives("qemu-img info --output=json "+dir+"a.qcow2 | python3 -c 'import json,sys;print(json.load(sys.stdin)[\"virtual-size\"])'", fmt.Sprint(2*gib))
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Grow, Pool: m.pool("default").UUID, Name: "a.qcow2", Size: gib}, "only makes disks larger")

	// Copies
	m.sh("root", `mkdir -p /srv/in; head -c 5M /dev/urandom > /srv/in/raw.img; qemu-img create -q -f qcow2 -F raw -b /etc/shadow /srv/in/evil.qcow2 10M; qemu-img create -q -f qcow2 -o data_file=/etc/shadow2 /srv/in/evil2.qcow2 10M; rm -f /etc/shadow2`)
	vol(virt.VolumeParams{Action: virt.Import, Name: "copy.qcow2", From: "/srv/in/raw.img", Format: "qcow2"}, "default", operation.Done)
	m.sh("root", "qemu-img compare /srv/in/raw.img "+dir+"copy.qcow2")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Import, Pool: m.pool("default").UUID, Name: "x", From: "/srv/in/evil.qcow2", Format: "qcow2"}, "/etc/shadow")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Import, Pool: m.pool("default").UUID, Name: "x", From: "/srv/in/evil2.qcow2", Format: "qcow2"}, "")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Import, Pool: m.pool("default").UUID, Name: "x", From: "/etc/passwd", Format: "qcow2"}, "system directory")
	// A disk that is based on another keeps that one.
	m.sh("root", "cd "+dir+" && qemu-img create -q -f qcow2 -F qcow2 -b "+dir+"a.qcow2 over.qcow2 && virsh -c qemu:///system pool-refresh default")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Remove, Pool: m.pool("default").UUID, Name: "a.qcow2"}, "over.qcow2")
	vol(virt.VolumeParams{Action: virt.Remove, Name: "over.qcow2"}, "default", operation.Done)
	// Open in a program that libvirt does not know
	m.sh("root", "setsid sleep 60 < "+dir+"copy.qcow2 >/dev/null 2>&1 & sleep 1")
	m.refused(virt.VolumeID, virt.VolumeParams{Action: virt.Remove, Pool: m.pool("default").UUID, Name: "copy.qcow2"}, "is open in sleep")
	m.sh("root", "pkill -x sleep || true")
	for _, n := range []string{"a.qcow2", "copy.qcow2"} {
		vol(virt.VolumeParams{Action: virt.Remove, Name: n}, "default", operation.Done)
	}
	m.gives("ls "+dir, "")

	// Switching off and removing keeps what is in them.
	m.sh("root", "mkfs.ext4 -q /dev/vmdata/a && mount /dev/vmdata/a /mnt")
	m.refused(virt.PoolID, virt.PoolChange{Action: virt.Stop, UUID: m.pool("lvm").UUID}, "in use")
	m.sh("root", "umount /mnt")
	for _, n := range []string{"lvm", "disk", "second"} {
		m.want(virt.PoolID, virt.PoolChange{Action: virt.Stop, UUID: m.pool(n).UUID}, operation.Done)
		m.want(virt.PoolID, virt.PoolChange{Action: virt.Start, UUID: m.pool(n).UUID}, operation.Done)
		if n == "lvm" {
			continue
		}
		m.want(virt.PoolID, virt.PoolChange{Action: virt.Remove, UUID: m.pool(n).UUID}, operation.Done)
	}
	m.sh("root", "mount "+dev+" /mnt && test -f /mnt/a.img && umount /mnt; test -d /srv/more/machines")
	m.sh("root", "findmnt /srv/disk && exit 1; true")
}

//go:build vmtest && storage

package vm

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/storage"
)

// extraDisks is how many empty disks a machine gets besides its own.
const extraDisks = 4

// withDisks starts a machine with extra disks.
func withDisks(t *testing.T, img image, dir string) *machine {
	t.Helper()
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	if img.name == "debian-13" {
		img.file = "debian-13-generic-amd64.qcow2" // with all filesystems
	}
	img.graphics = true // for the monitor, which unplugs disks
	var more []string
	for i := range extraDisks {
		f := fmt.Sprintf("%s/x%d", dir, i)
		run(t, "qemu-img", "create", "-q", "-f", "qcow2", f, "2G")
		more = append(more, "-drive", fmt.Sprintf("file=%s,if=none,id=x%d", f, i), "-device", fmt.Sprintf("virtio-blk-pci,drive=x%d,id=disk%d,serial=DAST%d", i, i, i))
	}
	m := boot(t, img, more...)
	m.copy(bin, "/usr/local/bin/dast", "755")
	m.sh("root", `systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service snapd.service snapd.socket >/dev/null 2>&1 || true
apt-get -qq -o DPkg::Lock::Timeout=120 update`)
	return m
}

// TestStorageSpecial covers what other programs or accidents left behind.
func TestStorageSpecial(t *testing.T) {
	for _, img := range images[:2] {
		t.Run(img.name, func(t *testing.T) {
			m := withDisks(t, img, t.TempDir())
			m.installed("lvm2", "thin-provisioning-tools", "mdadm")
			gaps(m)
			dependents(m)
			halfMirror(m)
		})
	}
}

// gaps asks for all of the largest free place, which is not the first one.
func gaps(m *machine) {
	d := m.disk(0)
	for _, kind := range []string{"dos", "gpt"} {
		m.want(storage.TableID, storage.TableParams{Disk: d, Type: kind}, operation.Done)
		m.where(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "100M"})
		gap := m.where(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "100M"})
		m.where(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "100M"})
		m.want(storage.PartID, storage.PartParams{Action: storage.Delete, Path: gap}, operation.Done)
		p := m.where(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "all"})
		if n := m.storage().Find(p); n == nil || n.Size < 1500<<20 {
			m.t.Errorf("%s: all of the largest free place gave %+v", kind, n)
		}
	}
	m.want(storage.TableID, storage.TableParams{Disk: d, Type: "gpt"}, operation.Done)
}

// dependents has volumes that LVM would delete together with another one.
func dependents(m *machine) {
	d := m.disk(1)
	m.want(storage.GroupID, storage.GroupParams{Action: storage.Add, Name: "vault", Devices: []string{d}}, operation.Done)
	m.sh("root", `exec 2>&1
lvcreate -qqy -L 500M --thinpool pool vault; lvcreate -qqy -V 200M --thin -n thin vault/pool
lvcreate -qqy -L 100M -n plain vault; mkfs.ext4 -qF /dev/vault/thin; mkfs.ext4 -qF /dev/vault/plain
lvcreate -qqy -s -L 52M -n snap vault/plain; udevadm settle; lvs vault/thin vault/snap`)
	del := func(n string) storage.VolumeParams {
		return storage.VolumeParams{Action: storage.Delete, Group: "vault", Name: n}
	}
	m.refused(storage.VolumeID, del("pool"), "thin")
	m.refused(storage.VolumeID, del("plain"), "snap")
	m.want(storage.VolumeID, del("snap"), operation.Done)
	m.sh("root", "lvchange -an vault/plain; udevadm settle")
	m.refused(storage.VolumeID, del("plain"), "switched off")
	m.sh("root", "lvchange -ay vault/plain; udevadm settle")
	for _, n := range []string{"plain", "thin"} {
		m.want(storage.VolumeID, del(n), operation.Done)
	}
	m.refused(storage.VolumeID, del("pool"), "is a pool")
	m.sh("root", "lvremove -qqy vault/pool 2>&1; udevadm settle")
	m.want(storage.GroupID, storage.GroupParams{Action: storage.Delete, Name: "vault"}, operation.Done)
}

// halfMirror deletes a mirror of which one disk was unplugged.
func halfMirror(m *machine) {
	one := m.disk(2)
	m.want(storage.RaidID, storage.RaidParams{Action: storage.Add, Name: "half", Devices: []string{one, m.disk(3)}}, operation.Done)
	m.insync("[UU]")
	m.monitor("device_del", map[string]any{"id": "disk3"})
	time.Sleep(3 * time.Second)
	m.want(storage.RaidID, storage.RaidParams{Action: storage.Delete, Name: "half"}, operation.Done)
	if s := m.sh("root", "grep -c ^md /proc/mdstat || true; grep ^ARRAY /etc/mdadm/mdadm.conf || true; wipefs "+one); strings.TrimSpace(s) != "0" {
		m.t.Errorf("left behind: %s", s)
	}
}

// TestStorage changes the extra disks of disposable machines.
func TestStorage(t *testing.T) {
	for _, img := range images[:2] {
		t.Run(img.name, func(t *testing.T) {
			dir := t.TempDir()
			m := withDisks(t, img, dir)
			if v := m.storage(); !v.Has("mkfs.ntfs") { // Ubuntu has it from the start
				m.refused(storage.FormatID, storage.FormatParams{Path: m.disk(0), FS: "ntfs", Whole: true}, "install the package ntfs-3g")
			}
			m.installed("lvm2", "mdadm", "xfsprogs", "btrfs-progs", "dosfstools", "exfatprogs", "ntfs-3g", "smartmontools")
			usedDisks(m)
			filesystems(m)
			mounting(m)
			volumes(m)
			mirror(m)
			diskHealth(m, dir)
		})
	}
}

// installed installs packages that may be there already.
func (m *machine) installed(names ...string) {
	m.t.Helper()
	if o := m.do(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: names, Missing: true}); o.Status != operation.Done && o.Status != operation.Nothing {
		m.t.Fatalf("%v: %+v", names, o)
	}
}

func (m *machine) storage() (v storage.View) {
	m.t.Helper()
	o := m.want(storage.ViewID, struct{}{}, operation.Done)
	b, err := json.Marshal(o.Data)
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil {
		m.t.Fatal(err)
	}
	return
}

// where runs an operation that makes a device and returns its path.
func (m *machine) where(id string, params any) (p string) {
	m.t.Helper()
	b, err := json.Marshal(m.want(id, params, operation.Done).Data)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil || p == "" {
		m.t.Fatalf("%s tells no path: %s %v", id, b, err)
	}
	return
}

// disk returns the path of an extra disk. Letters change when one is missing.
func (m *machine) disk(n int) string {
	m.t.Helper()
	for _, d := range m.storage().Disks {
		if d.Serial == fmt.Sprint("DAST", n) {
			return d.Path
		}
	}
	m.t.Fatalf("disk %d is not there", n)
	return ""
}

// systemDisk returns the disk with the running system.
func (m *machine) systemDisk() *storage.Node {
	m.t.Helper()
	v := m.storage()
	for _, d := range v.Disks {
		if v.System(d) != "" {
			return d
		}
	}
	m.t.Fatal("no disk holds the system")
	return nil
}

// marks returns a sum of the beginning of a disk and what is known about it.
func (m *machine) marks(disk string) string {
	m.t.Helper()
	return m.sh("root", "wipefs "+disk+"; dd if="+disk+" bs=1M count=64 status=none | sha256sum")
}

func usedDisks(m *machine) {
	t := m.t
	sys := m.systemDisk()
	// The root filesystem writes to its own start, so only the others and the
	// table are compared.
	table := m.sh("root", "sfdisk --dump "+sys.Path+"; cat /etc/fstab")
	const why = "of the running system"
	m.refused(storage.FormatID, storage.FormatParams{Path: sys.Path, FS: "ext4", Whole: true}, why)
	m.refused(storage.TableID, storage.TableParams{Disk: sys.Path, Type: "gpt"}, why)
	m.refused(storage.PartID, storage.PartParams{Action: storage.Add, Disk: sys.Path, Size: "1M"}, why)
	m.refused(storage.GroupID, storage.GroupParams{Action: storage.Add, Name: "bad", Devices: []string{sys.Children[0].Path}}, why)
	for _, p := range sys.Children {
		m.refused(storage.FormatID, storage.FormatParams{Path: p.Path, FS: "ext4"}, why)
		m.refused(storage.PartID, storage.PartParams{Action: storage.Delete, Path: p.Path}, why)
	}
	if now := m.sh("root", "sfdisk --dump "+sys.Path+"; cat /etc/fstab"); now != table {
		t.Errorf("the disk of the system changed:\n%s", now)
	}

	// Swap space and something that another program built on a disk.
	d := m.disk(0)
	format := storage.FormatParams{Path: d, FS: "ext4", Whole: true}
	m.sh("root", "mkswap -q "+d+" && swapon "+d)
	m.refused(storage.FormatID, format, "in use as swap space")
	m.sh("root", "swapoff "+d+"; wipefs -aq "+d+"; echo 0 8192 linear "+d+" 0 | dmsetup create other; udevadm settle")
	m.refused(storage.FormatID, format, "is built on")
	m.sh("root", "dmsetup remove other; udevadm settle")

	// Somebody holds the disk without any trace in the list of devices: the
	// last look right before writing finds it.
	before := m.marks(d)
	m.sh("root", `systemd-run -q --unit holder python3 -c 'import os,time; os.open("`+d+`", os.O_RDONLY|os.O_EXCL); time.sleep(600)'; sleep 2`)
	if o := m.want(storage.FormatID, format, operation.PartlyDone); !strings.Contains(o.Error, "is in use, so nothing was written") {
		t.Errorf("a held disk: %+v", o)
	}
	m.sh("root", "systemctl stop holder")

	// The wrong name, and a disk that changed after the plan was shown.
	r, resp := m.plan(storage.FormatID, format)
	if resp.Plan == nil || resp.Plan.Phrase != strings.TrimPrefix(d, "/dev/") {
		t.Fatalf("no plan with the name of the disk: %+v", resp)
	}
	r.Action = permissions.ActionExecute
	r.Confirm = operation.Confirmation{Digest: resp.Plan.Digest(), Typed: "yes"}
	if resp := m.call(r); resp.Outcome == nil || resp.Outcome.Status != operation.Refused {
		t.Errorf("without the name of the disk: %+v", resp)
	}
	if now := m.marks(d); now != before {
		t.Errorf("something was written:\n%s\nbefore:\n%s", now, before)
	}
	r, resp = m.plan(storage.FormatID, format)
	m.sh("root", "mkfs.ext4 -qF "+d+"; udevadm settle")
	r.Action = permissions.ActionExecute
	r.Confirm = operation.Confirmation{Digest: resp.Plan.Digest(), Typed: resp.Plan.Phrase}
	if resp := m.call(r); resp.Outcome == nil || resp.Outcome.Status != operation.Refused {
		t.Errorf("after the disk changed: %+v", resp)
	}
	has(t, m.sh("root", "blkid -p "+d), `TYPE="ext4"`)
	m.sh("root", "wipefs -aq "+d+"; udevadm settle")
}

// filesystems makes each kind, mounts it and reads a file back.
func filesystems(m *machine) {
	t := m.t
	d := m.disk(0)
	m.want(storage.TableID, storage.TableParams{Disk: d, Type: "dos"}, operation.Done)
	m.want(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "100M", FS: "vfat"}, operation.Done)
	has(t, m.sh("root", "sfdisk --dump "+d), "label: dos", "type=c")
	m.want(storage.TableID, storage.TableParams{Disk: d, Type: "gpt"}, operation.Done)
	for _, f := range storage.Filesystems {
		p := m.where(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "320M", FS: f.Name, Label: "L" + f.Name})
		// The kernel decides whether it is a filesystem.
		has(t, m.sh("root", "mkdir -p /mnt/t; mount "+p+" /mnt/t && echo content of "+f.Name+" > /mnt/t/f && umount /mnt/t && mount "+p+" /mnt/t && cat /mnt/t/f; umount /mnt/t; lsblk -no LABEL "+p), "content of "+f.Name)
	}
	if n := len(m.storage().Find(d).Children); n != len(storage.Filesystems) {
		t.Errorf("%d partitions", n)
	}
	m.refused(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "500M"}, "largest free place")

	// A new filesystem that cannot be made leaves the table as it was.
	dump := m.sh("root", "sfdisk --dump "+d)
	o := m.want(storage.PartID, storage.PartParams{Action: storage.Add, Disk: d, Size: "5M", FS: "xfs"}, operation.RolledBack)
	if now := m.sh("root", "sfdisk --dump "+d); now != dump {
		t.Errorf("the table after %+v:\n%s\nbefore:\n%s", o, now, dump)
	}

	// None of this touched the other filesystems.
	l := m.storage().Find(d).Children
	intact := func() {
		t.Helper()
		for _, p := range m.storage().Find(d).Children {
			has(t, m.sh("root", "mount "+p.Path+" /mnt/t; cat /mnt/t/f; umount /mnt/t"), "content of "+strings.TrimPrefix(strings.ToLower(p.Label), "l"))
		}
	}
	intact()

	// One goes, and the one before it grows into its place.
	m.want(storage.PartID, storage.PartParams{Action: storage.Delete, Path: l[1].Path}, operation.Done) // xfs
	intact()
	m.sh("root", "mount "+l[0].Path+" /mnt/t; echo kept > /mnt/t/kept; umount /mnt/t")
	m.want(storage.GrowID, storage.GrowParams{Path: l[0].Path, Size: "all"}, operation.Done)
	has(t, m.sh("root", "mount "+l[0].Path+" /mnt/t; cat /mnt/t/kept; df -m --output=size /mnt/t | tail -1 | awk '$1 > 500 {print \"grown\"}'; umount /mnt/t"), "kept", "grown")
	has(t, m.sh("root", "ls -la /var/lib/dast/tables"), ".sfdisk", "-rw-------")
}

// mounting covers /etc/fstab and a start without one of the disks.
func mounting(m *machine) {
	t := m.t
	a := m.where(storage.FormatID, storage.FormatParams{Path: m.disk(0), FS: "ext4", Whole: true, Label: "data"})
	b := m.where(storage.FormatID, storage.FormatParams{Path: m.disk(1), FS: "exfat", Whole: true})
	fstab := m.sh("root", "cat /etc/fstab")

	// The option is wrong, which only the kernel can tell.
	m.want(storage.MountID, storage.MountParams{Action: storage.Add, Device: a, Target: "/srv/wrong", Options: "nonsense=1"}, operation.RolledBack)
	if now := m.sh("root", "cat /etc/fstab; ls /srv"); now != fstab /* and an empty /srv */ {
		t.Errorf("after the way back:\n%s", now)
	}
	m.refused(storage.MountID, storage.MountParams{Action: storage.Add, Device: a, Target: "/usr/local"}, "the running system needs")

	m.want(storage.MountID, storage.MountParams{Action: storage.Add, Device: a, Target: "/srv/my data", Owner: "alice"}, operation.Done)
	m.want(storage.MountID, storage.MountParams{Action: storage.Add, Device: b, Target: "/srv/stick", Owner: "alice"}, operation.Done)
	m.sh("alice", "echo a > '/srv/my data/f'; echo b > /srv/stick/f")
	if _, err := m.try("bob", "echo c > /srv/stick/g"); err == nil {
		t.Error("another person can write to the files of alice")
	}
	m.refused(storage.FormatID, storage.FormatParams{Path: m.disk(0), FS: "ext4", Whole: true}, "in use at /srv/my data")
	m.want(storage.MountID, storage.MountParams{Action: storage.Change, Was: "/srv/my data", Target: "/srv/data", Options: "noatime"}, operation.Done)

	// Something keeps it busy: nothing changes.
	m.sh("root", "systemd-run -q --unit busy --working-directory=/srv/data sleep 600; sleep 1; cp /etc/fstab /root/fstab")
	m.want(storage.MountID, storage.MountParams{Action: storage.Delete, Was: "/srv/data"}, operation.RolledBack)
	m.sh("root", "cmp /etc/fstab /root/fstab; findmnt /srv/data; systemctl stop busy")

	m.reboot()
	has(t, m.sh("root", "cat /srv/data/f /srv/stick/f; findmnt -no OPTIONS /srv/data"), "a\nb\n", "noatime")

	// One disk is unplugged and stays away at the next start.
	m.monitor("device_del", map[string]any{"id": "disk1"})
	time.Sleep(3 * time.Second)
	m.reboot()
	if s := m.sh("root", "cat /srv/data/f; findmnt /srv/stick || true; systemctl is-active multi-user.target; systemctl list-units --type=target --no-legend emergency.target rescue.target"); s != "a\nactive\n" {
		t.Errorf("the start without a disk: %q", s)
	}
	m.want(storage.MountID, storage.MountParams{Action: storage.Delete, Was: "/srv/stick"}, operation.Done)
	m.want(storage.MountID, storage.MountParams{Action: storage.Delete, Was: "/srv/data"}, operation.Done)
	if now := m.sh("root", "cat /etc/fstab"); now != fstab {
		t.Errorf("after all was removed:\n%s\nbefore:\n%s", now, fstab)
	}
}

func volumes(m *machine) {
	t := m.t
	a, b := m.disk(0), m.disk(2)
	m.want(storage.TableID, storage.TableParams{Disk: a, Type: "gpt"}, operation.Done)
	m.want(storage.GroupID, storage.GroupParams{Action: storage.Add, Name: "vault", Devices: []string{a}}, operation.Done)
	dev := m.where(storage.VolumeID, storage.VolumeParams{Action: storage.Add, Group: "vault", Name: "music", Size: "400M", FS: "xfs"})
	m.want(storage.MountID, storage.MountParams{Action: storage.Add, Device: dev, Target: "/srv/music"}, operation.Done)
	m.sh("root", "echo song > /srv/music/f")
	m.refused(storage.FormatID, storage.FormatParams{Path: a, FS: "ext4", Whole: true}, "belongs to the volume group vault")
	m.refused(storage.VolumeID, storage.VolumeParams{Action: storage.Delete, Group: "vault", Name: "music"}, "in use at /srv/music")
	m.refused(storage.GroupID, storage.GroupParams{Action: storage.Delete, Name: "vault"}, "still has volumes")

	// The second disk joins, and the volume grows over both while in use.
	m.want(storage.GroupID, storage.GroupParams{Action: storage.Change, Name: "vault", Devices: []string{b}}, operation.Done)
	m.want(storage.GrowID, storage.GrowParams{Path: dev, Size: "all"}, operation.Done)
	has(t, m.sh("root", "df -m --output=size /srv/music | tail -1 | awk '$1 > 3500 {print \"grown\"}'; cat /srv/music/f"), "grown", "song")
	m.reboot()
	has(t, m.sh("root", "cat /srv/music/f"), "song")

	m.want(storage.MountID, storage.MountParams{Action: storage.Delete, Was: "/srv/music"}, operation.Done)
	m.want(storage.VolumeID, storage.VolumeParams{Action: storage.Delete, Group: "vault", Name: "music"}, operation.Done)
	// ext4 grows while it is not mounted.
	dev = m.where(storage.VolumeID, storage.VolumeParams{Action: storage.Add, Group: "vault", Name: "more", Size: "200M", FS: "ext4"})
	m.want(storage.GrowID, storage.GrowParams{Path: dev, Size: "1G"}, operation.Done)
	has(t, m.sh("root", "mount "+dev+" /mnt/t; df -m --output=size /mnt/t | tail -1 | awk '$1 > 1000 {print \"grown\"}'; umount /mnt/t"), "grown")
	m.want(storage.VolumeID, storage.VolumeParams{Action: storage.Delete, Group: "vault", Name: "more"}, operation.Done)
	m.want(storage.GroupID, storage.GroupParams{Action: storage.Delete, Name: "vault"}, operation.Done)
	if s := m.sh("root", "vgs --noheadings | grep vault || true; wipefs "+a+" "+b); s != "" {
		t.Errorf("left behind: %s", s)
	}
}

// insync waits until a mirror has two complete devices.
func (m *machine) insync(want string) {
	m.t.Helper()
	for end := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		s := m.sh("root", "cat /proc/mdstat")
		if strings.Contains(s, want) && !strings.Contains(s, "recovery") && !strings.Contains(s, "resync") {
			return
		} else if time.Now().After(end) {
			m.t.Fatalf("the mirror is not %s:\n%s", want, s)
		}
	}
}

func mirror(m *machine) {
	t := m.t
	one, two := m.disk(0), m.disk(2)
	m.want(storage.RaidID, storage.RaidParams{Action: storage.Add, Name: "safe", Devices: []string{one, two}}, operation.Done)
	a, _ := m.storage().Array("safe")
	m.want(storage.FormatID, storage.FormatParams{Path: a.Dev, FS: "ext4"}, operation.Done)
	m.want(storage.MountID, storage.MountParams{Action: storage.Add, Device: a.Dev, Target: "/srv/safe"}, operation.Done)
	m.sh("root", "echo precious > /srv/safe/f; sync")
	m.insync("[UU]")
	m.refused(storage.FormatID, storage.FormatParams{Path: one, FS: "ext4", Whole: true}, "belongs to the RAID safe")
	m.refused(storage.RaidID, storage.RaidParams{Action: storage.Delete, Name: "safe"}, "in use at /srv/safe")

	// The first disk reports errors and is marked as failed.
	m.sh("root", "mdadm /dev/md/safe --fail "+one+" 2>&1")
	if x, _ := m.storage().Array("safe"); x.Missing != 1 {
		t.Errorf("a failed disk is not noticed: %+v", x)
	}
	m.want(storage.RaidID, storage.RaidParams{Action: storage.Replace, Name: "safe", Old: one, Devices: []string{m.disk(3)}}, operation.Done)
	m.insync("[UU]")
	if x, _ := m.storage().Array("safe"); len(x.Members) != 2 || x.Missing != 0 {
		t.Errorf("after the replacement: %+v", x)
	}

	// The second one disappears, and the computer starts with the copy alone.
	m.monitor("device_del", map[string]any{"id": "disk2"})
	time.Sleep(3 * time.Second)
	m.reboot()
	has(t, m.sh("root", "cat /srv/safe/f"), "precious")
	x, ok := m.storage().Array("safe")
	if !ok || x.Missing != 1 {
		t.Fatalf("after the start with one disk: %+v", x)
	}
	m.want(storage.RaidID, storage.RaidParams{Action: storage.Replace, Name: "safe", Devices: []string{m.disk(0)}}, operation.Done)
	m.insync("[UU]")
	m.reboot()
	m.insync("[UU]")
	has(t, m.sh("root", "cat /srv/safe/f; ls /dev/md"), "precious", "safe")

	m.want(storage.MountID, storage.MountParams{Action: storage.Delete, Was: "/srv/safe"}, operation.Done)
	m.want(storage.RaidID, storage.RaidParams{Action: storage.Delete, Name: "safe"}, operation.Done)
	if s := m.sh("root", "grep -c ^md /proc/mdstat || true; grep ^ARRAY /etc/mdadm/mdadm.conf || true; wipefs "+m.disk(0)+" "+m.disk(3)); strings.TrimSpace(s) != "0" {
		t.Errorf("left behind: %s", s)
	}
}

// diskHealth reads the state that QEMU makes up for an NVMe disk, and a disk
// that says nothing.
func diskHealth(m *machine, dir string) {
	t := m.t
	run(t, "qemu-img", "create", "-q", "-f", "raw", dir+"/nvme", "1G")
	m.monitor("blockdev-add", map[string]any{"driver": "file", "filename": dir + "/nvme", "node-name": "nvme"})
	m.monitor("device_add", map[string]any{"driver": "nvme", "id": "nvme0", "drive": "nvme", "serial": "NV1"})
	time.Sleep(3 * time.Second)
	for d, want := range map[string]string{"/dev/nvme0n1": storage.Good, m.disk(0): storage.Unknown} {
		if b, err := json.Marshal(m.want(storage.HealthID, storage.HealthParams{Disk: d}, operation.Done).Data); err != nil || !strings.Contains(string(b), `"verdict":"`+want+`"`) {
			t.Errorf("%s: %s %v", d, b, err)
		}
	}
	m.refused(storage.TestID, storage.TestParams{Disk: m.disk(0)}, "cannot test itself")
}

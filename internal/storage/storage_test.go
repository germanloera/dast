package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/tests/fixtures"
)

// says answers commands by their beginning and notes what ran.
type says struct {
	out map[string]string
	ran []string
}

func (s *says) Look(n string) (string, error) {
	if slices.Contains([]string{"mkfs.ntfs"}, n) {
		return "", &execx.ErrMissingTool{Name: n}
	}
	return "/usr/sbin/" + n, nil
}

func (s *says) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	s.ran = append(s.ran, line)
	for k, v := range s.out {
		if strings.HasPrefix(line, k) {
			return execx.Result{Stdout: v}, nil
		}
	}
	return execx.Result{}, fmt.Errorf("unexpected: %s", line)
}

// computer has the system on sda (with LVM), a disk with partitions sdb of
// which one is listed in fstab, an empty sdc, a RAID on sdd and sde, a
// swap disk sdf, an opened encrypted disk sdg, a Btrfs on sdh and sdi and a
// closed encrypted disk sdj.
const computer = `{"blockdevices":[
{"name":"sda","kname":"sda","path":"/dev/sda","type":"disk","size":500000000000,"model":"System","pttype":"gpt","children":[
 {"name":"sda1","kname":"sda1","path":"/dev/sda1","type":"part","size":500000000,"fstype":"vfat","uuid":"AA-BB","mountpoints":["/boot/efi"]},
 {"name":"sda2","kname":"sda2","path":"/dev/sda2","type":"part","size":400000000000,"fstype":"LVM2_member","uuid":"pv","mountpoints":[null],"children":[
  {"name":"vg-root","kname":"dm-0","path":"/dev/mapper/vg-root","type":"lvm","size":100000000000,"fstype":"ext4","uuid":"root","mountpoints":["/"]},
  {"name":"vg-old","kname":"dm-1","path":"/dev/mapper/vg-old","type":"lvm","size":100000000000,"fstype":"ext4","uuid":"old","mountpoints":[null]}]}]},
{"name":"sdb","kname":"sdb","path":"/dev/sdb","type":"disk","size":2000000000000,"model":"Data","serial":"S1","pttype":"gpt","children":[
 {"name":"sdb1","kname":"sdb1","path":"/dev/sdb1","type":"part","size":1000000000000,"fstype":"ext4","uuid":"data","label":"photos","mountpoints":[null]},
 {"name":"sdb2","kname":"sdb2","path":"/dev/sdb2","type":"part","size":1000000000000,"fstype":"xfs","uuid":"free","mountpoints":[null]}]},
{"name":"sdc","kname":"sdc","path":"/dev/sdc","type":"disk","size":4000000000000,"model":"Empty","mountpoints":[null]},
{"name":"sdd","kname":"sdd","path":"/dev/sdd","type":"disk","size":1000,"fstype":"linux_raid_member","children":[{"name":"md127","kname":"md127","path":"/dev/md127","type":"raid1","size":1000,"mountpoints":[null]}]},
{"name":"sde","kname":"sde","path":"/dev/sde","type":"disk","size":1000,"fstype":"linux_raid_member"},
{"name":"sdf","kname":"sdf","path":"/dev/sdf","type":"disk","size":1000,"fstype":"swap","uuid":"s","mountpoints":["[SWAP]"]},
{"name":"sdg","kname":"sdg","path":"/dev/sdg","type":"disk","size":1000,"fstype":"crypto_LUKS","children":[{"name":"c","kname":"dm-5","path":"/dev/mapper/c","type":"crypt","size":1000}]},
{"name":"sdh","kname":"sdh","path":"/dev/sdh","type":"disk","size":1000,"fstype":"btrfs","uuid":"b","mountpoints":["/srv/b"]},
{"name":"sdi","kname":"sdi","path":"/dev/sdi","type":"disk","size":1000,"fstype":"btrfs","uuid":"b","mountpoints":[null]},
{"name":"sdj","kname":"sdj","path":"/dev/sdj","type":"disk","size":1000,"fstype":"crypto_LUKS","mountpoints":[null]},
{"name":"sdk","kname":"sdk","path":"/dev/sdk","type":"disk","size":1000,"fstype":"zfs_member","mountpoints":[null]},
{"name":"sdl","kname":"sdl","path":"/dev/sdl","type":"disk","size":1000,"ro":true,"mountpoints":[null]},
{"name":"loop0","kname":"loop0","path":"/dev/loop0","type":"loop","size":1000,"mountpoints":["/snap/x"]}]}`

const groupsJSON = `{"report":[{"vg":[{"vg_name":"vg","vg_size":"400000000000","vg_free":"200000000000","vg_extent_size":"4194304","vg_missing_pv_count":"0"}],
"pv":[{"pv_name":"/dev/sda2","vg_name":"vg"}],
"lv":[{"lv_name":"root","vg_name":"vg","lv_path":"/dev/vg/root","lv_size":"100000000000","lv_active":"active"},{"lv_name":"old","vg_name":"vg","lv_path":"/dev/vg/old","lv_size":"100000000000","lv_active":"active"}]}]}`

func machine(t *testing.T) (*operation.Env, *says) {
	t.Helper()
	f := fsx.New(fixtures.Build(t, fixtures.Tree{
		"/etc/fstab":                         "# a comment\n/dev/mapper/vg-root / ext4 errors=remount-ro 0 1\nUUID=data /srv/my\\040photos ext4 defaults,nofail 0 2\nUUID=lost /srv/lost ext4 defaults 0 2\n",
		"/proc/self/mountinfo":               "1 0 254:0 / / rw - ext4 /dev/mapper/vg-root rw\n",
		"/sys/block/md127/md/level":          "raid1\n",
		"/sys/block/md127/md/array_state":    "clean\n",
		"/sys/block/md127/md/raid_disks":     "2\n",
		"/sys/block/md127/md/degraded":       "0\n",
		"/sys/block/md127/md/sync_action":    "idle\n",
		"/sys/block/md127/md/dev-sdd/state":  "in_sync\n",
		"/sys/block/md127/md/dev-sdd/offset": "2048\n",
		"/sys/block/md127/md/dev-sdz/state":  "in_sync\n",
		"/sys/block/md127/md/dev-sde/state":  "in_sync\n",
		"/sys/block/md127/size":              "2\n",
		"/run/":                              "",
		"/srv/":                              "",
	}))
	run := &says{out: map[string]string{"lsblk": computer, "lvm vgs": groupsJSON, "lvm pvs": groupsJSON, "lvm lvs": groupsJSON,
		"sfdisk --list-free": "   Start      End  Sectors       Size\n    2048  1050623  1048576  536870912\n 9000000 10000000  1000001  512000512\n",
		"findmnt --verify":   "Success, no errors or warnings detected\n"}}
	return &operation.Env{FS: f, Run: run, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}, run
}

func prepare(t *testing.T, env *operation.Env, id string, params any) (operation.Plan, error) {
	t.Helper()
	b, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	op, err := Registry()[id](b)
	if err != nil {
		t.Fatal(err)
	}
	return operation.Prepare(context.Background(), env, op)
}

// TestUsed is the most important one: nothing that is in use can be chosen.
func TestUsed(t *testing.T) {
	env, run := machine(t)
	for p, why := range map[string]string{
		"/dev/sda": "holds / of the running system", "/dev/sda1": "holds / of the running system", "/dev/sda2": "holds / of the running system",
		"/dev/mapper/vg-root": "holds / of the running system", "/dev/mapper/vg-old": "holds / of the running system", "/dev/dm-1": "holds / of the running system",
		"/dev/sdb": "/etc/fstab uses /dev/sdb1", "/dev/sdb1": "/etc/fstab uses /dev/sdb1", "/dev/sdd": "belongs to the RAID", "/dev/sde": "belongs to the RAID",
		"/dev/sdf": "swap", "/dev/sdg": "is built on", "/dev/sdh": "in use at /srv/b", "/dev/sdi": "is part of the filesystem at /srv/b",
		"/dev/sdk": "ZFS", "/dev/sdl": "can only be read", "/dev/sdz": "does not exist", "/dev/loop0": "does not exist",
	} {
		whole := !strings.ContainsAny(strings.TrimPrefix(p, "/dev/"), "0123456789/") // a disk
		for id, params := range map[string]any{
			FormatID: FormatParams{Path: p, FS: "ext4", Whole: whole},
			TableID:  TableParams{Disk: p, Type: "gpt"},
			PartID:   PartParams{Action: Delete, Path: p},
			GroupID:  GroupParams{Action: Add, Name: "new", Devices: []string{p}},
			RaidID:   RaidParams{Action: Add, Name: "new", Devices: []string{p, "/dev/sdc"}},
		} {
			plan, err := prepare(t, env, id, params)
			if err == nil {
				t.Errorf("%s on %s was planned: %+v", id, p, plan)
			} else if id == FormatID && !strings.Contains(err.Error(), why) {
				t.Errorf("%s: %v, want %q", p, err, why)
			}
		}
	}
	for _, c := range run.ran {
		if !strings.HasPrefix(c, "lsblk") && !strings.HasPrefix(c, "lvm vgs") && !strings.HasPrefix(c, "lvm pvs") && !strings.HasPrefix(c, "lvm lvs") {
			t.Errorf("a refused change ran %s", c)
		}
	}
}

func TestFreeToUse(t *testing.T) {
	env, _ := machine(t)
	plan, err := prepare(t, env, FormatID, FormatParams{Path: "/dev/sdb2", FS: "ext4"})
	if err != nil || plan.Phrase != "sdb2" || plan.NoUndo == "" || !strings.Contains(plan.Summary, "Data") || !strings.Contains(plan.Summary, "S1") || !strings.Contains(fmt.Sprint(plan.Changes), "xfs") {
		t.Errorf("%+v %v", plan, err)
	}
	if plan, err = prepare(t, env, FormatID, FormatParams{Path: "/dev/sdc", FS: "ext4", Whole: true}); err != nil || plan.Phrase != "sdc" {
		t.Errorf("%+v %v", plan, err)
	}
	// A closed encrypted disk is named as such.
	if plan, err = prepare(t, env, TableID, TableParams{Disk: "/dev/sdj", Type: "gpt"}); err != nil || !strings.Contains(fmt.Sprint(plan.Changes), "crypto_LUKS") {
		t.Errorf("%+v %v", plan, err)
	}
	for _, x := range []struct {
		id     string
		params any
		why    string
	}{
		{FormatID, FormatParams{Path: "/dev/sdc", FS: "ntfs", Whole: true}, "install the package ntfs-3g"},
		{FormatID, FormatParams{Path: "/dev/sdc", FS: "ext4"}, "neither a partition"},
		{FormatID, FormatParams{Path: "/dev/sdc", FS: "zfs", Whole: true}, "does not make"},
		{FormatID, FormatParams{Path: "/dev/sdc", FS: "ext4", Label: "-x", Whole: true}, "label"},
		{FormatID, FormatParams{Path: "/dev/sdc", FS: "ext4", Label: "a label that is too long", Whole: true}, "label"},
		{TableID, TableParams{Disk: "/dev/sdc", Type: "dos"}, "2 TiB"},
		{PartID, PartParams{Action: Add, Disk: "/dev/sdc", Size: "1G"}, "no partition table"},
		{PartID, PartParams{Action: Add, Disk: "/dev/sdb", Size: "1G"}, "largest free place on /dev/sdb has 512.0 MiB"},
		{PartID, PartParams{Action: Add, Disk: "/dev/sda", Size: "100M"}, "running system"},
		{GroupID, GroupParams{Action: Add, Name: "new", Devices: []string{"/dev/sdb"}}, "has partitions"},
		{GroupID, GroupParams{Action: Add, Name: "new", Devices: []string{"/dev/sdc", "/dev/sdc"}}, "twice"},
		{GroupID, GroupParams{Action: Add, Name: "--x", Devices: []string{"/dev/sdc"}}, "small letters"},
		{GroupID, GroupParams{Action: Delete, Name: "vg"}, "still has volumes"},
		{VolumeID, VolumeParams{Action: Add, Group: "vg", Name: "old", Size: "1G"}, "exists already"},
		{VolumeID, VolumeParams{Action: Add, Group: "vg", Name: "big", Size: "300G"}, "free"},
		{VolumeID, VolumeParams{Action: Delete, Group: "vg", Name: "root"}, "running system"},
		{GrowID, GrowParams{Path: "/dev/sda1"}, "enlarges ext4"},
		{GrowID, GrowParams{Path: "/dev/sdb1", Size: "10G"}, "write all"},
		{RaidID, RaidParams{Action: Replace, Name: "md127", Old: "/dev/sdc", Devices: []string{"/dev/sdc"}}, "is not part of"},
		{RaidID, RaidParams{Action: Replace, Name: "md127", Devices: []string{"/dev/sdc"}}, "has all its devices"},
		{RaidID, RaidParams{Action: Release, Name: "md127", Old: "/dev/sdd"}, "not a failed"},
	} {
		if _, err := prepare(t, env, x.id, x.params); err == nil || !strings.Contains(err.Error(), x.why) {
			t.Errorf("%+v: %v, want %q", x.params, err, x.why)
		}
	}
	if _, err := prepare(t, env, VolumeID, VolumeParams{Action: Add, Group: "vg", Name: "new", Size: "1G", FS: "xfs"}); err != nil {
		t.Error(err)
	}
}

func TestSameDisk(t *testing.T) {
	env, run := machine(t)
	run.out["lsblk"] = `{"blockdevices":[{"name":"sdc","kname":"sdc","path":"/dev/sdc","type":"disk","size":4000,"pttype":"gpt","children":[
{"name":"sdc1","kname":"sdc1","path":"/dev/sdc1","type":"part","size":1000},{"name":"sdc2","kname":"sdc2","path":"/dev/sdc2","type":"part","size":1000}]}]}`
	if _, err := prepare(t, env, RaidID, RaidParams{Action: Add, Name: "m", Devices: []string{"/dev/sdc1", "/dev/sdc2"}}); err == nil || !strings.Contains(err.Error(), "same disk") {
		t.Error(err)
	}
}

func TestView(t *testing.T) {
	env, _ := machine(t)
	v, err := Read(context.Background(), env.Run, env.FS)
	if err != nil {
		t.Fatal(err)
	}
	if n := v.Find("/dev/sdb1"); n == nil || !slices.Equal(n.Fstab, []string{"/srv/my photos"}) || v.DiskOf(n.Path).Path != "/dev/sdb" {
		t.Errorf("%+v", n)
	}
	a, ok := v.Array("/dev/md127")
	states := map[string]string{}
	for _, m := range a.Members {
		states[m.Path] = m.State
	}
	if !ok || a.Size != 1024 || states["/dev/sdd"] != "in_sync" || states["/dev/sdz"] != Gone {
		t.Errorf("%+v", a)
	}
	if g, ok := v.Group("vg"); !ok || len(g.Volumes) != 2 || g.Free != 200000000000 || !slices.Equal(g.Members, []string{"/dev/sda2"}) {
		t.Errorf("%+v", g)
	}
	if len(v.Notes) > 0 {
		t.Error(v.Notes)
	}
}

func TestMountRefused(t *testing.T) {
	env, _ := machine(t)
	add := func(dev, target, options string) MountParams {
		return MountParams{Action: Add, Device: dev, Target: target, Options: options}
	}
	for _, x := range []struct {
		p   MountParams
		why string
	}{
		{add("/dev/sdb2", "/", ""), "the running system needs"}, {add("/dev/sdb2", "/etc/x", ""), "the running system needs"}, {add("/dev/sdb2", "/home", ""), "the running system needs"},
		{add("/dev/sdb2", "/srv/../etc", ""), "full path"}, {add("/dev/sdb2", "srv", ""), "full path"}, {add("/dev/sdb2", "/srv/a\nb", ""), "full path"},
		{add("/dev/sdb2", "/srv/lost", ""), "another entry"}, {add("/dev/sdb1", "/srv/x", ""), "already"}, {add("/dev/sdc", "/srv/x", ""), "no filesystem"},
		{add("/dev/sdf", "/srv/x", ""), "cannot be mounted"}, {add("/dev/sda1", "/srv/x", ""), "is mounted at"},
		{add("/dev/sdb2", "/srv/x", "a b"), "options"}, {add("/dev/sdb2", "/srv/x", "ro\n/dev/x / ext4"), "options"}, {add("/dev/sdb2", "/srv/x", "bind"), "not possible"},
		{MountParams{Action: Delete, Was: "/"}, "belongs to the running system"}, {MountParams{Action: Delete, Was: "/nowhere"}, "no entry"},
		{MountParams{Action: Change, Was: "/srv/lost", Target: "/srv/lost"}, "is not there now"},
	} {
		if _, err := prepare(t, env, MountID, x.p); err == nil || !strings.Contains(err.Error(), x.why) {
			t.Errorf("%+v: %v, want %q", x.p, err, x.why)
		}
	}
}

func TestMountPlan(t *testing.T) {
	env, run := machine(t)
	plan, err := prepare(t, env, MountID, MountParams{Action: Add, Device: "/dev/sdb2", Target: "/srv/a b", Options: "noatime"})
	if err != nil || !strings.Contains(fmt.Sprint(plan.Changes), `UUID=free /srv/a\040b xfs defaults,nofail,noatime 0 0`) {
		t.Errorf("%+v %v", plan, err)
	}
	if plan, err = prepare(t, env, MountID, MountParams{Action: Delete, Was: "/srv/my photos"}); err != nil || len(plan.Files) != 1 {
		t.Errorf("%+v %v", plan, err)
	}
	// An entry that cannot be tried, because its disk is gone, can go.
	if _, err = prepare(t, env, MountID, MountParams{Action: Delete, Was: "/srv/lost"}); err != nil {
		t.Error(err)
	}
	// What findmnt complained about before is not the fault of the change,
	// so the same complaint for both texts does not stop it.
	run.out["findmnt --verify"] = "/srv/lost\n   [E] unreachable: UUID=lost\n"
	if _, err = prepare(t, env, MountID, MountParams{Action: Add, Device: "/dev/sdb2", Target: "/srv/a"}); err != nil {
		t.Error(err)
	}
}

// TestLVMUnread: if LVM does not answer, nobody knows what its devices hold.
func TestLVMUnread(t *testing.T) {
	env, run := machine(t)
	run.out["lsblk"] = `{"blockdevices":[{"name":"sdc","kname":"sdc","path":"/dev/sdc","type":"disk","size":4000000000,"fstype":"LVM2_member"}]}`
	format := FormatParams{Path: "/dev/sdc", FS: "ext4", Whole: true}
	if _, err := prepare(t, env, FormatID, format); err != nil { // of no group
		t.Error(err)
	}
	delete(run.out, "lvm vgs")
	if _, err := prepare(t, env, FormatID, format); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Error(err)
	}
}

// TestDependents: LVM deletes a pool with its volumes and a volume with its
// snapshots, so DAST must not.
func TestDependents(t *testing.T) {
	env, run := machine(t)
	run.out["lsblk"] = `{"blockdevices":[]}`
	run.out["lvm lvs"] = `{"report":[{"lv":[{"lv_name":"pool","vg_name":"vg","lv_layout":"thin,pool"},{"lv_name":"thin","vg_name":"vg","pool_lv":"pool","lv_layout":"thin,sparse"},
{"lv_name":"plain","vg_name":"vg"},{"lv_name":"snap","vg_name":"vg","origin":"plain"},{"lv_name":"empty","vg_name":"vg","lv_layout":"thin,pool"}]}]}`
	for n, why := range map[string]string{"pool": "thin depends on pool", "plain": "snap depends on plain", "empty": "is a pool", "snap": "switched off"} {
		if _, err := prepare(t, env, VolumeID, VolumeParams{Action: Delete, Group: "vg", Name: n}); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v, want %q", n, err, why)
		}
	}
}

// TestNotMine: a volume that this operation did not make stays.
func TestNotMine(t *testing.T) {
	env, run := machine(t)
	o := &volume{p: VolumeParams{Action: Add, Group: "vg", Name: "old"}}
	if err := o.Rollback(context.Background(), env, ""); err != nil || len(run.ran) > 0 {
		t.Error(err, run.ran)
	}
}

func TestNewOwner(t *testing.T) {
	o := &mount{p: MountParams{Target: "/srv/stick", Owner: "bob", Options: "noatime,uid=1000,gid=1000,umask=022"}, n: &Node{UUID: "A", FS: "exfat"}, uid: 1001, gid: 1002}
	if e := o.make(); e.Options != "defaults,nofail,uid=1001,gid=1002,umask=022,noatime" {
		t.Error(e.Options)
	}
}

func TestSizes(t *testing.T) {
	for s, want := range map[string]uint64{"500M": 500 << 20, "20G": 20 << 30, "1.5T": 3 << 39, "20 GiB": 20 << 30, "20gb": 20 << 30, "all": 0} {
		if n, err := ParseSize(s); err != nil || n != want {
			t.Errorf("%s: %d %v", s, n, err)
		}
	}
	for _, s := range []string{"", "20", "-1G", "0M", "1e3G", "20G; rm", "99999999999T"} {
		if n, err := ParseSize(s); err == nil {
			t.Errorf("%q: %d", s, n)
		}
	}
}

func TestHealth(t *testing.T) {
	b, err := os.ReadFile("testdata/qemu-ata.json")
	if err != nil {
		t.Fatal(err)
	}
	if h, err := parseHealth(string(b)); err != nil || h.Verdict != Good || !h.CanTest || len(h.Tests) != 2 || h.Celsius == 0 {
		t.Errorf("%+v %v", h, err)
	}
	ata := func(passed bool, rest string) string {
		return fmt.Sprintf(`{"smart_status":{"passed":%t},%s}`, passed, rest)
	}
	for _, x := range []struct{ out, verdict, why string }{
		{`{}`, Unknown, "does not say"},
		{ata(false, `"x":1`), Failing, "expects to fail"},
		{ata(true, `"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"raw":{"value":8}}]}`), Watch, "8 damaged places"},
		{ata(true, `"ata_smart_attributes":{"table":[{"id":197,"value":100,"raw":{"value":1}}]}`), Watch, "cannot be read"},
		{ata(true, `"ata_smart_attributes":{"table":[{"id":10,"name":"Spin_Retry_Count","value":1,"when_failed":"now","raw":{"value":1}},{"id":5,"value":1,"raw":{"value":1}}]}`), Failing, "Spin_Retry_Count"},
		{ata(true, `"ata_smart_self_test_log":{"standard":{"table":[{"type":{"string":"Short offline"},"status":{"string":"Completed: read failure","passed":false},"lifetime_hours":9}]}}`), Failing, "read failure"},
		{ata(true, `"nvme_smart_health_information_log":{"critical_warning":4,"available_spare":100,"available_spare_threshold":10,"percentage_used":3}`), Failing, "critical state"},
		{ata(true, `"nvme_smart_health_information_log":{"critical_warning":0,"available_spare":100,"available_spare_threshold":10,"percentage_used":95}`), Watch, "95%"},
		{ata(true, `"nvme_smart_health_information_log":{"critical_warning":0,"available_spare":5,"available_spare_threshold":10,"percentage_used":1}`), Failing, "spare"},
	} {
		h, err := parseHealth(x.out)
		if err != nil || h.Verdict != x.verdict || !strings.Contains(strings.Join(h.Reasons, "; "), x.why) {
			t.Errorf("%s: %+v %v", x.out, h, err)
		}
	}
}

// TestRollbackKeepsData: the old table names partitions with data, whose
// marks must not be wiped when it is written back.
func TestRollbackKeepsData(t *testing.T) {
	env, run := machine(t)
	run.out["sfdisk --quiet"], run.out["udevadm"] = "", ""
	o := &part{p: PartParams{Action: Add}, disk: &Node{Path: "/dev/sdb"}, dump: "label: gpt\n/dev/sdb1 : start=2048, size=1000\n"}
	if err := o.Rollback(context.Background(), env, ""); err != nil {
		t.Fatal(err)
	}
	if run.ran[0] != "sfdisk --quiet --wipe never --wipe-partitions never /dev/sdb" {
		t.Error(run.ran)
	}
}

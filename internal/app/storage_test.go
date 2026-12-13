package app_test

import (
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/storage"
	"github.com/germanloera/dast/tests/fixtures"
)

func TestStorageScreens(t *testing.T) {
	run := answers{
		"lsblk*": `{"blockdevices":[
{"name":"sda","kname":"sda","path":"/dev/sda","type":"disk","size":500107862016,"model":"System","pttype":"gpt","children":[
 {"name":"sda1","kname":"sda1","path":"/dev/sda1","type":"part","size":500106813440,"fstype":"ext4","uuid":"root","mountpoints":["/"]}]},
{"name":"sdb","kname":"sdb","path":"/dev/sdb","type":"disk","size":2147483648,"model":"Stick","pttype":"gpt","children":[
 {"name":"sdb1","kname":"sdb1","path":"/dev/sdb1","type":"part","size":2146435072,"fstype":"ext4","label":"photos","uuid":"data","mountpoints":[null]}]}]}`,
		"lvm*":      `{"report":[{"vg":[],"pv":[],"lv":[]}]}`,
		"smartctl*": `{"model_name":"System","smart_status":{"passed":false}}`,
		"smartctl":  "", "lvm": "", "wipefs": "", "sfdisk": "", "mkfs.ext4": "", "mdadm": "",
		"findmnt*": "Success, no errors or warnings detected\n",
	}
	files := fixtures.Tree{"/etc/fstab": "UUID=root / ext4 defaults 0 1\n", "/run/": ""}
	ask := func(lines ...string) string {
		return asking(t, storage.Registry(), run, files, append([]string{menu("Storage Management")}, lines...)...)
	}

	// The disk of the system can be looked at and nothing more.
	out := ask("1", "0", "0")
	expect(t, out, "/dev/sda  465.8 GiB  System", "the running system", "holds / of the running system. DAST never changes such a disk", "Health")
	for _, no := range []string{"Use the whole disk", "New partition table", "Add a partition"} {
		if strings.Contains(out, no) {
			t.Errorf("the system disk offers %q", no)
		}
	}
	out = ask("1", "1", "0", "0", "0") // its partition
	for _, no := range []string{"Make a filesystem", "Delete the partition", "Enlarge into"} {
		if strings.Contains(out, no) {
			t.Errorf("the system partition offers %q", no)
		}
	}

	// Another disk: the plan names it and what is lost, and wants its name.
	out = ask("2", "4", "", "", "nonsense", "0", "0")
	expect(t, out, "Nothing on this disk is in use", "/dev/sdb, 2.0 GiB, Stick", `/dev/sdb1, 2.0 GiB, ext4 "photos"`, "DELETE", `type "sdb"`)
	expect(t, out, "is lost for good")

	// Health without a warning about what it means would be of little use.
	expect(t, ask("1", "3", "0", "0", "0"), "FAILING", "Copy its data away now")

	// Mounts: the entry of the system can be read only.
	expect(t, ask("4", "1", "", "0", "0"), "Mounted at every start", "belongs to the running system")
	expect(t, ask("4", "2", "1", "", "", "", "", "no", "0", "0"), "/dev/sdb1", "UUID=data /srv/photos ext4 defaults,nofail 0 2")
	expect(t, ask("3", "", "0"), "Content", `ext4 "photos"`)
	expect(t, ask("5", "0", "6", "0", "0"), "New volume group", "does not replace a backup", "New mirror (RAID 1)")
}

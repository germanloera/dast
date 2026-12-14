package hardware

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/tests/fixtures"
)

// device is a PCI device as /sys shows it.
func device(slot, vendor, id, class, driver string) fixtures.Tree {
	d := "/sys/bus/pci/devices/" + slot
	alias := "pci:v0000" + vendor + "d0000" + id + "sv00001028sd00000001bc" + class[:2] + "sc" + class[2:4] + "i" + class[4:]
	t := fixtures.Tree{d + "/class": "0x" + class + "\n", d + "/uevent": "PCI_ID=" + vendor + ":" + id + "\nMODALIAS=" + alias + "\n"}
	if driver != "" {
		t[d+"/uevent"] = "DRIVER=" + driver + "\n" + t[d+"/uevent"]
		t[d+"/driver"] = "-> ../../drivers/" + driver
		t["/sys/bus/pci/drivers/"+driver+"/module"] = "-> ../../../../module/" + driver
	}
	return t
}

const alias = `# Aliases extracted from modules themselves.
alias pci:v00008086d00002723sv*sd*bc*sc*i* iwlwifi
alias pci:v000010ECd00008168sv*sd*bc*sc*i* r8169
alias pci:v00001002d0000731Fsv*sd*bc*sc*i* amdgpu
alias usb:v0BDApB812d*dc*dsc*dp*ic*isc*ip*in* rtw88_8822bu
alias acpi*:PNP0C09:* ec
`

// policy answers apt-cache policy.
func policy(offered, installed []string) func(execx.Cmd) (execx.Result, error) {
	return func(c execx.Cmd) (execx.Result, error) {
		var b strings.Builder
		for _, n := range c.Args[2:] {
			v, i := "(none)", "(none)"
			if slices.Contains(offered, n) {
				v = "1"
			}
			if slices.Contains(installed, n) {
				i, v = "1", "1"
			}
			b.WriteString(n + ":\n  Installed: " + i + "\n  Candidate: " + v + "\n  Version table:\n")
		}
		return execx.Result{Stdout: b.String()}, nil
	}
}

// machine answers the few programs that Read starts.
type machine struct {
	log, modinfo string
	policy       func(execx.Cmd) (execx.Result, error)
}

func (machine) Look(n string) (string, error) { return "/usr/bin/" + n, nil }
func (m machine) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	switch c.Name {
	case "dmesg":
		return execx.Result{Stdout: m.log}, nil
	case "modinfo":
		return execx.Result{Stdout: m.modinfo}, nil
	case "apt-cache":
		return m.policy(c)
	}
	return execx.Result{}, errors.New("unexpected " + c.Name)
}

func view(t *testing.T, m machine, trees ...fixtures.Tree) (View, map[string]Device) {
	t.Helper()
	base := fixtures.Tree{"/proc/sys/kernel/osrelease": "6.12\n", "/lib/modules/6.12/modules.alias": alias,
		"/lib/modules/6.12/modules.builtin.modinfo": "ahci.alias=pci:v*d*sv*sd*bc01sc06i01*\x00ahci.license=GPL\x00", "/etc/os-release": "ID=debian\n"}
	v, err := Read(context.Background(), m, fsx.New(fixtures.Build(t, append([]fixtures.Tree{base}, trees...)...)))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Device{}
	for _, d := range v.Devices {
		by[d.Slot] = d
	}
	return v, by
}

func TestStates(t *testing.T) {
	usb := fixtures.Tree{
		"/sys/bus/usb/devices/1-3/idVendor": "0bda\n", "/sys/bus/usb/devices/1-3/idProduct": "b812\n",
		"/sys/bus/usb/devices/1-3/1-3:1.0/uevent":          "MODALIAS=usb:v0BDApB812d0210dc00dsc00dp00icFFiscFFipFFin00\n",
		"/sys/bus/usb/devices/1-3/1-3:1.0/bInterfaceClass": "ff\n",
		"/sys/bus/usb/devices/1-4/idVendor":                "04b8\n", "/sys/bus/usb/devices/1-4/idProduct": "0001\n",
		"/sys/bus/usb/devices/1-4/1-4:1.0/bInterfaceClass": "07\n",
		"/sys/bus/usb/devices/1-5/idVendor":                "8087\n", "/sys/bus/usb/devices/1-5/idProduct": "0029\n",
		"/sys/bus/usb/devices/1-5/1-5:1.0/bInterfaceClass": "e0\n", "/sys/bus/usb/devices/1-5/1-5:1.0/bInterfaceSubClass": "01\n",
		"/sys/bus/usb/devices/1-5/1-5:1.0/bInterfaceProtocol": "01\n", "/sys/bus/usb/devices/1-5/1-5:1.0/uevent": "DRIVER=btusb\n",
		"/sys/bus/usb/devices/usb1/idVendor": "1d6b\n",
		"/sys/class/bluetooth/hci0":          "-> ../../devices/pci0000:00/0000:00:14.0/usb1/1-5/1-5:1.0/bluetooth/hci0",
		"/etc/modprobe.d/mine.conf":          "# no\nblacklist rtw88-8822bu\n",
	}
	v, by := view(t, machine{policy: policy([]string{"firmware-iwlwifi"}, []string{"firmware-realtek"}), log: `iwlwifi 0000:03:00.0: firmware: failed to load iwlwifi-cc-a0-77.ucode (-2)
iwlwifi 0000:03:00.0: Direct firmware load for iwlwifi-cc-a0-77.ucode failed with error -2
r8169 0000:04:00.0: Direct firmware load for rtl_nic/rtl8168h-2.fw failed with error -2
bluetooth hci0: Direct firmware load for intel/ibt-20-1-3.sfi failed with error -2
platform regulatory.0: Direct firmware load for regulatory.db failed with error -2
something else 0000:05:00.0: all is well
`},
		device("0000:00:00.0", "8086", "9B54", "060000", ""),
		device("0000:03:00.0", "8086", "2723", "028000", ""),
		device("0000:04:00.0", "10EC", "8168", "020000", "r8169"), fixtures.Tree{"/sys/bus/pci/devices/0000:04:00.0/net/eth0/address": "x"},
		device("0000:05:00.0", "1002", "731F", "030000", ""),
		device("0000:07:00.0", "1B21", "0612", "010601", ""),
		device("0000:06:00.0", "14E4", "FFFF", "028000", ""), usb)
	for slot, want := range map[string]struct {
		kind  string
		state State
		why   string
	}{
		"0000:00:00.0": {PCI, Unneeded, ""},
		"0000:03:00.0": {WiFi, Firmware, "iwlwifi-cc-a0-77.ucode"},
		"0000:04:00.0": {Network, Lesser, "rtl_nic/rtl8168h-2.fw"},
		"0000:05:00.0": {Graphics, Unused, "the kernel has amdgpu"},
		"0000:06:00.0": {WiFi, NoDriver, "no module"},
		"0000:07:00.0": {Storage, Unused, "the kernel has ahci"},
		"1-3":          {USB, Unused, "/etc/modprobe.d/mine.conf forbids"},
		"1-4":          {Printer, Unneeded, "directly"},
		"1-5":          {Bluetooth, Firmware, "ibt-20-1-3.sfi"},
	} {
		if d := by[slot]; d.Kind != want.kind || d.State != want.state || !strings.Contains(d.Why, want.why) {
			t.Errorf("%s: %s, %q, %q", slot, d.Kind, d.State, d.Why)
		}
	}
	if _, ok := by["usb1"]; ok {
		t.Error("a root hub is not a device of its own")
	}
	if got := by["0000:03:00.0"].Packages; !slices.Equal(got, []Package{{"firmware-iwlwifi", false, true}}) {
		t.Errorf("Wi-Fi: %v", got)
	}
	if got := by["0000:04:00.0"].Packages; !slices.Equal(got, []Package{{"firmware-realtek", true, true}}) {
		t.Errorf("network: %v", got)
	}
	if len(v.Problems()) != 6 {
		t.Errorf("problems: %v", v.Problems())
	}
	if len(v.Other) != 1 || v.Other[0].File != "regulatory.db" || v.Other[0].Package.Name != "wireless-regdb" {
		t.Errorf("other: %v", v.Other)
	}
	var want []string
	for _, p := range v.Wanted() {
		want = append(want, p.Name)
	}
	slices.Sort(want)
	if !slices.Equal(want, []string{"firmware-amd-graphics", "firmware-iwlwifi", "wireless-regdb"}) {
		t.Errorf("wanted: %v", want)
	}
}

func TestUbuntuPackages(t *testing.T) {
	ubuntu := fixtures.Tree{"/etc/os-release": "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"}
	net := device("0000:04:00.0", "10EC", "8168", "020000", "r8169")
	for _, x := range []struct {
		offered []string
		want    string
	}{{[]string{"linux-firmware", "linux-firmware-realtek"}, "linux-firmware-realtek"}, {[]string{"linux-firmware"}, "linux-firmware"}} {
		_, by := view(t, machine{policy: policy(x.offered, nil), modinfo: "rtl_nic/rtl8168h-2.fw\nrtl_nic/rtl8125a-3.fw\n"}, ubuntu, net)
		if got := by["0000:04:00.0"].Packages; !slices.Equal(got, []Package{{x.want, false, true}}) {
			t.Errorf("%v: %v", x.offered, got)
		}
	}
}

func TestFilePresentAfterwards(t *testing.T) {
	_, by := view(t, machine{policy: policy(nil, nil), log: "iwlwifi 0000:03:00.0: Direct firmware load for iwlwifi-1.ucode failed with error -2\n"},
		device("0000:03:00.0", "8086", "2723", "028000", ""), fixtures.Tree{"/lib/firmware/iwlwifi-1.ucode.zst": "x"})
	if d := by["0000:03:00.0"]; !strings.Contains(d.Why, "restart the computer") {
		t.Error(d.Why)
	}
}

func TestTables(t *testing.T) {
	d, err := loadTable("debian")
	if err != nil {
		t.Fatal(err)
	}
	u, err := loadTable("ubuntu")
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string][2]string{
		"iwlwifi-so-a0-gf-a0-89.ucode": {"firmware-iwlwifi", "linux-firmware-intel-wireless"},
		"amdgpu/navi10_gpu_info.bin":   {"firmware-amd-graphics", "linux-firmware-amd-graphics"},
		"rtl_nic/rtl8168h-2.fw":        {"firmware-realtek", "linux-firmware-realtek"},
		"i915/kbl_dmc_ver1_04.bin":     {"firmware-intel-graphics", "linux-firmware-intel-graphics"},
		"brcm/brcmfmac4356-pcie.bin":   {"firmware-brcm80211", "linux-firmware-broadcom-wireless"},
		"nvidia/ga102/gsp/bl.bin":      {"firmware-nvidia-graphics", "linux-firmware-nvidia-graphics"},
		"mt7601u.bin":                  {"firmware-mediatek", "linux-firmware-mediatek"},
		"no-such-thing.bin":            {"", ""},
	} {
		if a, b := d.ofFile(file), u.ofFile(file); a != want[0] || b != want[1] {
			t.Errorf("%s: %q, %q", file, a, b)
		}
	}
	if got := d.ofDevice("pci:v00008086d00002723sv00008086sd00000084bc02sc80i00"); !slices.Equal(got, []string{"firmware-iwlwifi"}) {
		t.Errorf("AX200: %v", got)
	}
	if got := d.ofDevice("pci:v00001AF4d00001000sv00001AF4sd00000001bc02sc00i00"); got != nil {
		t.Errorf("virtio: %v", got)
	}
}

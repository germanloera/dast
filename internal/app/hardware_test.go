package app_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/tests/fixtures"
)

// asking runs the screens for a computer made of files and fixed answers.
func asking(t *testing.T, reg operation.Registry, run answers, files fixtures.Tree, lines ...string) string {
	t.Helper()
	var out bytes.Buffer
	front := text.New(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out)
	host := fixtures.Host(fixtures.Build(t, fixtures.Base, files), nil)
	host.Run = run
	env := &operation.Env{FS: host.FS, Run: run, Now: time.Now, Log: logging.Discard(),
		Backups: backup.Store{FS: host.FS, Dir: backup.DefaultDir, Now: time.Now}}
	a := &app.App{UI: front, Host: host, Config: config.Default(), Log: logging.Discard(), Root: true, User: "root",
		Client: &permissions.Client{Suspend: front.Suspend, Local: func(ctx context.Context, r permissions.Request) permissions.Response {
			e := *env
			return permissions.Handle(ctx, &e, reg, r)
		}}}
	return script(t, a, &out)
}

// wifiCard is a computer whose Wi-Fi card lacks its firmware.
var wifiCard = fixtures.Tree{
	"/etc/os-release":                          "ID=debian\nVERSION_ID=13\n",
	"/proc/sys/kernel/osrelease":               "6.12.0-test\n",
	"/lib/modules/6.12.0-test/modules.alias":   "alias pci:v00008086d00002723sv*sd*bc*sc*i* iwlwifi\n",
	"/sys/bus/pci/devices/0000:03:00.0/class":  "0x028000\n",
	"/sys/bus/pci/devices/0000:03:00.0/uevent": "PCI_ID=8086:2723\nMODALIAS=pci:v00008086d00002723sv00008086sd00000084bc02sc80i00\n",
}

func TestHardwareScreens(t *testing.T) {
	run := answers{
		"dmesg --notime":    "iwlwifi 0000:03:00.0: Direct firmware load for iwlwifi-cc-a0-77.ucode failed with error -2\n",
		"apt-cache policy*": "firmware-iwlwifi:\n  Installed: (none)\n  Candidate: (none)\n  Version table:\n",
	}
	out := asking(t, hardware.Registry(), run, wifiCard, menu("Hardware & Drivers"), "1", "1", "", "0", "3", "", "0", "0")
	expect(t, out, "One device does not work", "Devices that do not work", "Wi-Fi", "firmware is missing", "iwlwifi-cc-a0-77.ucode",
		"firmware-iwlwifi", "Debian has it in non-free-firmware", "Computer", "Test CPU")
}

// laptop has a card of Intel for the screen and one of NVIDIA.
func laptop(nvidia string) fixtures.Tree {
	t := fixtures.Tree{
		"/etc/os-release":                            "ID=debian\nVERSION_ID=13\n",
		"/proc/sys/kernel/osrelease":                 "6.12.121+deb13-amd64\n",
		"/boot/vmlinuz-6.12.121+deb13-amd64":         "",
		"/sys/bus/pci/devices/0000:00:02.0/class":    "0x030000\n",
		"/sys/bus/pci/devices/0000:00:02.0/boot_vga": "1\n",
		"/sys/bus/pci/devices/0000:00:02.0/uevent":   "DRIVER=i915\nPCI_ID=8086:9BC4\nMODALIAS=pci:v00008086d00009BC4sv00001028sd00000001bc03sc00i00\n",
		"/sys/bus/pci/devices/0000:01:00.0/class":    "0x030200\n",
		"/sys/bus/pci/devices/0000:01:00.0/uevent":   "DRIVER=nouveau\nPCI_ID=10DE:" + nvidia + "\nMODALIAS=pci:v000010DEd0000" + nvidia + "sv00001028sd00000001bc03sc02i00\n",
	}
	return t
}

func TestGraphicsScreens(t *testing.T) {
	policy := func(nvidia string) string {
		s := "nvidia-driver:\n  Installed: (none)\n  Candidate: " + nvidia + "\n  Version table:\n"
		for _, n := range []string{"libgl1-mesa-dri", "mesa-vulkan-drivers", "firmware-intel-graphics"} {
			s += n + ":\n  Installed: (none)\n  Candidate: 1\n  Version table:\n"
		}
		return s
	}
	open := []string{menu("Hardware & Drivers"), "1"}
	for _, x := range []struct {
		name, card, candidate string
		keys                  []string
		want                  []string
	}{
		{"too new", "2C02", "550.163.01-2", []string{"4", "", "0", "0", "0"}, []string{"The screen belongs to", "Complete the free drivers", "Install the driver of NVIDIA", "does not know this card"}},
		{"no component", "1F15", "(none)", []string{"4", "", "0", "0", "0"}, []string{"needs non-free", "Please do this by hand"}},
		{"fits", "1F15", "550.163.01-2", []string{"0", "0", "0"}, []string{"Install the driver of NVIDIA", "nvidia-driver"}},
	} {
		run := answers{"dmesg --notime": "", "apt-cache policy*": policy(x.candidate), "dpkg --print-architecture": "amd64\n", "modinfo*": "",
			"dpkg-query*": "apt\tamd64\t3.0\tii \tno\tno\timportant\t10\tx\n"}
		out := asking(t, hardware.Registry(), run, laptop(x.card), append(append([]string{}, open...), x.keys...)...)
		t.Log(x.name)
		expect(t, out, x.want...)
	}
}

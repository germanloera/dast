//go:build vmtest && devices

package vm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// fakeCard puts a made-up NVIDIA card in place of a device that nothing in the
// machine needs: no virtual machine has a real one. All programs see it; only
// the driver does not. With a third argument a driver seems to operate it.
const fakeCard = `cat > /root/card.sh <<'EOF'
slot=$1 id=$2 up=$(echo $2 | tr a-f A-F)
umount /sys/bus/pci/devices/$slot 2>/dev/null || true
d=$(readlink -f /sys/bus/pci/devices/$slot)
mkdir -p /run/card; mountpoint -q /run/card || mount -t tmpfs none /run/card
a="pci:v000010DEd0000${up}sv00001462sd0000${up}bc03sc00i00"
echo 0x030000 > /run/card/class; echo 0x10de > /run/card/vendor; echo 0x$id > /run/card/device
echo "$a" > /run/card/modalias
printf "PCI_CLASS=30000\nPCI_ID=10DE:$up\nPCI_SUBSYS_ID=1462:$up\nPCI_SLOT_NAME=$slot\nMODALIAS=$a\n" > /run/card/uevent
rm -f /run/card/driver; [ -z "$3" ] || ln -s ../../../bus/pci/drivers/$3 /run/card/driver
mount --bind /run/card "$d"
EOF
`

// atStart makes the card appear before the check at every start.
const atStart = `cat > /etc/systemd/system/card.service <<EOF
[Unit]
DefaultDependencies=no
After=systemd-udev-trigger.service local-fs.target
Before=dast-driver.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash /root/card.sh $CARD
[Install]
WantedBy=sysinit.target
EOF
systemctl daemon-reload; systemctl enable card 2>/dev/null`

// TestDevices checks devices, firmware and graphics drivers.
func TestDevices(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(t *testing.T, img image, secure bool) *machine {
		if img.name == "debian-13" {
			img.file = "debian-13-generic-amd64.qcow2"
		}
		img.graphics = true
		var more []string
		if secure {
			more = secureBoot(t)
		}
		m := boot(t, img, more...)
		m.copy(bin, "/usr/local/bin/dast", "755")
		m.sh("root", `systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service snapd.service snapd.socket >/dev/null 2>&1 || true
apt-get -qq -o DPkg::Lock::Timeout=120 update`)
		m.sh("root", fakeCard)
		return m
	}
	t.Run("debian-13", func(t *testing.T) {
		m := prepare(t, images[0], false)
		firmware(m)
		debianDriver(m)
	})
	t.Run("ubuntu-26.04 with Secure Boot", func(t *testing.T) { ubuntuDriver(prepare(t, images[1], true)) })
	t.Run("debian-13 with Secure Boot", func(t *testing.T) { secureKey(prepare(t, images[0], true)) })
}

// secureBoot returns the arguments for a machine whose firmware only starts
// code that Microsoft signed, as most computers are sold.
func secureBoot(t *testing.T) []string {
	b, err := os.ReadFile("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")
	if err != nil {
		t.Skip("needs the package ovmf: ", err)
	}
	vars := filepath.Join(t.TempDir(), "vars.fd")
	if err := os.WriteFile(vars, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on",
		"-drive", "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
		"-drive", "if=pflash,format=raw,unit=1,file=" + vars}
}

func answer[T any](m *machine, id string) (v T) {
	m.t.Helper()
	if err := json.Unmarshal(m.want(id, struct{}{}, operation.Done).Data, &v); err != nil {
		m.t.Fatal(err)
	}
	return
}

func (m *machine) components() {
	m.t.Helper()
	m.sh("root", `sed -i 's/^Components: main.*/Components: main contrib non-free non-free-firmware/' /etc/apt/sources.list.d/debian.sources`)
	m.want(packages.RefreshID, struct{}{}, operation.Done)
}

func firmware(m *machine) {
	t := m.t
	const file = "iwlwifi-cc-a0-77.ucode"
	// The kernel really asks for the file, with the module for testing that.
	ask := "modprobe test_firmware; echo -n " + file + " > /sys/devices/virtual/misc/test_firmware/trigger_request 2>/dev/null"
	if _, err := m.try("root", ask); err == nil {
		t.Fatal("the firmware is there already")
	}
	wanted := func() hardware.Package {
		for _, l := range answer[hardware.View](m, hardware.ViewID).Other {
			if l.File == file {
				return l.Package
			}
		}
		t.Fatal("the missing file was not noticed")
		return hardware.Package{}
	}
	if p := wanted(); p.Name != "firmware-iwlwifi" || p.Available || p.Installed {
		t.Errorf("before the component: %+v", p)
	}
	m.components()
	if p := wanted(); !p.Available {
		t.Errorf("with the component: %+v", p)
	}
	m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: []string{"firmware-iwlwifi"}, Missing: true}, operation.Done)
	if p := wanted(); !p.Installed {
		t.Errorf("after the installation: %+v", p)
	}
	m.sh("root", ask) // fails if the kernel does not find it now
}

func (m *machine) graphicsView() hardware.GraphicsView {
	m.t.Helper()
	return answer[hardware.GraphicsView](m, hardware.GraphicsID)
}

// driverState waits until the check of the driver is over.
func (m *machine) driverState(want string) hardware.Record {
	m.t.Helper()
	for end := time.Now().Add(2 * time.Minute); ; time.Sleep(3 * time.Second) {
		var r hardware.Record
		out, _ := m.try("root", "cat "+hardware.RecordPath)
		if err := json.Unmarshal([]byte(out), &r); err == nil && r.State == want {
			return r
		}
		if time.Now().After(end) {
			m.t.Fatalf("the check did not end with %q: %s\n%s", want, out, m.sh("root", "journalctl -b -u dast-driver -u dast-screen --no-pager | tail -20"))
		}
	}
}

// inTextMode checks that the computer runs without graphics and says why.
func (m *machine) inTextMode(why string) {
	m.t.Helper()
	r := m.driverState(hardware.Failed)
	has(m.t, r.Why, why)
	time.Sleep(5 * time.Second)
	if s := m.sh("root", "systemctl get-default; systemctl is-active display-manager || true"); strings.TrimSpace(s) != "multi-user.target\ninactive" {
		m.t.Errorf("not in text mode: %q", s)
	}
	has(m.t, m.sh("root", "cat /dev/vcs1"), "DAST: the graphics driver", "login:")
	if s := m.sh("root", "systemctl --failed --no-legend | grep dast || true"); s != "" {
		m.t.Errorf("units failed: %s", s)
	}
}

func debianDriver(m *machine) {
	t := m.t
	const slot = "0000:00:01.3" // the power management of the mainboard
	m.sh("root", "DEBIAN_FRONTEND=noninteractive apt-get -qq -y install --no-install-recommends lightdm lightdm-gtk-greeter xserver-xorg xfce4-session dbus-x11 >/dev/null 2>&1; systemctl start lightdm")
	install := hardware.DriverParams{Action: hardware.Install, Package: "nvidia-driver"}
	m.refused(hardware.DriverID, install, "first needed")
	m.sh("root", "bash /root/card.sh "+slot+" 2c02")
	if v := m.graphicsView(); !strings.Contains(v.Problem, "does not know this card") || v.Choice != nil {
		t.Errorf("a card newer than the driver: %+v", v)
	}
	m.sh("root", "bash /root/card.sh "+slot+" 1f15")
	m.sh("root", "systemctl mask getty@tty1.service 2>/dev/null")
	m.refused(hardware.DriverID, install, "text console")
	m.sh("root", "systemctl unmask getty@tty1.service 2>/dev/null")
	m.refused(hardware.DriverID, hardware.DriverParams{Action: hardware.Remove}, "no driver of NVIDIA")

	before := m.sh("root", "dpkg-query -W -f '${Package}\\n' | grep nvidia || true; grep -Rl nouveau /etc/modprobe.d || true")
	m.want(hardware.DriverID, install, operation.Done)
	// What the kernel of this machine says about the module that was built.
	has(t, m.sh("root", "modprobe nvidia 2>&1 || true; journalctl -k --no-pager | tail"), "No such device", "No NVIDIA GPU found")
	has(t, m.sh("root", "modprobe -n -v nouveau 2>&1; grep -Rl 'blacklist nouveau' /etc/modprobe.d"), "nouveau")

	// The real driver finds no card, so the next start must end in text mode.
	m.reboot()
	m.inTextMode("No such device")

	// With a card that it operates, the login screen stays.
	m.sh("root", "CARD='"+slot+" 1f15 nvidia'\n"+atStart)
	m.want(hardware.DriverID, hardware.DriverParams{Action: hardware.Again}, operation.Done)
	m.reboot()
	m.driverState(hardware.Works)
	if s := m.sh("root", `for s in $(loginctl list-sessions --no-legend | awk '{print $1}'); do loginctl show-session -p Class --value $s; done; ls /etc/systemd/system | grep dast || true; ls /etc/issue.d 2>/dev/null || true`); !strings.Contains(s, "greeter") || strings.Contains(s, "dast") {
		t.Errorf("after a driver that works: %s", s)
	}

	// The computer is switched off before the check ends.
	m.want(hardware.DriverID, hardware.DriverParams{Action: hardware.Again}, operation.Done)
	m.sh("root", "CARD='"+slot+" 1f15'\n"+atStart+"; sync")
	_, _ = m.try("root", "systemctl reboot")
	for end := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		if out, _ := m.try("root", "systemctl is-active dast-driver.service"); strings.Contains(out, "activating") {
			break
		} else if time.Now().After(end) {
			t.Fatalf("the check did not run: %s", out)
		}
	}
	m.sh("root", "sync")
	m.monitor("system_reset", map[string]any{})
	time.Sleep(5 * time.Second)
	m.reachable()
	m.inTextMode("last start ended before")

	m.want(hardware.DriverID, hardware.DriverParams{Action: hardware.Remove}, operation.Done)
	if after := m.sh("root", "dpkg-query -W -f '${Package}\\n' | grep nvidia || true; grep -Rl nouveau /etc/modprobe.d || true"); after != before {
		t.Errorf("left behind:\n%s\nbefore:\n%s", after, before)
	}
	m.sh("root", "systemctl disable card 2>/dev/null")
	m.reboot()
	if s := m.sh("root", "systemctl get-default; ls "+hardware.RecordPath+" /etc/issue.d/dast-driver.issue /etc/motd.d/dast-driver 2>/dev/null || true; modprobe nouveau; grep -c ^nouveau /proc/modules"); strings.TrimSpace(s) != "graphical.target\n1" {
		t.Errorf("after the way back: %q", s)
	}
}

func ubuntuDriver(m *machine) {
	t := m.t
	has(t, m.sh("root", "mokutil --sb-state"), "SecureBoot enabled")
	m.sh("root", "bash /root/card.sh 0000:00:1f.3 2684")
	if v := m.graphicsView(); v.Needs != hardware.NeedsTool {
		t.Fatalf("before the tool of Ubuntu: %+v", v)
	}
	m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: []string{hardware.NeedsTool}}, operation.Done)
	v := m.graphicsView()
	if v.Choice == nil || v.Choice.Built || v.Needs != "" || !v.SecureBoot {
		t.Fatalf("no driver with a ready module: %+v", v)
	}
	m.refused(hardware.DriverID, hardware.DriverParams{Action: hardware.Install, Package: "nvidia-driver-535"}, "is not the driver that fits")
	m.want(hardware.DriverID, hardware.DriverParams{Action: hardware.Install, Package: v.Choice.Package}, operation.Done)
	if s := m.sh("root", "dpkg-query -W -f '${db:Status-Abbrev} ${Package}\\n' | grep '^i.*dkms' || true"); s != "" {
		t.Errorf("modules are built although ready ones exist: %s", s)
	}
	m.reboot()
	// Secure Boot accepted the module: the driver itself gave up.
	m.inTextMode("No such device")
	m.sh("root", "bash /root/card.sh 0000:00:1f.3 2684")
	m.want(hardware.DriverID, hardware.DriverParams{Action: hardware.Remove}, operation.Done)
	if s := m.sh("root", "dpkg-query -W -f '${Package}\\n' | grep -E '^(lib)?nvidia|modules-nvidia' || true; systemctl get-default"); strings.TrimSpace(s) != "graphical.target" {
		t.Errorf("after the way back: %q", s)
	}
}

// secureKey goes all the way to a module that was built here and that Secure
// Boot accepts.
func secureKey(m *machine) {
	t := m.t
	m.components()
	m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: append([]string{"linux-headers-amd64"}, hardware.KeyTools...)}, operation.Done)
	key := hardware.KeyParams{Password: "12345678"}
	m.refused(hardware.KeyID, key, "connected from another computer")
	// The test comes through SSH. This stands for a person at the computer.
	m.sh("root", `mkdir -p /opt/dast; mv /usr/local/bin/dast /opt/dast/dast
printf '#!/bin/sh\nexec systemd-run --quiet --pipe --wait /opt/dast/dast "$@"\n' > /usr/local/bin/dast; chmod 755 /usr/local/bin/dast`)
	state := func(want string) {
		t.Helper()
		if s := answer[string](m, hardware.KeyViewID); s != want {
			t.Fatalf("the key is %q, want %q", s, want)
		}
	}
	state(hardware.KeyNew)
	m.want(hardware.KeyID, key, operation.Done)
	state(hardware.KeyAsked)
	m.sh("root", `mkdir -p /usr/src/own-1.0; cd /usr/src/own-1.0
printf '#include <linux/module.h>\nMODULE_LICENSE("GPL");\nstatic int __init a(void){return 0;}\nstatic void __exit b(void){}\nmodule_init(a);module_exit(b);\n' > own.c
echo 'obj-m := own.o' > Makefile
printf 'PACKAGE_NAME="own"\nPACKAGE_VERSION="1.0"\nBUILT_MODULE_NAME[0]="own"\nDEST_MODULE_LOCATION[0]="/updates"\nAUTOINSTALL="yes"\n' > dkms.conf
dkms install own/1.0 >/dev/null 2>&1`)
	out, _ := m.try("root", "modprobe own 2>&1")
	has(t, out, "Key was rejected")
	m.sh("root", "bash /root/card.sh 0000:00:1f.3 1f15")
	m.refused(hardware.DriverID, hardware.DriverParams{Action: hardware.Install, Package: "nvidia-driver"}, "Its key must be confirmed first")

	// At the blue screen, as a person would.
	old := m.sh("root", "cat /proc/sys/kernel/random/boot_id")
	_, _ = m.try("root", "systemctl reboot")
	m.blue()
	for _, k := range []string{"down", "down", "ret", "down", "ret", "down", "ret", "1", "2", "3", "4", "5", "6", "7", "8", "ret", "ret"} {
		m.keys(k)
		time.Sleep(700 * time.Millisecond)
	}
	m.reachable()
	if m.sh("root", "cat /proc/sys/kernel/random/boot_id") == old {
		t.Fatal("the machine did not restart")
	}
	state(hardware.KeyKnown)
	m.sh("root", "modprobe own")
	m.sh("root", "bash /root/card.sh 0000:00:1f.3 1f15")
	if v := m.graphicsView(); v.Needs != "" || v.Choice == nil {
		t.Errorf("with the key: %+v", v)
	}
}

// blue waits for the blue screen of the firmware.
func (m *machine) blue() {
	m.t.Helper()
	p := filepath.Join(m.t.TempDir(), "screen.ppm")
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		m.monitor("screendump", map[string]any{"filename": p})
		b, err := os.ReadFile(p)
		if err != nil {
			m.t.Fatal(err)
		}
		blue := 0
		for i := 20; i+2 < len(b); i += 3 * 101 {
			// The start of the colours is not known exactly; any order counts.
			if s := int(b[i]) + int(b[i+1]) + int(b[i+2]); max(b[i], b[i+1], b[i+2]) > 120 && s < 200 {
				blue++
			}
		}
		if blue > len(b)/303/5 {
			time.Sleep(time.Second)
			return
		}
	}
	m.t.Fatal("no blue screen")
}

// Package hardware tells which devices a computer has, whether the kernel
// operates them, and which packages with firmware or drivers fit.
package hardware

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/packages"
)

// Kinds of devices, in the order in which they are shown.
const (
	Graphics  = "Graphics"
	Network   = "Network"
	WiFi      = "Wi-Fi"
	Bluetooth = "Bluetooth"
	Storage   = "Storage controllers"
	Audio     = "Audio"
	Printer   = "Printers"
	USB       = "Other USB devices"
	PCI       = "Other PCI devices"
)

// Kinds lists them all.
var Kinds = []string{Graphics, Network, WiFi, Bluetooth, Storage, Audio, Printer, USB, PCI}

// State says whether a device works, as far as the kernel knows.
type State string

// States, the worst first.
const (
	NoDriver State = "no driver"
	Firmware State = "firmware is missing"
	Unused   State = "driver not in use"
	Lesser   State = "works, optional firmware is missing"
	Working  State = "has a driver"
	Unneeded State = "needs no driver"
)

// Problem reports whether a device does not work.
func (s State) Problem() bool { return s == NoDriver || s == Firmware || s == Unused }

// Package is one that fits a device.
type Package struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	// Available is false if no configured repository offers it.
	Available bool `json:"available"`
}

// Device is one device with what DAST found out about it.
type Device struct {
	detection.Device
	Bus   string `json:"bus"`
	Kind  string `json:"kind"`
	State State  `json:"state"`
	// Why explains the state, if there is something to say.
	Why string `json:"why,omitempty"`
	// Fits are modules of the running kernel that announce to fit.
	Fits []string `json:"fits,omitempty"`
	// Missing are firmware files that the kernel asked for and did not find.
	Missing  []string  `json:"missing,omitempty"`
	Packages []Package `json:"packages,omitempty"`
}

// View is the hardware of the computer.
type View struct {
	Family  string   `json:"family"` // debian or ubuntu
	Kernel  string   `json:"kernel"`
	Devices []Device `json:"devices"`
	// Other are missing firmware files that no device could be found for.
	Other []Lost `json:"other,omitempty"`
	// NoLog is why the messages of the kernel could not be read.
	NoLog string `json:"no_log,omitempty"`
}

// Lost is a firmware file that is missing, and the package that has it.
type Lost struct {
	File    string  `json:"file"`
	Package Package `json:"package,omitzero"`
}

// Family tells which table of packages fits.
func Family(f fsx.FS) string {
	s := f.ReadString("/etc/os-release")
	if regexp.MustCompile(`(?m)^(UBUNTU_CODENAME=|ID=ubuntu|ID_LIKE=.*\bubuntu\b)`).MatchString(s) {
		return "ubuntu"
	}
	return "debian"
}

// Read examines the hardware. Only root can read all messages of the kernel.
func Read(ctx context.Context, run execx.Runner, f fsx.FS) (View, error) {
	v := View{Family: Family(f), Kernel: f.ReadString("/proc/sys/kernel/osrelease")}
	w := detection.ReadHardware(f)
	for _, d := range w.PCI {
		v.Devices = append(v.Devices, Device{Device: d, Bus: "pci"})
	}
	for _, d := range w.USB {
		if !strings.HasPrefix(d.Slot, "usb") { // a root hub is the controller itself
			v.Devices = append(v.Devices, Device{Device: d, Bus: "usb"})
		}
	}
	log, err := kernelLog(ctx, run, f)
	if err != nil {
		v.NoLog = err.Error()
	}
	lost := missingFirmware(f, log)
	known := newAliases(f, v.Kernel)
	for i := range v.Devices {
		d := &v.Devices[i]
		d.Kind = kindOf(f, *d)
		if d.Driver == "" {
			for _, a := range d.Alias {
				for _, m := range known.match(a) {
					if !slices.Contains(d.Fits, m) {
						d.Fits = append(d.Fits, m)
					}
				}
			}
		}
		d.Missing = lost[d.Slot]
		delete(lost, d.Slot)
		d.judge(f)
	}
	t, err := loadTable(v.Family)
	if err != nil {
		return v, err
	}
	v.offer(ctx, run, f, t, lost)
	slices.SortStableFunc(v.Devices, func(a, b Device) int {
		return slices.Index(Kinds, a.Kind) - slices.Index(Kinds, b.Kind)
	})
	return v, nil
}

// Problems returns the devices that do not work.
func (v View) Problems() (out []Device) {
	for _, d := range v.Devices {
		if d.State.Problem() {
			out = append(out, d)
		}
	}
	return
}

// Of returns the devices of a kind.
func (v View) Of(kind string) (out []Device) {
	for _, d := range v.Devices {
		if d.Kind == kind {
			out = append(out, d)
		}
	}
	return
}

// Wanted returns the packages with firmware that the kernel asked for and that
// are not installed.
func (v View) Wanted() (out []Package) {
	add := func(p Package) {
		if p.Name != "" && !p.Installed && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, d := range v.Devices {
		if len(d.Missing) > 0 || d.State.Problem() {
			for _, p := range d.Packages {
				add(p)
			}
		}
	}
	for _, l := range v.Other {
		add(l.Package)
	}
	return
}

// dir returns the directory of a device in /sys.
func (d Device) dir() string { return "/sys/bus/" + d.Bus + "/devices/" + d.Slot }

// Links returns the names of the network interfaces of a device.
func (d Device) links(f fsx.FS) []string {
	p := d.dir()
	l := f.Glob(p + "/net/*")
	if d.Bus == "usb" {
		l = f.Glob(p + "/" + d.Slot + ":*/net/*")
	}
	// A virtual machine has one more device in between.
	return append(l, f.Glob(p+"/virtio*/net/*")...)
}

func kindOf(f fsx.FS, d Device) string {
	for _, l := range d.links(f) {
		if f.Exists(l+"/phy80211") || f.Exists(l+"/wireless") {
			return WiFi
		}
	}
	if d.Bus == "usb" {
		has := func(start string) bool {
			return slices.ContainsFunc(strings.Fields(d.Code), func(c string) bool { return strings.HasPrefix(c, start) })
		}
		switch {
		case has("e00101"):
			return Bluetooth
		case has("07"):
			return Printer
		case len(d.links(f)) > 0 || has("0206") || has("020d"):
			return Network
		case has("01"):
			return Audio
		case has("08"):
			return Storage
		}
		return USB
	}
	for _, k := range []struct{ code, kind string }{{"03", Graphics}, {"0280", WiFi}, {"02", Network}, {"0d11", Bluetooth}, {"01", Storage}, {"04", Audio}} {
		if strings.HasPrefix(d.Code, k.code) {
			return k.kind
		}
	}
	return PCI
}

// quiet are classes of PCI devices that usually work without a driver:
// memory, bridges, parts of the mainboard, small buses, sensors.
var quiet = []string{"00", "05", "06", "08", "0b", "0c05", "0c80", "11", "13", "ff"}

func (d *Device) judge(f fsx.FS) {
	switch {
	case d.Driver != "":
		d.State = Working
		if len(d.Missing) == 0 {
			return
		}
		d.State = Lesser
		if d.Kind == Bluetooth || (d.Kind == WiFi || d.Kind == Network) && len(d.links(f)) == 0 {
			d.State = Firmware
		}
	case len(d.Missing) > 0:
		d.State = Firmware
	case d.Bus == "pci" && slices.ContainsFunc(quiet, func(q string) bool { return strings.HasPrefix(d.Code, q) }):
		d.State = Unneeded
	case d.Bus == "usb" && (d.Kind == Printer || strings.HasPrefix(d.Code, "0b")):
		d.State, d.Why = Unneeded, "programs talk to it directly"
	case len(d.Fits) > 0:
		d.State = Unused
		d.Why = "the kernel has " + strings.Join(d.Fits, ", ") + " for it, but does not use it"
		for _, m := range d.Fits {
			if file := blocked(f, m); file != "" {
				d.Why = m + " would fit, but " + file + " forbids it"
			} else if f.Exists("/sys/module/" + strings.ReplaceAll(m, "-", "_")) {
				d.Why = m + " is loaded, but does not operate this device"
			}
		}
	default:
		d.State, d.Why = NoDriver, "no module of this kernel announces to fit"
		if d.Bus == "usb" {
			d.Why += "; a program may talk to it directly, as with many fingerprint readers"
		}
	}
	if len(d.Missing) > 0 {
		there := 0
		for _, m := range d.Missing {
			if hasFirmware(f, m) {
				there++
			}
		}
		d.Why = "the kernel did not find " + strings.Join(d.Missing, ", ")
		if there > 0 {
			d.Why += ". A file that it asked for is there by now; restart the computer so that it is read"
		}
	}
}

// blocked returns the file that keeps a module from being loaded by itself.
func blocked(f fsx.FS, module string) string {
	re := regexp.MustCompile(`(?m)^\s*blacklist\s+` + regexp.QuoteMeta(module) + `\s*$`)
	for _, dir := range []string{"/etc/modprobe.d", "/run/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"} {
		for _, p := range f.Glob(dir + "/*.conf") {
			if re.MatchString(strings.ReplaceAll(f.ReadString(p), "-", "_")) || re.MatchString(f.ReadString(p)) {
				return p
			}
		}
	}
	return ""
}

func hasFirmware(f fsx.FS, name string) bool {
	if strings.Contains(name, "..") {
		return false
	}
	for _, dir := range []string{"/lib/firmware/updates/", "/lib/firmware/"} {
		for _, end := range []string{"", ".xz", ".zst"} {
			if f.Exists(dir + name + end) {
				return true
			}
		}
	}
	return false
}

// offer adds the fitting packages.
func (v *View) offer(ctx context.Context, run execx.Runner, f fsx.FS, t table, lost map[string][]string) {
	files := map[string][]string{} // firmware that a module names
	ofModule := func(m string) []string {
		l, ok := files[m]
		if !ok {
			r, err := run.Run(ctx, execx.Cmd{Name: "modinfo", Args: []string{"-F", "firmware", "-k", v.Kernel, "--", m}})
			if err == nil {
				l = strings.Fields(r.Stdout)
			}
			files[m] = l
		}
		return l
	}
	names := map[string]bool{}
	want := make([][]string, len(v.Devices))
	for i, d := range v.Devices {
		var l []string
		add := func(n string) {
			if n != "" && !slices.Contains(l, n) {
				l, names[n] = append(l, n), true
			}
		}
		for _, m := range d.Missing {
			add(t.ofFile(m))
		}
		if len(l) == 0 && d.State != Unneeded {
			for _, a := range d.Alias {
				for _, n := range t.ofDevice(a) {
					add(n)
				}
			}
			if len(l) == 0 {
				for _, m := range append(strings.Fields(d.Module), d.Fits...) {
					for _, x := range ofModule(m) {
						add(t.ofFile(x))
					}
				}
			}
		}
		want[i] = l
	}
	for _, l := range lost {
		for _, m := range l {
			if !slices.ContainsFunc(v.Other, func(x Lost) bool { return x.File == m }) {
				n := t.ofFile(m)
				v.Other = append(v.Other, Lost{File: m, Package: Package{Name: n}})
				names[n] = true
			}
		}
	}
	slices.SortFunc(v.Other, func(a, b Lost) int { return strings.Compare(a.File, b.File) })
	delete(names, "")
	if len(names) == 0 {
		return
	}
	const whole = "linux-firmware" // before Ubuntu 26.04 everything was in it
	ask := []string{whole}
	for n := range names {
		ask = append(ask, n)
	}
	slices.Sort(ask)
	found, err := packages.APT{Run: run, FS: f}.Policies(ctx, ask...)
	if err != nil {
		found = nil
	}
	of := func(n string) Package {
		p := found[n]
		if w := found[whole]; v.Family == "ubuntu" && p.Candidate == "" && p.Installed == "" && strings.HasPrefix(n, whole) {
			n, p = whole, w
		}
		return Package{Name: n, Installed: p.Installed != "", Available: p.Candidate != ""}
	}
	for i := range v.Devices {
		for _, n := range want[i] {
			if p := of(n); !slices.Contains(v.Devices[i].Packages, p) {
				v.Devices[i].Packages = append(v.Devices[i].Packages, p)
			}
		}
	}
	for i := range v.Other {
		if n := v.Other[i].Package.Name; n != "" {
			v.Other[i].Package = of(n)
		}
	}
}

// Title returns what to call a device.
func (d Device) Title() string {
	if d.Name != "" {
		return d.Name
	}
	return d.Class + " " + path.Base(d.Slot) + " (" + d.ID + ")"
}

package hardware

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/packages"
)

// Steps that must come first before a driver of NVIDIA can be installed.
const (
	NeedsComponent = "non-free"              // switch on this part of Debian
	NeedsTool      = "ubuntu-drivers-common" // install this package of Ubuntu
	NeedsKey       = "key"                   // Secure Boot must accept own modules
	NeedsLists     = "lists"                 // refresh the package lists
)

// Card is a graphics card.
type Card struct {
	Device
	Nvidia bool `json:"nvidia,omitempty"`
	// Screen is set if the firmware of the computer uses it for the screen.
	Screen bool `json:"screen,omitempty"`
	// Mesa are the packages for 3D graphics with the free drivers.
	Mesa []Package `json:"mesa,omitempty"`
}

// Choice is a driver that can be installed.
type Choice struct {
	Package string `json:"package"`
	// With are the other packages that are named in the installation: modules
	// or what is needed to build them.
	With []string `json:"with,omitempty"`
	// Built is set if the module is built on this computer.
	Built bool `json:"built,omitempty"`
}

// GraphicsView is the state of the graphics drivers.
type GraphicsView struct {
	Family     string `json:"family"`
	Kernel     string `json:"kernel"`
	Cards      []Card `json:"cards"`
	SecureBoot bool   `json:"secure_boot"`
	// Installed is the package of a driver of NVIDIA, with its version.
	Installed string `json:"installed,omitempty"`
	Version   string `json:"version,omitempty"`
	// Foreign says who made the installed driver if not the distribution.
	Foreign string  `json:"foreign,omitempty"`
	Choice  *Choice `json:"choice,omitempty"`
	// Needs is the step that must come before Choice, or before one can be
	// found.
	Needs string `json:"needs,omitempty"`
	// Problem is why there is no suitable driver.
	Problem string  `json:"problem,omitempty"`
	Record  *Record `json:"record,omitempty"`
}

// Nvidia returns the first card of NVIDIA.
func (v GraphicsView) Nvidia() (Card, bool) {
	for _, c := range v.Cards {
		if c.Nvidia {
			return c, true
		}
	}
	return Card{}, false
}

var (
	// driverRE finds the package that stands for a whole driver.
	driverRE  = regexp.MustCompile(`^(nvidia-driver|nvidia-driver-[0-9]+(-server)?(-open)?|nvidia-tesla-[0-9]+-driver|nvidia-open(-[0-9]+)?)$`)
	flavourRE = regexp.MustCompile(`^[0-9][^-]*(?:-[0-9]+)?-(.+)$`)
)

// SecureBoot reports whether the firmware only starts signed code.
func SecureBoot(f fsx.FS) bool {
	for _, p := range f.Glob("/sys/firmware/efi/efivars/SecureBoot-*") {
		b, err := f.ReadFile(p)
		return err == nil && len(b) == 5 && b[4] == 1
	}
	return false
}

// ReadGraphics examines the graphics cards and their drivers.
func ReadGraphics(ctx context.Context, run execx.Runner, f fsx.FS) (GraphicsView, error) {
	h, err := Read(ctx, run, f)
	if err != nil {
		return GraphicsView{}, err
	}
	v := GraphicsView{Family: h.Family, Kernel: h.Kernel, SecureBoot: SecureBoot(f)}
	r, ok, err := readRecord(f)
	if err != nil {
		return v, err
	}
	if ok {
		v.Record = &r
	}
	a := packages.APT{Run: run, FS: f}
	have, err := a.Installed(ctx)
	if err != nil {
		return v, err
	}
	pol, err := a.Policies(ctx, "libgl1-mesa-dri", "mesa-vulkan-drivers", "nvidia-driver", "ubuntu-drivers-common")
	if err != nil {
		return v, err
	}
	for _, d := range h.Of(Graphics) {
		c := Card{Device: d, Nvidia: strings.HasPrefix(d.ID, "10de:"), Screen: f.ReadString(d.dir()+"/boot_vga") == "1"}
		if !c.Nvidia && (strings.HasPrefix(d.ID, "8086:") || strings.HasPrefix(d.ID, "1002:")) {
			for _, n := range []string{"libgl1-mesa-dri", "mesa-vulkan-drivers"} {
				c.Mesa = append(c.Mesa, Package{Name: n, Installed: pol[n].Installed != "", Available: pol[n].Candidate != ""})
			}
		}
		v.Cards = append(v.Cards, c)
	}
	v.installed(ctx, run, f, have)
	card, ok := v.Nvidia()
	if !ok || v.Installed != "" || v.Foreign != "" {
		return v, nil
	}
	if f.ReadString("/proc/sys/kernel/arch") != "" && f.ReadString("/proc/sys/kernel/arch") != "x86_64" {
		v.Problem = "DAST installs this driver only on computers with the architecture amd64"
		return v, nil
	}
	if v.Family == "ubuntu" {
		err = v.ubuntu(ctx, run, have, pol)
	} else {
		err = v.debian(f, card, pol["nvidia-driver"])
	}
	if err == nil && v.SecureBoot && v.Choice != nil && v.Choice.Built {
		var s string
		if s, err = KeyState(ctx, run, f); s != KeyKnown {
			v.Needs = NeedsKey
		}
	}
	return v, err
}

// installed finds a driver of NVIDIA that is there already, and its maker.
func (v *GraphicsView) installed(ctx context.Context, run execx.Runner, f fsx.FS, have map[string]packages.Installed) {
	var names []string
	for n, i := range have {
		if driverRE.MatchString(n) && i.Ready() {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		if f.Exists("/usr/bin/nvidia-uninstall") || slices.ContainsFunc(v.Cards, func(c Card) bool { return c.Driver == "nvidia" }) {
			v.Foreign = "a program that is not a package"
		}
		return
	}
	slices.Sort(names)
	v.Installed, v.Version = names[0], have[names[0]].Version
	r, err := run.Run(ctx, execx.Cmd{Name: "dpkg-query", Args: []string{"-W", "-f=${Maintainer}", "--", v.Installed}})
	v.Foreign = maker(strings.TrimSpace(r.Stdout), v.Version, err)
}

// maker returns who made a package, "" for the distribution.
func maker(maintainer, version string, err error) string {
	own := strings.Contains(maintainer, "Debian") || strings.Contains(maintainer, "debian.org") || strings.HasPrefix(maintainer, "Ubuntu")
	switch {
	case err != nil || maintainer == "":
		return "an unknown source"
	case strings.Contains(version, "~gpu") || strings.Contains(version, "ppa"):
		return "an additional repository (PPA)"
	case !own:
		name, _, _ := strings.Cut(maintainer, " <")
		return name
	}
	return ""
}

// debian knows from a table what the driver in Debian 13 supports.
func (v *GraphicsView) debian(f fsx.FS, card Card, p packages.Policy) error {
	t, err := readTable("debian-nvidia.txt")
	if err != nil {
		return err
	}
	id := strings.ReplaceAll(card.ID, ":", "")
	i := slices.IndexFunc(t, func(x pair) bool { return x.what == id })
	switch {
	case i < 0:
		v.Problem = "the driver in Debian 13 does not know this card; it is probably newer than the driver. The free driver nouveau may operate it"
		return nil
	case t[i].pkg == "old":
		v.Problem = "the card is too old for the drivers in Debian 13. The free driver nouveau operates it"
		return nil
	case p.Candidate == "":
		v.Needs = NeedsComponent
		return nil
	case !strings.HasPrefix(p.Candidate, "550."):
		v.Problem = "the repositories offer version " + p.Candidate + " of the driver, and DAST knows only which cards version 550 of Debian 13 supports"
		return nil
	}
	c := &Choice{Package: t[i].pkg, Built: true}
	for _, k := range startable(f, v.Kernel) {
		c.With = append(c.With, "linux-headers-"+k)
	}
	if m := flavourRE.FindStringSubmatch(v.Kernel); m != nil {
		// Brings the headers for every later kernel too.
		c.With = append(c.With, "linux-headers-"+m[1])
	}
	v.Choice = c
	return nil
}

// ubuntu asks the tool of the distribution.
func (v *GraphicsView) ubuntu(ctx context.Context, run execx.Runner, have map[string]packages.Installed, pol map[string]packages.Policy) error {
	if i := have[NeedsTool]; !i.Ready() {
		v.Needs = NeedsTool
		if pol[NeedsTool].Candidate == "" {
			v.Needs = NeedsLists
		}
		return nil
	}
	r, err := run.Run(ctx, execx.Cmd{Name: "ubuntu-drivers", Args: []string{"list", "--recommended"}})
	if err != nil {
		return fmt.Errorf("ubuntu-drivers: %w", err)
	}
	for _, l := range strings.Split(r.Stdout, "\n") {
		x := strings.Fields(strings.ReplaceAll(l, ",", " "))
		if len(x) == 0 || !driverRE.MatchString(x[0]) {
			continue
		}
		c := &Choice{Package: x[0], Built: true}
		if len(x) > 1 && strings.HasPrefix(x[1], "linux-modules-nvidia-") {
			// The module is ready and signed by Ubuntu. The running kernel
			// gets it too, in case it is started again.
			c.Built, c.With = false, []string{x[1]}
			n := "linux-modules-" + strings.TrimPrefix(strings.Replace(x[0], "nvidia-driver-", "nvidia-", 1), "linux-modules-") + "-" + v.Kernel
			if p, err := (packages.APT{Run: run}).Policies(ctx, n); err == nil && p[n].Candidate != "" {
				c.With = append(c.With, n)
			}
		}
		if c.Built {
			v.Problem = "Ubuntu has no ready module of " + c.Package + " for this kernel"
			return nil
		}
		v.Choice = c
		return nil
	}
	v.Problem = "ubuntu-drivers recommends no driver of NVIDIA for this card"
	return nil
}

// startable returns the running kernel and the newest one, which starts next.
func startable(f fsx.FS, running string) []string {
	l := kernels(f)
	out := []string{running}
	if n := len(l); n > 0 && l[n-1] != running {
		out = append(out, l[n-1])
	}
	return out
}

// kernels returns the installed kernels, the newest last.
func kernels(f fsx.FS) (out []string) {
	for _, p := range f.Glob("/boot/vmlinuz-*") {
		out = append(out, strings.TrimPrefix(p, "/boot/vmlinuz-"))
	}
	slices.SortFunc(out, compareRelease)
	return
}

var numberRE = regexp.MustCompile(`[0-9]+|[^0-9]+`)

// compareRelease orders the versions of kernels by their numbers.
func compareRelease(a, b string) int {
	x, y := numberRE.FindAllString(a, -1), numberRE.FindAllString(b, -1)
	for i := range min(len(x), len(y)) {
		n, e1 := strconv.Atoi(x[i])
		m, e2 := strconv.Atoi(y[i])
		if e1 == nil && e2 == nil && n != m {
			return n - m
		}
		if c := strings.Compare(x[i], y[i]); c != 0 && (e1 != nil || e2 != nil) {
			return c
		}
	}
	return len(x) - len(y)
}

// hasModule checks that a kernel has a module of NVIDIA, and that Secure Boot
// will accept it.
func hasModule(ctx context.Context, run execx.Runner, f fsx.FS, kernel string) error {
	// Debian calls the file nvidia-current or nvidia-tesla-535.
	var errs []error
	for _, m := range []string{"nvidia", "nvidia-current", "nvidia-tesla-535-current", "nvidia-current-open"} {
		r, err := run.Run(ctx, execx.Cmd{Name: "modinfo", Args: []string{"-F", "vermagic", "-k", kernel, "--", m}})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(r.Stdout), kernel+" ") {
			return fmt.Errorf("the module of the driver does not belong to the kernel %s", kernel)
		}
		if SecureBoot(f) {
			s, err := run.Run(ctx, execx.Cmd{Name: "modinfo", Args: []string{"-F", "signer", "-k", kernel, "--", m}})
			if err != nil || strings.TrimSpace(s.Stdout) == "" {
				return errors.Join(err, fmt.Errorf("the module of the driver for the kernel %s is not signed, so Secure Boot would refuse it", kernel))
			}
		}
		return nil
	}
	return fmt.Errorf("the kernel %s has no module of the driver: %w", kernel, errs[0])
}

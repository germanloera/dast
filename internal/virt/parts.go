package virt

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// The parts of a machine that DAST can set. They are the same for a new
// machine and for one that is changed.

// CPUParams are the processors.
type CPUParams struct {
	Count int `json:"count"`
	// Max is how many it can get while it runs, 0 for Count.
	Max     int `json:"max,omitempty"`
	Sockets int `json:"sockets,omitempty"`
	Cores   int `json:"cores,omitempty"`
	Threads int `json:"threads,omitempty"`
	// Pin names processors of this computer, such as 2-5. As many as the
	// machine has are bound one to one. Keep leaves old bindings alone.
	Pin string `json:"pin,omitempty"`
	// Model is Same, Similar or "" to leave it as it is.
	Model string `json:"model,omitempty"`
}

// Keep leaves a value as it is.
const Keep = "keep"

// Kinds of processors for a machine.
const (
	Same    = "host-passthrough" // exactly that of this computer
	Similar = "host-model"       // named, so that other computers can imitate it
)

func (p *CPUParams) check(h Host) error {
	if p.Max == 0 {
		p.Max = p.Count
	}
	if p.Count < 1 || p.Max < p.Count || p.Max > 255 {
		return errors.New("a machine has 1 to 255 processors, and at least as many at most")
	}
	if p.Sockets == 0 && p.Cores == 0 && p.Threads == 0 {
		// Some systems count sockets and refuse more than two.
		p.Sockets, p.Cores, p.Threads = 1, p.Max, 1
	}
	if p.Sockets < 1 || p.Cores < 1 || p.Threads < 1 || p.Sockets*p.Cores*p.Threads != p.Max {
		return fmt.Errorf("sockets x cores x threads must give %d, the largest number of processors", p.Max)
	}
	if p.Model != "" && p.Model != Same && p.Model != Similar {
		return fmt.Errorf("unknown kind of processor %q", cut(clean(p.Model), 30))
	}
	if p.Pin == "" || p.Pin == Keep {
		return nil
	}
	l := numbers(p.Pin)
	if len(l) == 0 || strings.Trim(p.Pin, "0123456789,-") != "" {
		return errors.New("write the processors as 2-5 or 0,2,4")
	}
	for _, n := range l {
		if !slices.Contains(h.CPUs, n) {
			return fmt.Errorf("this computer has no processor %d", n)
		}
	}
	return nil
}

func (p CPUParams) set(d *node) error {
	if d.at("cpu/numa") != nil || d.at("vcpus") != nil {
		return errors.New("the machine assigns its processors in a way that DAST does not know (numa or vcpus)")
	}
	v := d.need("vcpu")
	v.put(strconv.Itoa(p.Max))
	if v.unset("current"); p.Count != p.Max {
		v.set("current", strconv.Itoa(p.Count))
	}
	c := d.need("cpu")
	if p.Model != "" {
		c.attr, c.kids = nil, nil
		c.set("mode", p.Model).set("check", "none")
		if p.Model == Same {
			c.set("migratable", "on")
		}
	}
	t := c.need("topology")
	t.attr = nil
	t.set("sockets", strconv.Itoa(p.Sockets)).set("dies", "1").set("cores", strconv.Itoa(p.Cores)).set("threads", strconv.Itoa(p.Threads))
	if p.Pin == Keep {
		return nil
	}
	v.unset("cpuset")
	if t := d.at("cputune"); t.drop("vcpupin", nil) > 0 && t.canon() == "<cputune/>" {
		d.drop("cputune", nil)
	}
	l := numbers(p.Pin)
	if len(l) == p.Max {
		for i, n := range l {
			d.need("cputune").add(elem("vcpupin", "vcpu", strconv.Itoa(i), "cpuset", strconv.Itoa(n)))
		}
	} else if len(l) > 0 {
		v.set("cpuset", p.Pin)
	}
	return nil
}

func (p CPUParams) words() string {
	s := fmt.Sprint(p.Count)
	if p.Max != p.Count {
		s += fmt.Sprintf(", up to %d while it runs", p.Max)
	}
	s += fmt.Sprintf(" (%d x %d x %d)", p.Sockets, p.Cores, p.Threads)
	if p.Pin != "" && p.Pin != Keep {
		s += ", bound to " + p.Pin
	}
	return s
}

// MemoryParams is the memory in bytes.
type MemoryParams struct {
	Size int64 `json:"size"`
	// Max is how far it can grow while it runs, 0 for Size.
	Max     int64 `json:"max,omitempty"`
	Balloon bool  `json:"balloon,omitempty"`
	Huge    bool  `json:"huge,omitempty"`
}

func (p *MemoryParams) check(h Host, t *task, taken int64) error {
	if p.Max == 0 {
		p.Max = p.Size
	}
	const m = 1 << 20
	switch {
	case p.Size < 64*m || p.Size%m != 0 || p.Max%m != 0 || p.Max < p.Size || p.Max > 16<<40:
		return errors.New("the memory must be at least 64 MiB, and the largest amount not smaller")
	case p.Max > p.Size && !p.Balloon:
		return errors.New("only with a balloon can the machine get more memory while it runs")
	case p.Huge && !slices.ContainsFunc(h.Hugepages, func(x Hugepage) bool { return p.Max%x.Size == 0 }):
		return errors.New("this computer has set no large pages aside, or their size does not fit. The kernel setting vm.nr_hugepages does this")
	}
	// The balloon takes memory away only after the system in the machine has
	// started, so all of it can be needed at first.
	return enough(h, t, p.Max, taken, p.Huge)
}

func (p MemoryParams) set(d *node) error {
	if d.at("maxMemory") != nil || d.at("cpu/numa") != nil {
		return errors.New("the machine divides its memory in a way that DAST does not know (numa or maxMemory)")
	}
	for k, v := range map[string]int64{"memory": p.Max, "currentMemory": p.Size} {
		n := d.need(k)
		n.put(strconv.FormatInt(v>>10, 10))
		n.set("unit", "KiB")
		n.unset("dumpCore")
	}
	b := d.need("devices").need("memballoon")
	switch {
	case !p.Balloon:
		b.attr, b.kids = nil, nil
		b.set("model", "none")
	case b.get("model") == "none" || b.get("model") == "":
		b.attr, b.kids = nil, nil
		b.set("model", "virtio")
		b.with(elem("stats", "period", "5"))
	}
	if p.Huge {
		d.need("memoryBacking").need("hugepages")
	} else if m := d.at("memoryBacking"); m != nil {
		if m.drop("hugepages", nil); m.canon() == "<memoryBacking/>" {
			d.drop("memoryBacking", nil)
		}
	}
	return nil
}

func (p MemoryParams) words() string {
	s := ui.Bytes(uint64(p.Size))
	if p.Max != p.Size {
		s += ", up to " + ui.Bytes(uint64(p.Max)) + " while it runs"
	}
	if p.Huge {
		s += ", in large pages"
	}
	if !p.Balloon {
		s += ", fixed"
	}
	return s
}

// Kinds of screens.
const (
	NoScreen = "none"
	VNC      = "vnc"
	SPICE    = "spice"
)

// ScreenParams is how the screen of a machine can be seen.
type ScreenParams struct {
	Type string `json:"type"` // none, vnc or spice
	// Listen is an address of this computer; "" is only this computer.
	Listen string `json:"listen,omitempty"`
	// Password is needed if others reach it. Keep leaves the old one.
	Password string `json:"password,omitempty"`
	Keep     bool   `json:"keep,omitempty"`
}

// ValidScreenPassword checks the password of a screen.
func ValidScreenPassword(kind, s string) error {
	most := 60
	if kind == VNC {
		most = 8 // VNC ignores the rest, which would only pretend to be safe
	}
	if len(s) < 6 || len(s) > most {
		return fmt.Errorf("use 6 to %d characters", most)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == ',' }) {
		return errors.New("use letters, digits and signs other than space and comma")
	}
	return nil
}

func (p *ScreenParams) check(ctx context.Context, env *operation.Env, t *task) error {
	switch p.Type {
	case NoScreen:
		if p.Listen != "" || p.Password != "" {
			return errors.New("without a screen there is no address and no password")
		}
		return nil
	case VNC, SPICE:
	default:
		return fmt.Errorf("unknown screen %q", cut(clean(p.Type), 20))
	}
	if p.Listen == "" {
		p.Listen = "127.0.0.1"
	}
	a, err := netip.ParseAddr(p.Listen)
	if err != nil || a.Zone() != "" {
		return fmt.Errorf("%q is not an address", cut(clean(p.Listen), 60))
	}
	if p.Password != "" {
		if err := ValidScreenPassword(p.Type, p.Password); err != nil {
			return fmt.Errorf("password: %w", err)
		}
	}
	if a.IsLoopback() {
		return nil
	}
	if p.Password == "" && !p.Keep {
		return errors.New("a screen that others can reach needs a password")
	}
	if !a.IsUnspecified() {
		r, err := env.Run.Run(ctx, execx.Cmd{Name: "ip", Args: []string{"-o", "addr", "show"}})
		if err != nil {
			return err
		}
		if !strings.Contains(r.Stdout, " "+a.String()+"/") {
			return fmt.Errorf("%s is not an address of this computer", a)
		}
	}
	t.warn("others in the network can reach the screen of the machine. The connection is not encrypted, so they could watch it and read the password on the way. An SSH tunnel to a screen that only this computer reaches is safer")
	return nil
}

// there tells whether the machine has this screen already.
func (p ScreenParams) there(d *node) bool {
	l := d.all("devices/graphics")
	if p.Type == NoScreen || len(l) != 1 {
		return p.Type == NoScreen && len(l) == 0
	}
	g, pw := l[0], l[0].get("passwd")
	return g.get("type") == p.Type && g.get("listen") == p.Listen && g.get("autoport") == "yes" && g.get("socket") == "" &&
		(p.Password == pw || p.Password == "" && p.Keep)
}

func (p ScreenParams) set(d *node) error {
	if p.there(d) {
		return nil
	}
	v := d.need("devices")
	var old *node
	v.drop("graphics", func(n *node) bool {
		k := n.get("type")
		if k == p.Type {
			old = n
		}
		return k == VNC || k == SPICE || k == "rdp"
	})
	if p.Type != SPICE {
		v.drop("channel", func(n *node) bool { return n.get("type") == "spicevmc" || n.get("type") == "spiceport" })
		v.drop("redirdev", func(n *node) bool { return n.get("type") == "spicevmc" })
		v.drop("audio", func(n *node) bool { return n.get("type") == SPICE })
	}
	if p.Type == NoScreen {
		return nil
	}
	g := elem("graphics", "type", p.Type, "autoport", "yes")
	if old != nil {
		g = old
		g.unset("port")
		g.unset("tlsPort")
		g.set("autoport", "yes")
	}
	if g.unset("socket"); p.Password != "" {
		g.set("passwd", p.Password)
	} else if !p.Keep {
		g.unset("passwd")
	}
	if g.get("passwd") == "" {
		a, err := netip.ParseAddr(p.Listen)
		if err != nil || !a.IsLoopback() {
			return errors.New("a screen that others can reach needs a password")
		}
	}
	g.set("listen", p.Listen)
	g.drop("listen", nil)
	g.add(elem("listen", "type", "address", "address", p.Listen))
	v.add(g)
	if k := v.at("video/model").get("type"); k == "" || k == "none" {
		v.drop("video", nil)
		// Every system has a driver for it.
		k = "vga"
		if d.at("os/type").get("arch") == "aarch64" {
			k = "virtio"
		}
		v.add(elem("video").with(elem("model", "type", k)))
	}
	if v.at("input") == nil {
		v.add(elem("input", "type", "tablet", "bus", "usb"))
	}
	return nil
}

func (p ScreenParams) words() string {
	if p.Type == NoScreen {
		return "none"
	}
	s := strings.ToUpper(p.Type) + " at " + p.Listen
	if p.Password != "" {
		s += ", with a password"
	} else if p.Keep {
		s += ", the password stays as it is"
	}
	return s
}

// NICParams is a network card.
type NICParams struct {
	Network string `json:"network,omitempty"` // name of a virtual network
	Bridge  string `json:"bridge,omitempty"`  // or a bridge of this computer
	VLAN    int    `json:"vlan,omitempty"`
	MAC     string `json:"mac,omitempty"`
	// Plain uses a card that every system knows, instead of a fast one.
	Plain bool `json:"plain,omitempty"`
}

func (p *NICParams) check(ctx context.Context, env *operation.Env, c client, nets []Network, ms []Machine, t *task) error {
	if (p.Network == "") == (p.Bridge == "") {
		return errors.New("a network card needs a virtual network or a bridge")
	}
	if p.Bridge != "" {
		if err := checkBridge(ctx, env, c, nets, p.Bridge, p.VLAN); err != nil {
			return err
		}
	} else {
		i := slices.IndexFunc(nets, func(n Network) bool { return n.Name == p.Network })
		switch {
		case i < 0:
			return fmt.Errorf("there is no network %q", cut(clean(p.Network), 60))
		case p.VLAN != 0:
			return errors.New("a VLAN belongs to a bridge or to the network itself")
		case !nets[i].Active:
			t.warn("the network %s is switched off. The machine cannot start without it", p.Network)
		}
		t.state(nets[i].UUID)
	}
	if p.MAC == "" {
		p.MAC = newMAC()
	}
	p.MAC = strings.ToLower(p.MAC)
	if err := ValidMAC(p.MAC); err != nil {
		return err
	}
	for _, m := range ms {
		for _, l := range [][]NIC{m.Next.NICs, m.Current().NICs} {
			if slices.ContainsFunc(l, func(n NIC) bool { return strings.EqualFold(n.MAC, p.MAC) }) {
				return fmt.Errorf("the machine %s already has the address %s", m.Name, p.MAC)
			}
		}
	}
	return nil
}

func (p NICParams) node() *node {
	model := "virtio"
	if p.Plain {
		model = "e1000e"
	}
	n := elem("interface", "type", "network").with(elem("mac", "address", p.MAC), elem("source", "network", p.Network))
	if p.Bridge != "" {
		n = elem("interface", "type", "bridge").with(elem("mac", "address", p.MAC), elem("source", "bridge", p.Bridge))
		if p.VLAN > 0 {
			n.with(elem("vlan").with(elem("tag", "id", strconv.Itoa(p.VLAN))))
		}
	}
	return n.with(elem("model", "type", model))
}

func (p NICParams) words() string {
	s := "in the network " + p.Network
	if p.Bridge != "" {
		s = "at the bridge " + p.Bridge
	}
	if p.VLAN > 0 {
		s += fmt.Sprintf(", VLAN %d", p.VLAN)
	}
	if p.Plain {
		s += ", Intel card"
	}
	return s
}

// diskNode describes a disk. Volumes of LVM are devices, all others files.
func diskNode(device, p, format, target, bus string, block bool) *node {
	kind, attr := "file", "file"
	if block {
		kind, attr = "block", "dev"
	}
	d := elem("driver", "name", "qemu", "type", format)
	if device == "disk" {
		d.set("discard", "unmap")
		if block {
			d.set("cache", "none").set("io", "native")
		}
	}
	n := elem("disk", "type", kind, "device", device).with(d)
	if p != "" {
		n.with(elem("source", attr, p))
	}
	n.with(elem("target", "dev", target, "bus", bus))
	if device == "cdrom" {
		n.with(elem("readonly"))
	}
	return n
}

// target finds the next free name for a disk.
func target(d *node, bus string) string {
	prefix := map[string]string{"virtio": "vd", "ide": "hd"}[bus]
	if prefix == "" {
		prefix = "sd"
	}
	used := map[string]bool{}
	for _, t := range d.all("devices/disk/target") {
		used[t.get("dev")] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		if s := prefix + string(c); !used[s] {
			return s
		}
	}
	return prefix + "aa"
}

// isBlock tells whether a path is a device.
func (c client) isBlock(p string) bool {
	id, err := identity(c.env.FS, p)
	return err == nil && strings.HasPrefix(id, "device ")
}

// Starting points of a machine, for its order.
const (
	BootDisk = "disk"
	BootCD   = "cdrom"
	BootNet  = "network"
)

// setOrder gives each device a place. The names are those of disks (vda) or
// the addresses of network cards. Kinds mean all devices of the kind.
func setOrder(d *node, order []string) error {
	d.at("os").drop("boot", nil)
	n := 0
	give := func(x *node) {
		n++
		x.drop("boot", nil)
		x.add(elem("boot", "order", strconv.Itoa(n)))
	}
	disks, cards := d.all("devices/disk"), d.all("devices/interface")
	for _, l := range [][]*node{disks, cards, d.all("devices/hostdev"), d.all("devices/redirdev")} {
		for _, x := range l {
			x.drop("boot", nil)
		}
	}
	done := map[*node]bool{}
	for _, o := range order {
		found := false
		for _, x := range disks {
			kind := orElse(x.get("device"), "disk")
			if kind == "disk" && x.at("readonly") != nil {
				kind = "" // nobody starts from the data for cloud-init
			}
			if !done[x] && (o == x.at("target").get("dev") || o == kind) {
				give(x)
				done[x], found = true, true
			}
		}
		for _, x := range cards {
			if !done[x] && (strings.EqualFold(o, x.at("mac").get("address")) || o == BootNet) {
				give(x)
				done[x], found = true, true
			}
		}
		if !found && o != BootDisk && o != BootCD && o != BootNet {
			return fmt.Errorf("the machine has no device %q to start from", cut(clean(o), 40))
		}
	}
	return nil
}

// variables makes the file with the settings of a UEFI firmware. In qcow2
// they can be kept by snapshots of a running machine.
func (c client) variables(ctx context.Context, f Firmware, to string) (string, error) {
	if _, err := c.env.FS.Lstat(to); err == nil {
		return "", fmt.Errorf("%s is there already", to)
	}
	if _, err := c.img(ctx, "convert", "-f", "raw", "-O", "qcow2", f.Vars, to); err != nil {
		_ = os.Remove(c.env.FS.Host(to)) // half of it
		return "", err
	}
	id, err := identity(c.env.FS, to)
	if err != nil {
		return "", err
	}
	return id, chmod(c.env.FS, to, 0o600)
}

// unmake deletes a file if it is still the one that this run made. Libvirt's own
// directories belong to the user of QEMU, where fsx.FS.Remove refuses to work.
func unmake(f fsx.FS, p, id string) error {
	if now, err := identity(f, p); err != nil || now != id {
		return nil
	}
	return os.Remove(f.Host(p))
}

// varsName finds a free name for such a file.
func (c client) varsName(name string) string {
	for i := 0; ; i++ {
		p := path.Join(nvramDir, name+"_VARS"+map[bool]string{false: fmt.Sprintf("-%d", i)}[i == 0]+".qcow2")
		if _, err := c.env.FS.Lstat(p); err != nil {
			return p
		}
	}
}

// setFirmware writes the firmware. It names the files itself: if libvirt
// chooses, it wants the old format for the settings.
func setFirmware(d *node, kind string, f Firmware, vars string) {
	o := d.at("os")
	o.unset("firmware")
	for _, x := range []string{"firmware", "loader", "nvram"} {
		o.drop(x, nil)
	}
	if smm := d.at("features/smm"); smm != nil && kind != Secure {
		d.at("features").drop("smm", nil)
	}
	if kind == BIOS {
		return
	}
	l := elem("loader", "readonly", "yes", "type", "pflash").put(f.Code)
	if kind == Secure {
		l.set("secure", "yes")
		d.need("features").need("smm").set("state", "on")
	}
	o.add(l)
	o.add(elem("nvram", "format", "qcow2").put(vars))
}

func setTPM(d *node, on bool, arch string) {
	v := d.need("devices")
	v.drop("tpm", nil)
	if on {
		model := "tpm-crb"
		if arch == "aarch64" {
			model = "tpm-tis"
		}
		v.add(elem("tpm", "model", model).with(elem("backend", "type", "emulator", "version", "2.0")))
	}
}

// able asks libvirt what QEMU can do here.
func (c client) able(ctx context.Context, h Host, screen string, tpm bool) error {
	n, err := c.xml(ctx, "domcapabilities", "--arch", h.Arch)
	if err != nil {
		return err
	}
	if screen == NoScreen || screen == "" {
		screen = ""
	} else if !capable(n, "devices/graphics", "type", screen) {
		return fmt.Errorf("QEMU has no %s here. On Debian and Ubuntu it is in the package qemu-system-modules-spice", strings.ToUpper(screen))
	}
	if tpm && (!h.TPM || !capable(n, "devices/tpm", "backendModel", "emulator")) {
		return errors.New("the imitated TPM is not installed (swtpm). Install it first (Install more)")
	}
	return nil
}

func capable(n *node, at, enum, value string) bool {
	for _, e := range n.all(at + "/enum") {
		if e.get("name") == enum {
			return slices.ContainsFunc(e.all("value"), func(v *node) bool { return v.value("") == value })
		}
	}
	return false
}

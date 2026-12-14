package virt

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// DiskParams is a disk for a machine: a new one, a copy or one that exists.
type DiskParams struct {
	// Path is an existing file or device that the machine will use itself.
	Path string `json:"path,omitempty"`
	// The others describe a new disk in a pool.
	Pool   string `json:"pool,omitempty"`
	Name   string `json:"name,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Format string `json:"format,omitempty"`
	// From is a file whose content is copied into the new disk.
	From string `json:"from,omitempty"`
	// Plain connects it as SATA, which every system knows.
	Plain bool `json:"plain,omitempty"`
}

// CreateParams describes a new machine.
type CreateParams struct {
	Name      string       `json:"name"`
	System    string       `json:"system,omitempty"`
	CPU       CPUParams    `json:"cpu"`
	Memory    MemoryParams `json:"memory"`
	Disks     []DiskParams `json:"disks,omitempty"`
	ISO       string       `json:"iso,omitempty"`
	Cloud     *Cloud       `json:"cloud,omitempty"`
	Firmware  string       `json:"firmware"`
	TPM       bool         `json:"tpm,omitempty"`
	NICs      []NICParams  `json:"nics,omitempty"`
	Screen    ScreenParams `json:"screen"`
	Serial    bool         `json:"serial,omitempty"`
	Boot      []string     `json:"boot,omitempty"`
	Autostart bool         `json:"autostart,omitempty"`
	Start     bool         `json:"start,omitempty"`
}

// newDisk checks a disk and plans the steps that make it. place learns where
// it is only when it was made.
func (c client) newDisk(ctx context.Context, t *task, pools map[string]*Pool, p DiskParams, place func(made, string)) error {
	if p.Path != "" {
		if p.Pool != "" || p.From != "" || p.Size != 0 {
			return errors.New("an existing disk has its size and place already")
		}
		real, i, err := c.source(ctx, p.Path)
		if err != nil {
			return err
		}
		if i.Backing != "" {
			return fmt.Errorf("%s needs the file %s. DAST does not use such a disk", p.Path, clean(i.Backing))
		}
		if err := c.free(ctx, real, Machine{}); err != nil {
			return err
		}
		if err := reachable(ctx, c.env, real); err != nil {
			return err
		}
		t.change("disk", "use", "%s, %s, %s", real, ui.Bytes(uint64(i.Size)), i.Format)
		t.warn("libvirt gives %s to the user of QEMU while the machine runs", real)
		t.state(c.seen(real))
		t.step("check "+real, func(context.Context) error {
			place(made{path: real}, i.Format)
			return nil
		}, nil)
		return nil
	}
	x := pools[p.Pool]
	if x == nil {
		y, err := c.poolNamed(ctx, p.Pool)
		if err != nil {
			return err
		}
		x = &y
		pools[p.Pool] = x
	}
	format, err := formatFor(*x, p.Format)
	if err != nil {
		return err
	}
	if err := c.taken(ctx, *x, p.Name); err != nil {
		return err
	}
	if t.names[x.Name+"/"+p.Name] {
		return fmt.Errorf("two disks have the name %s", p.Name)
	}
	t.names[x.Name+"/"+p.Name] = true
	bytes, now := p.Size, int64(0)
	from, what := image{}, ""
	if p.From != "" {
		if p.From, from, err = c.source(ctx, p.From); err != nil {
			return err
		}
		if from.Backing != "" {
			return fmt.Errorf("%s needs the file %s. DAST does not copy such a disk, because its content depends on a file chosen by whoever made it", p.From, clean(from.Backing))
		}
		if bytes == 0 {
			bytes = (from.Size + 511) / 512 * 512
		}
		if bytes < from.Size {
			return fmt.Errorf("%s holds %s, so the disk cannot be smaller", p.From, ui.Bytes(uint64(from.Size)))
		}
		now, what = from.Used, ", a copy of "+p.From
		t.state(c.seen(p.From))
	}
	if err := validSize(bytes); err != nil {
		return err
	}
	if format == "raw" {
		now = bytes
	}
	if err := x.room(t, "the disk "+p.Name, now, bytes); err != nil {
		return err
	}
	x.Available -= now
	t.change("disk "+p.Name, "create", "%s, %s, in the pool %s%s", ui.Bytes(uint64(bytes)), format, x.Name, what)
	var m made
	t.step("make the disk "+p.Name, func(ctx context.Context) (err error) {
		m, err = c.newVolume(ctx, *x, p.Name, format, bytes)
		if err == nil {
			place(m, format)
		}
		return err
	}, func(ctx context.Context) error { return c.remove(ctx, m) })
	if p.From != "" {
		t.step("copy "+p.From, func(ctx context.Context) error {
			if err := c.copyDisk(ctx, p.From, from.Format, m.path, format); err != nil {
				return err
			}
			return c.sameDisk(ctx, p.From, from.Format, m.path, format)
		}, nil)
	}
	return nil
}

func create(ctx context.Context, env *operation.Env, t *task, p CreateParams) error {
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if err := c.unused(ctx, p.Name); err != nil {
		return err
	}
	h := lookHost(ctx, env)
	if h.Emulator == "" {
		return errors.New("QEMU is not installed. Install it first")
	}
	s, err := findSystem(env.FS, p.System)
	if err != nil {
		return err
	}
	id := newUUID()
	t.state(p.Name, fmt.Sprint(h.KVM))
	t.plan.Summary = "Make the machine " + p.Name
	subject := "machine " + p.Name
	t.change(subject, "create", "%s", orElse(s.Name, "for any system"))
	kind := "kvm"
	if !h.KVM {
		kind = "qemu"
		t.warn("%s. The machine runs, but extremely slowly", h.Trouble())
	} else if h.Inside != "" {
		t.warn("this computer is itself a virtual machine (%s), so its machines are slower than usual", h.Inside)
	}
	if err := p.CPU.check(h); err != nil {
		return err
	}
	if p.CPU.Count > len(h.CPUs) {
		t.warn("the machine gets more processors (%d) than this computer has (%d), which makes both slower", p.CPU.Count, len(h.CPUs))
	}
	taken, err := c.promised(ctx, "")
	if err != nil {
		return err
	}
	if err := p.Memory.check(h, t, taken); err != nil {
		return err
	}
	t.change(subject, "processors", "%s", p.CPU.words())
	t.change(subject, "memory", "%s", p.Memory.words())
	if s.Memory > p.Memory.Size {
		t.warn("%s should have at least %s of memory", s.Name, ui.Bytes(uint64(s.Memory)))
	}
	arm := h.Arch == "aarch64"
	machine := "q35"
	if arm {
		machine = "virt"
	}

	d := elem("domain", "type", kind).with(elem("name").put(p.Name), elem("uuid").put(id))
	if p.System != "" {
		d.with(elem("metadata").with(elem("libosinfo:libosinfo", "xmlns:libosinfo", "http://libosinfo.org/xmlns/libvirt/domain/1.0").with(elem("libosinfo:os", "id", p.System))))
	}
	d.with(elem("os").with(elem("type", "arch", h.Arch, "machine", machine).put("hvm")), elem("features").with(elem("acpi")))
	clock := elem("clock", "offset", "utc")
	if !arm {
		d.at("features").with(elem("apic"))
		clock.with(elem("timer", "name", "rtc", "tickpolicy", "catchup"), elem("timer", "name", "pit", "tickpolicy", "delay"), elem("timer", "name", "hpet", "present", "no"))
	}
	if s.Windows() {
		clock.set("offset", "localtime")
		clock.with(elem("timer", "name", "hypervclock", "present", "yes"))
		d.at("features").with(elem("hyperv").with(elem("relaxed", "state", "on"), elem("vapic", "state", "on"), elem("spinlocks", "state", "on", "retries", "8191")))
	}
	d.with(clock, elem("on_poweroff").put("destroy"), elem("on_reboot").put("restart"), elem("on_crash").put("destroy"))
	if p.CPU.Model == "" {
		p.CPU.Model = Same
	}
	if p.CPU.Pin == Keep {
		p.CPU.Pin = ""
	}
	if !h.KVM {
		p.CPU.Model = ""
	}
	if err := errors.Join(p.CPU.set(d), p.Memory.set(d)); err != nil {
		return err
	}
	v := d.at("devices")
	v.with(elem("emulator").put(h.Emulator), elem("controller", "type", "usb", "model", "qemu-xhci"), elem("controller", "type", "pci", "model", "pcie-root"))
	for range 12 { // free places, so that devices can be added while it runs
		v.with(elem("controller", "type", "pci", "model", "pcie-root-port"))
	}
	if p.Serial {
		v.with(elem("serial", "type", "pty"), elem("console", "type", "pty"))
	}
	v.with(elem("channel", "type", "unix").with(elem("target", "type", "virtio", "name", agentName)),
		elem("rng", "model", "virtio").with(elem("backend", "model", "random").put("/dev/urandom")))
	if arm {
		v.with(elem("input", "type", "keyboard", "bus", "usb"))
	}
	if err := p.Screen.check(ctx, env, t); err != nil {
		return err
	}
	if p.Screen.Keep {
		return errors.New("a new machine has no password yet that could stay")
	}
	if err := c.able(ctx, h, p.Screen.Type, p.TPM); err != nil {
		return err
	}
	if err := p.Screen.set(d); err != nil {
		return err
	}
	if p.Screen.Type == NoScreen && !p.Serial {
		t.warn("without a screen and a serial console the machine can only be reached over the network")
	}
	if p.Screen.Type == NoScreen && s.Windows() {
		t.warn("Windows cannot be installed without a screen")
	}
	t.change(subject, "screen", "%s", p.Screen.words())
	if p.Serial {
		t.change(subject, "serial console", "yes")
	}

	// Firmware
	vars, varsID := "", ""
	var fw Firmware
	if p.TPM {
		t.change(subject, "TPM", "2.0, imitated")
	}
	setTPM(d, p.TPM, h.Arch)
	switch p.Firmware {
	case BIOS:
		if arm {
			return errors.New("this kind of computer has no BIOS. Choose UEFI")
		}
		t.change(subject, "firmware", "BIOS")
	case UEFI, Secure:
		var ok bool
		if fw, ok = h.UEFI(p.Firmware == Secure); !ok {
			return errors.New("the UEFI firmware for machines is not installed, or has no such variant. Install it first (Install more)")
		}
		t.change(subject, "firmware", "%s", map[string]string{UEFI: "UEFI", Secure: "UEFI with Secure Boot and the usual keys"}[p.Firmware])
		vars = c.varsName(p.Name)
		t.plan.Artifacts = append(t.plan.Artifacts, vars)
	default:
		return fmt.Errorf("unknown firmware %q", cut(clean(p.Firmware), 20))
	}

	// Disks
	pools := map[string]*Pool{}
	if len(p.Disks) > 20 || len(p.NICs) > 8 {
		return errors.New("a new machine can have up to 20 disks and 8 network cards")
	}
	for _, x := range p.Disks {
		if err := c.newDisk(ctx, t, pools, x, func(m made, format string) {
			bus := "virtio"
			if x.Plain {
				bus = "sata"
			}
			v.add(diskNode("disk", m.path, format, target(d, bus), bus, c.isBlock(m.path)))
		}); err != nil {
			return err
		}
	}
	if len(p.Disks) == 0 {
		t.warn("the machine has no disk")
	}
	if p.ISO != "" {
		real, i, err := c.source(ctx, p.ISO)
		switch {
		case err != nil:
			return err
		case i.Format != "raw":
			return fmt.Errorf("%s is no image of a CD but a disk of the format %s", p.ISO, i.Format)
		}
		if err := reachable(ctx, env, real); err != nil {
			return err
		}
		t.change("drive", "insert", "%s", real)
		t.state(c.seen(real))
		t.step("insert the CD", func(context.Context) error {
			v.add(diskNode("cdrom", real, "raw", target(d, "sata"), "sata", false))
			return nil
		}, nil)
	}
	if p.Cloud != nil {
		if err := c.plant(ctx, t, d, pools, p, id); err != nil {
			return err
		}
	}

	// Network
	nets, err := c.networks(ctx)
	if err != nil {
		return err
	}
	ms, err := c.machines(ctx)
	if err != nil {
		return err
	}
	for i := range p.NICs {
		if err := p.NICs[i].check(ctx, env, c, nets, ms, t); err != nil {
			return err
		}
		v.add(p.NICs[i].node())
		t.change("network card", "add", "%s", p.NICs[i].words())
	}
	if p.Start && slices.ContainsFunc(p.NICs, func(n NICParams) bool {
		return slices.ContainsFunc(nets, func(x Network) bool { return x.Name == n.Network && !x.Active })
	}) {
		return errors.New("the machine cannot start while its network is switched off. Start the network first")
	}
	if len(p.Boot) == 0 {
		// An empty disk is skipped, so the first start uses the CD and the
		// next ones the system that came from it.
		p.Boot = []string{BootDisk, BootCD}
	}
	for _, b := range p.Boot {
		if b != BootDisk && b != BootCD && b != BootNet {
			return fmt.Errorf("a machine starts from disk, cdrom or network, not %q", cut(clean(b), 20))
		}
	}
	t.change(subject, "starts from", "%s", strings.Join(p.Boot, ", "))
	if p.Autostart {
		t.change(subject, "starts with the computer", "")
	}
	if p.Start {
		t.change(subject, "start", "right after this")
	}

	t.plan.Artifacts = append(t.plan.Artifacts, path.Join(machineDir, p.Name+".xml"))
	t.plan.Undo = "everything that was made for the machine is deleted again"
	if vars != "" {
		t.step("prepare the UEFI settings", func(ctx context.Context) (err error) { varsID, err = c.variables(ctx, fw, vars); return }, func(context.Context) error {
			return unmake(env.FS, vars, varsID)
		})
	}
	setFirmware(d, p.Firmware, fw, vars)
	t.step("define the machine", func(ctx context.Context) error {
		if err := setOrder(d, p.Boot); err != nil {
			return err
		}
		return c.feed(ctx, d.String(), "define", "--file", input)
	}, c.discard(id, p.Firmware != BIOS))
	if p.Autostart {
		t.step("start it with the computer", func(ctx context.Context) error { return c.do(ctx, "autostart", "--domain", id) }, nil)
	}
	if p.Start {
		t.step("start the machine", c.start(id), nil)
	}
	t.verify = func(ctx context.Context) error {
		m, ok, err := c.again(ctx, id)
		if err != nil || !ok {
			return errors.Join(err, errors.New("the machine is not there"))
		}
		want := d.clone()
		want.at("os").drop("type", nil) // q35 becomes the exact version
		// Libvirt counts the controllers and completes the console itself.
		for _, x := range []string{"controller", "console"} {
			want.at("devices").drop(x, nil)
		}
		if s := lacks(want, m.def); s != "" {
			return fmt.Errorf("libvirt did not take over: %s", s)
		}
		if m.Autostart != p.Autostart {
			return errors.New("libvirt did not take over the start with the computer")
		}
		if p.Start {
			return c.steady(ctx, id)
		}
		return nil
	}
	t.same = func(ctx context.Context) error {
		if _, ok, err := c.again(ctx, id); err != nil || ok {
			return errors.Join(err, errors.New("the machine is still there"))
		}
		return nil
	}
	t.out = IDParams{id}
	return nil
}

// plant puts the data for the first start into a drive.
func (c client) plant(ctx context.Context, t *task, d *node, pools map[string]*Pool, p CreateParams, id string) error {
	if p.Cloud.Host == "" {
		p.Cloud.Host = p.Name
	}
	if err := p.Cloud.check(); err != nil {
		return err
	}
	i := slices.IndexFunc(p.Disks, func(x DiskParams) bool { return x.Pool != "" })
	if i < 0 {
		return errors.New("the data for the first start needs a pool, so at least one disk must be in one")
	}
	x := pools[p.Disks[i].Pool]
	name := p.Name + "-seed.iso"
	if err := c.taken(ctx, *x, name); err != nil {
		return err
	}
	login := "with " + plural(len(p.Cloud.Keys), "SSH key", "SSH keys")
	if p.Cloud.Hash != "" {
		login += " and a password"
		t.warn("the password is in the file %s in scrambled form, readable only for root and QEMU. Remove the file after the first start (Remove the first-start data)", name)
	}
	t.change("first start", "make", "the user %s on %s, %s", p.Cloud.User, p.Cloud.Host, login)
	t.change("disk "+name, "create", "a small read-only disk with these data, in the pool %s", x.Name)
	var m made
	t.step("make the data for the first start", func(ctx context.Context) (err error) {
		b := p.Cloud.seed(id, c.env.Now())
		if m, err = c.newVolume(ctx, *x, name, "raw", int64(len(b))); err != nil {
			return err
		}
		if _, err = c.run(ctx, call{args: []string{"vol-upload", "--pool", x.UUID, "--vol", name, "--file", input}, stdin: string(b), limit: time.Minute}); err != nil {
			return err
		}
		// Some small kernels for clouds know only this kind of disk, no CDs.
		d.at("devices").add(diskNode("disk", m.path, "raw", target(d, "virtio"), "virtio", c.isBlock(m.path)).with(elem("readonly")))
		meta := d.at("metadata")
		if meta == nil {
			meta = elem("metadata")
			d.kids = slices.Insert(d.kids, 2, meta)
		}
		meta.add(elem(ownTag, "xmlns:dast", ownSpace, "seed", m.path))
		return nil
	}, func(ctx context.Context) error { return c.remove(ctx, m) })
	return nil
}

// discard removes a machine that this run has made. Its disks have steps of
// their own.
func (c client) discard(id string, uefi bool) func(context.Context) error {
	return func(ctx context.Context) error {
		m, ok, err := c.again(ctx, id)
		if err != nil || !ok {
			return err
		}
		if m.Active() {
			err = c.do(ctx, "destroy", "--domain", id)
		}
		a := []string{"undefine", "--domain", id, "--managed-save", "--snapshots-metadata", "--checkpoints-metadata", "--tpm"}
		if uefi {
			a = append(a, "--nvram")
		}
		return errors.Join(err, c.do(ctx, a...))
	}
}

// steady makes sure that a machine does not end right after its start.
func (c client) steady(ctx context.Context, id string) error {
	for range 4 {
		m, err := c.machine(ctx, id)
		if err != nil {
			return err
		}
		if !m.Active() {
			return fmt.Errorf("the machine ended right after its start. The end of /var/log/libvirt/qemu/%s.log may tell why", m.Name)
		}
		time.Sleep(pause)
	}
	return nil
}

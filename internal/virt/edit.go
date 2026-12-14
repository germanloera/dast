package virt

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// EditParams changes a machine. What is not given stays.
type EditParams struct {
	UUID   string        `json:"uuid"`
	CPU    *CPUParams    `json:"cpu,omitempty"`
	Memory *MemoryParams `json:"memory,omitempty"`
	Screen *ScreenParams `json:"screen,omitempty"`
	// Firmware is BIOS, UEFI or Secure.
	Firmware string   `json:"firmware,omitempty"`
	TPM      *bool    `json:"tpm,omitempty"`
	Boot     []string `json:"boot,omitempty"`
	// Now changes a running machine as well, where that is possible.
	Now bool `json:"now,omitempty"`
}

// editable returns a machine whose stored definition may be changed.
func editable(ctx context.Context, env *operation.Env, t *task, uuid string) (client, Machine, error) {
	c, m, err := find(ctx, env, uuid)
	switch {
	case err != nil:
		return c, m, err
	case !m.Persistent:
		return c, m, errTransient
	case m.Damaged != "":
		return c, m, errors.New(m.Damaged)
	case m.Saved:
		return c, m, errors.New("the memory of the machine is saved, and it goes on with its old settings. Start it and shut it down first")
	}
	t.before(c, m)
	return c, m, nil
}

// store replaces the definition as a step that can be taken back. def is read
// only when the step runs.
func (t *task) store(c client, m Machine, def *node) {
	t.back(m, "change")
	t.step("change the machine", func(ctx context.Context) error { return c.redefine(m, def)(ctx) }, func(ctx context.Context) error {
		now, err := c.xml(ctx, "dumpxml", "--inactive", "--security-info", "--domain", m.UUID)
		if err != nil || now.canon() == m.def.canon() {
			return err
		}
		return c.feed(ctx, m.def.String(), "define", "--file", input)
	})
	t.plan.Undo = "the old definition returns"
}

// took checks that libvirt took over a definition.
func took(def *node, m Machine) error {
	if s := lacks(def, m.def); s != "" {
		return fmt.Errorf("libvirt did not take over: %s", s)
	}
	return nil
}

func edit(ctx context.Context, env *operation.Env, t *task, p EditParams) error {
	c, m, err := editable(ctx, env, t, p.UUID)
	if err != nil {
		return err
	}
	def, h := m.def.clone(), lookHost(ctx, env)
	subject := "machine " + m.Name
	t.plan.Summary = "Change the machine " + m.Name
	var live []step
	later := false
	if p.CPU != nil {
		if err := p.CPU.check(h); err != nil {
			return err
		}
		if err := p.CPU.set(def); err != nil {
			return err
		}
		t.change(subject, "processors", "%s; now %s", p.CPU.words(), count(m.Next))
		n, old := p.CPU.Count, m.Current().CPUs
		switch {
		case !p.Now || !m.Active():
			later = true
		case n > m.Now.MaxCPUs:
			return fmt.Errorf("the running machine can have at most %d processors. Change them for the next start", m.Now.MaxCPUs)
		case n != old:
			set := func(n int) func(context.Context) error {
				return func(ctx context.Context) error {
					return c.do(ctx, "setvcpus", "--domain", m.UUID, "--count", strconv.Itoa(n), "--live")
				}
			}
			live = append(live, step{name: "change the processors of the running machine", do: set(n), undo: set(old)})
		}
	}
	if p.Memory != nil {
		taken, err := c.promised(ctx, m.UUID)
		if err != nil {
			return err
		}
		if err := p.Memory.check(h, t, taken); err != nil {
			return err
		}
		if err := p.Memory.set(def); err != nil {
			return err
		}
		t.change(subject, "memory", "%s; now %s", p.Memory.words(), ui.Bytes(uint64(m.Next.Memory)))
		n := p.Memory.Size
		switch {
		case !p.Now || !m.Active():
			later = true
		case !m.Now.Balloon:
			return errors.New("the running machine has no balloon, so its memory cannot change. Change it for the next start")
		case n > m.Now.Max:
			return fmt.Errorf("the running machine can have at most %s. Change the memory for the next start", ui.Bytes(uint64(m.Now.Max)))
		case n != m.Now.Memory:
			set := func(n int64) func(context.Context) error {
				return func(ctx context.Context) error {
					if err := c.do(ctx, "setmem", "--domain", m.UUID, "--size", strconv.FormatInt(n>>10, 10)+"KiB", "--live"); err != nil {
						return err
					}
					return c.follows(ctx, m.UUID, n)
				}
			}
			live = append(live, step{name: "change the memory of the running machine", do: set(n), undo: set(m.Now.Memory)})
		}
	}
	if p.Screen != nil {
		if err := p.Screen.check(ctx, env, t); err != nil {
			return err
		}
		if err := c.able(ctx, h, p.Screen.Type, false); err != nil {
			return err
		}
		if err := p.Screen.set(def); err != nil {
			return err
		}
		if p.Screen.Type == NoScreen && !m.Next.Serial {
			t.warn("without a screen and a serial console the machine can only be reached over the network")
		}
		t.change(subject, "screen", "%s", p.Screen.words())
		later = true
	}
	if p.Firmware != "" || p.TPM != nil {
		if err := firmware(ctx, c, h, t, m, def, p); err != nil {
			return err
		}
	}
	if p.Boot != nil && !slices.Equal(p.Boot, m.Next.Boot) {
		if err := setOrder(def, p.Boot); err != nil {
			return err
		}
		t.change(subject, "starts from", "%s", strings.Join(p.Boot, ", "))
		later = true
	}
	if def.canon() == m.def.canon() && len(live) == 0 && len(t.steps) == 0 {
		t.plan.Nothing = true
		return nil
	}
	if m.Active() && later {
		t.warn("the machine runs. The change counts from its next start: it has to be shut down and started again, a restart of its system is not enough")
	}
	if def.canon() != m.def.canon() {
		t.store(c, m, def)
	}
	t.steps = append(t.steps, live...)
	if t.plan.Undo == "" {
		t.plan.Undo = "the old values return"
	}
	t.expect(c, m.UUID, func(x Machine) error {
		if err := took(def, x); err != nil {
			return err
		}
		if p.Now && x.Now != nil {
			if p.CPU != nil && x.Now.CPUs != p.CPU.Count {
				return fmt.Errorf("the running machine has %d processors", x.Now.CPUs)
			}
		}
		return nil
	})
	return nil
}

func count(x Config) string {
	s := fmt.Sprint(x.CPUs)
	if x.MaxCPUs != x.CPUs {
		s += fmt.Sprintf(", up to %d", x.MaxCPUs)
	}
	return s
}

// follows waits for the system in the machine to give or take memory.
func (c client) follows(ctx context.Context, uuid string, want int64) error {
	for end := c.env.Now().Add(patience); ; time.Sleep(pause) {
		m, err := c.machine(ctx, uuid)
		if err != nil {
			return err
		}
		if m.Use != nil && max(m.Use.Memory-want, want-m.Use.Memory) <= want/50 {
			return nil
		}
		if c.env.Now().After(end) {
			return errors.New("the system in the machine does not change its memory. It needs a driver for the balloon, and free memory to give back")
		}
	}
}

func firmware(ctx context.Context, c client, h Host, t *task, m Machine, def *node, p EditParams) error {
	if m.Active() {
		return errors.New("shut the machine down before you change its firmware or its TPM")
	}
	subject := "machine " + m.Name
	if p.Firmware != "" && p.Firmware != m.Next.Firmware {
		if m.Snapshots > 0 {
			return errors.New("the machine could not return to its snapshots with another firmware. Delete them first")
		}
		if h.Arch == "aarch64" && p.Firmware == BIOS {
			return errors.New("this kind of computer has no BIOS")
		}
		var fw Firmware
		vars := ""
		switch p.Firmware {
		case BIOS:
		case UEFI, Secure:
			var ok bool
			if fw, ok = h.UEFI(p.Firmware == Secure); !ok {
				return errors.New("the UEFI firmware for machines is not installed, or has no such variant. Install it first (Install more)")
			}
			if strings.HasPrefix(m.Next.Model, "pc-i440") || m.Next.Model == "pc" {
				return errors.New("the machine has an old kind of mainboard (i440FX). UEFI needs the newer one (Q35), which would change all its devices")
			}
			vars = c.varsName(m.def.value("name"))
			t.plan.Artifacts = append(t.plan.Artifacts, vars)
			id := ""
			t.step("prepare the UEFI settings", func(ctx context.Context) (err error) { id, err = c.variables(ctx, fw, vars); return }, func(context.Context) error {
				return unmake(c.env.FS, vars, id)
			})
		default:
			return fmt.Errorf("unknown firmware %q", cut(clean(p.Firmware), 20))
		}
		words := map[string]string{BIOS: "BIOS", UEFI: "UEFI", Secure: "UEFI with Secure Boot"}
		t.change(subject, "firmware", "%s instead of %s", words[p.Firmware], words[m.Next.Firmware])
		t.warn("a system that was installed with one firmware usually does not start with another. You can change it back here")
		if m.Next.NVRAM != "" {
			t.warn("the old settings stay in %s. The new firmware starts with fresh ones", m.Next.NVRAM)
		}
		setFirmware(def, p.Firmware, fw, vars)
	}
	if p.TPM != nil && *p.TPM != (m.Next.TPM != "") {
		if *p.TPM {
			if err := c.able(ctx, h, "", true); err != nil {
				return err
			}
		} else if m.Next.TPM != "2.0" {
			return errors.New("the machine uses the TPM of this computer or an old one. DAST does not change that")
		} else {
			t.warn("disks whose encryption uses the TPM can then only be opened with their recovery key")
		}
		setTPM(def, *p.TPM, h.Arch)
		t.change(subject, "TPM", "%s", map[bool]string{true: "2.0, imitated", false: "none"}[*p.TPM])
	}
	return nil
}

// --- disks

// More actions for disks and cards.
const (
	Add    = "add"
	Detach = "detach"
	Move   = "move"
	Insert = "insert"
	Change = "change"
)

// DiskChange changes the disks of a machine.
type DiskChange struct {
	UUID   string `json:"uuid"`
	Action string `json:"action"` // add, detach, grow, move or insert
	Target string `json:"target,omitempty"`
	// Disk is the new one for Add. For Move it names the pool and the name.
	Disk DiskParams `json:"disk"`
	Size int64      `json:"size,omitempty"`
	// Path is the CD for Insert, "" for an empty drive.
	Path string `json:"path,omitempty"`
	// Delete removes the old disk after it was moved.
	Delete bool `json:"delete,omitempty"`
	Now    bool `json:"now,omitempty"`
}

func diskAt(def *node, target string) *node {
	if def == nil {
		return nil
	}
	for _, d := range def.all("devices/disk") {
		if d.at("target").get("dev") == target {
			return d
		}
	}
	return nil
}

func changeDisk(ctx context.Context, env *operation.Env, t *task, p DiskChange) error {
	c, m, err := editable(ctx, env, t, p.UUID)
	if err != nil {
		return err
	}
	def := m.def.clone()
	subject := "machine " + m.Name
	running := m.Active()
	now := p.Now && running
	if running && !p.Now {
		t.warn("the machine runs. The change counts from its next start: it has to be shut down and started again")
	}
	var d Disk
	if p.Action != Add {
		i := slices.IndexFunc(m.Next.Disks, func(x Disk) bool { return x.Target == p.Target })
		if i < 0 {
			return fmt.Errorf("the machine has no disk %q", cut(clean(p.Target), 20))
		}
		d = m.Next.Disks[i]
	}
	has := func(c *Config, target string) bool {
		return c != nil && slices.ContainsFunc(c.Disks, func(x Disk) bool { return x.Target == target })
	}
	none := func(what string) error {
		if m.Snapshots > 0 {
			return fmt.Errorf("the machine has snapshots, and after %s it could not return to them. Delete them first", what)
		}
		return nil
	}
	switch p.Action {
	case Add:
		if now && p.Disk.Plain {
			return errors.New("SATA disks cannot be added while the machine runs. Add it for the next start, or choose the fast kind")
		}
		t.plan.Summary = "Add a disk to " + m.Name
		var n *node
		if err := c.newDisk(ctx, t, map[string]*Pool{}, p.Disk, func(x made, format string) {
			bus := "virtio"
			if p.Disk.Plain {
				bus = "sata"
			}
			n = diskNode("disk", x.path, format, target(def, bus), bus, c.isBlock(x.path))
			def.need("devices").add(n)
		}); err != nil {
			return err
		}
		t.store(c, m, def)
		if now {
			t.step("add it to the running machine", func(ctx context.Context) error {
				return c.feed(ctx, n.String(), "attach-device", "--domain", m.UUID, "--file", input, "--live")
			}, func(ctx context.Context) error { return c.unplug(ctx, m.UUID, "disk", n) })
		}
		t.expect(c, m.UUID, func(x Machine) error {
			if now && !has(x.Now, n.at("target").get("dev")) {
				return errors.New("the running machine did not get the disk")
			}
			return took(def, x)
		})
	case Detach:
		if err := none("this"); err != nil {
			return err
		}
		if d.Seed {
			return errors.New("this disk holds the data for the first start. Remove them with their own menu item, which deletes the file as well")
		}
		if d.Device == "disk" || d.Device == "lun" {
			t.plan.Summary = fmt.Sprintf("Take the disk %s from %s", d.Target, m.Name)
			t.change(subject, "take away", "the disk %s; %s stays with everything on it", d.Target, orElse(d.Path, d.Volume))
			if d.Boot == 1 || len(m.Next.Disks) > 0 && m.Next.Disks[0].Target == d.Target {
				t.warn("the system of the machine may be on this disk. Without it, the machine does not start")
			}
		} else {
			t.plan.Summary = fmt.Sprintf("Take the drive %s from %s", d.Target, m.Name)
			t.change(subject, "take away", "the drive %s", d.Target)
		}
		n := diskAt(def, p.Target)
		def.at("devices").drop("disk", func(x *node) bool { return x == n })
		live := now && has(m.Now, p.Target)
		if live && d.Bus != "virtio" && d.Bus != "scsi" && d.Bus != "usb" {
			return fmt.Errorf("a disk at %s cannot be taken away while the machine runs. Do it for the next start", strings.ToUpper(d.Bus))
		}
		t.store(c, m, def)
		if live {
			t.warn("the system in the machine has to let the disk go. Unmount it there first, or data can be lost")
			old := diskAt(m.live, p.Target)
			t.step("take it from the running machine", func(ctx context.Context) error { return c.unplug(ctx, m.UUID, "disk", old) }, func(ctx context.Context) error {
				x, ok, err := c.again(ctx, m.UUID)
				if err != nil || !ok || has(x.Now, p.Target) {
					return err
				}
				return c.feed(ctx, bare(old).String(), "attach-device", "--domain", m.UUID, "--file", input, "--live")
			})
		}
		t.expect(c, m.UUID, func(x Machine) error {
			if has(&x.Next, p.Target) || live && has(x.Now, p.Target) {
				return errors.New("the machine still has the disk")
			}
			return took(def, x)
		})
	case Insert:
		return c.media(ctx, t, m, def, d, p.Path, now)
	case Grow:
		if err := none("this"); err != nil {
			return err
		}
		return c.growDisk(ctx, t, m, d, p.Size)
	case Move:
		if err := none("this"); err != nil {
			return err
		}
		switch {
		case running:
			return errors.New("shut the machine down before you move a disk")
		case !d.Writable() || d.Path == "":
			return errors.New("this is not a disk that DAST can move")
		case p.Disk.Path != "" || p.Disk.From != "" || p.Disk.Size != 0:
			return errors.New("only the new pool, name and format can be chosen")
		}
		if err := c.free(ctx, d.Path, m); err != nil {
			return err
		}
		l, err := c.chain(ctx, d.Path, d.Format)
		if err != nil {
			return err
		}
		if len(l) > 1 {
			return fmt.Errorf("the disk is based on %s. DAST does not move such disks", clean(l[1].File))
		}
		if len(l[0].Snapshots) > 0 {
			return errors.New("there are snapshots in the file of the disk, which a copy would lose")
		}
		t.plan.Summary = fmt.Sprintf("Move the disk %s of %s", d.Target, m.Name)
		t.state(c.seen(d.Path))
		id, err := identity(env.FS, d.Path)
		if err != nil {
			return err
		}
		p.Disk.Size = (l[0].Size + 511) / 512 * 512
		n := diskAt(def, d.Target)
		var to made
		var format string
		if err := c.newDisk(ctx, t, map[string]*Pool{}, p.Disk, func(x made, f string) {
			to, format = x, f
			y := diskNode("disk", x.path, f, d.Target, d.Bus, c.isBlock(x.path))
			n.set("type", y.get("type"))
			n.drop("source", nil)
			n.drop("backingStore", nil)
			n.kids = slices.Insert(n.kids, 0, y.at("source"))
			n.need("driver").set("type", f)
			if y.get("type") == "file" {
				n.at("driver").unset("io")
			}
		}); err != nil {
			return err
		}
		t.change(subject, "use", "the new disk instead of %s", d.Path)
		t.step("copy the content", func(ctx context.Context) error {
			if err := c.copyDisk(ctx, d.Path, l[0].Format, to.path, format); err != nil {
				return err
			}
			return c.sameDisk(ctx, d.Path, l[0].Format, to.path, format)
		}, nil)
		t.store(c, m, def)
		if p.Delete {
			t.change(d.Path, "delete", "after the copy was compared with it")
			t.last("delete "+d.Path, func(ctx context.Context) error { return c.unlink(ctx, d.Path, id) })
		} else {
			t.change(d.Path, "stays", "it can be deleted under Storage")
		}
		t.expect(c, m.UUID, func(x Machine) error { return took(def, x) })
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	return nil
}

// bare is a device without what libvirt adds while the machine runs.
func bare(n *node) *node {
	n = n.clone()
	for _, x := range []string{"alias", "backingStore"} {
		n.drop(x, nil)
	}
	n.at("source").unset("index")
	return n
}

// unplug takes a device from a running machine and waits until its system has
// let it go.
func (c client) unplug(ctx context.Context, uuid, kind string, dev *node) error {
	key := func(n *node) string { return n.at("target").get("dev") }
	if kind == "interface" {
		key = func(n *node) string { return strings.ToLower(n.at("mac").get("address")) }
	}
	find := func(ctx context.Context) (*node, error) {
		m, ok, err := c.again(ctx, uuid)
		if err != nil || !ok || m.live == nil {
			return nil, err
		}
		for _, x := range m.live.all("devices/" + kind) {
			if key(x) == key(dev) {
				return x, nil
			}
		}
		return nil, nil
	}
	for end := c.env.Now().Add(patience / 2); ; time.Sleep(pause) {
		x, err := find(ctx)
		if err != nil || x == nil {
			return err
		}
		// The system can miss the first request, for example while it starts.
		err = c.feed(ctx, x.String(), "detach-device", "--domain", uuid, "--file", input, "--live")
		for range 6 {
			if x, ferr := find(ctx); ferr == nil && x == nil {
				return nil
			}
			time.Sleep(pause)
		}
		if c.env.Now().After(end) {
			return errors.Join(errors.New("the system in the machine does not let the device go"), err)
		}
	}
}

// media changes the CD in a drive.
func (c client) media(ctx context.Context, t *task, m Machine, def *node, d Disk, to string, now bool) error {
	if d.Device != "cdrom" {
		return errors.New("this is not a drive for CDs")
	}
	n := diskAt(def, d.Target)
	real := ""
	if to != "" {
		var i image
		var err error
		if real, i, err = c.source(ctx, to); err != nil {
			return err
		}
		if i.Format != "raw" {
			return fmt.Errorf("%s is no image of a CD but a disk of the format %s", to, i.Format)
		}
		if err := reachable(ctx, c.env, real); err != nil {
			return err
		}
		t.state(c.seen(real))
		t.plan.Summary = fmt.Sprintf("Insert a CD into %s", m.Name)
		t.change("drive "+d.Target, "insert", "%s", real)
	} else {
		t.plan.Summary = fmt.Sprintf("Take the CD out of %s", m.Name)
		t.change("drive "+d.Target, "empty", "%s stays", orElse(d.Path, "nothing"))
	}
	n.drop("source", nil)
	if n.set("type", "file"); real != "" {
		n.kids = slices.Insert(n.kids, 0, elem("source", "file", real))
		n.need("driver").set("name", "qemu").set("type", "raw")
	}
	set := func(p string) func(context.Context) error {
		return func(ctx context.Context) error {
			a := []string{"change-media", "--domain", m.UUID, "--path", d.Target, "--live", "--force"}
			if p == "" {
				a = append(a, "--eject")
			} else {
				a = append(a, "--update", "--source", p)
			}
			return c.do(ctx, a...)
		}
	}
	live := ""
	if now {
		i := slices.IndexFunc(m.Now.Disks, func(x Disk) bool { return x.Target == d.Target })
		if i < 0 {
			return errors.New("the running machine does not have this drive yet")
		}
		live = m.Now.Disks[i].Path
	}
	if d.Path == real && (!now || live == real) {
		t.plan.Nothing = true
		return nil
	}
	if d.Path != real {
		t.store(c, m, def)
	}
	if now && live != real {
		t.step("change it in the running machine", set(real), func(ctx context.Context) error { return set(live)(ctx) })
	}
	t.plan.Undo = "the old CD returns"
	t.expect(c, m.UUID, func(x Machine) error {
		for _, l := range []*Config{&x.Next, x.Now} {
			if l == nil || l == x.Now && !now {
				continue
			}
			for _, y := range l.Disks {
				if y.Target == d.Target && y.Path != real {
					return errors.New("libvirt did not take over the change")
				}
			}
		}
		return nil
	})
	return nil
}

// volumeAt finds the pool that a disk belongs to.
func (c client) volumeAt(ctx context.Context, p string) (Pool, Volume, bool, error) {
	id, err := identity(c.env.FS, p)
	if err != nil {
		return Pool{}, Volume{}, false, err
	}
	l, err := c.pools(ctx)
	if err != nil {
		return Pool{}, Volume{}, false, err
	}
	for _, x := range l {
		if !x.Active || x.Type != LVMPool && x.Path != path.Dir(p) {
			continue
		}
		vols, err := c.volumes(ctx, x)
		if err != nil {
			return Pool{}, Volume{}, false, err
		}
		for _, v := range vols {
			if vid, err := identity(c.env.FS, v.Path); err == nil && vid == id {
				return x, v, true, nil
			}
		}
	}
	return Pool{}, Volume{}, false, nil
}

// growDisk makes a disk larger. While the machine runs, QEMU does it.
func (c client) growDisk(ctx context.Context, t *task, m Machine, d Disk, bytes int64) error {
	if !d.Writable() || d.Path == "" {
		return errors.New("this is not a disk that DAST can enlarge")
	}
	if err := validSize(bytes); err != nil {
		return err
	}
	if err := c.free(ctx, d.Path, m); err != nil {
		return err
	}
	l, err := c.chain(ctx, d.Path, d.Format)
	if err != nil {
		return err
	}
	old := l[0].Size
	if bytes <= old {
		return fmt.Errorf("the disk has %s already. DAST only makes disks larger, because a smaller one would lose data", ui.Bytes(uint64(old)))
	}
	if len(l[0].Snapshots) > 0 {
		return errors.New("there are snapshots in the file of the disk, which keep the old size. Delete them first")
	}
	x, v, pooled, err := c.volumeAt(ctx, d.Path)
	if err != nil {
		return err
	}
	block := c.isBlock(d.Path)
	if block && (!pooled || x.Type != LVMPool) {
		return errors.New("this disk is a device of this computer. Enlarge it under Storage Management")
	}
	if !block {
		free, err := c.space(path.Dir(d.Path))
		if err != nil {
			return err
		}
		x.Available = free
		x.Name = orElse(x.Name, path.Dir(d.Path))
	}
	if err := x.room(t, "the new part", map[bool]int64{true: bytes - old}[l[0].Format == "raw"], bytes-old); err != nil {
		return err
	}
	t.plan.Summary = fmt.Sprintf("Enlarge the disk %s of %s", d.Target, m.Name)
	t.change("disk "+d.Target, "enlarge", "from %s to %s (%s)", ui.Bytes(uint64(old)), ui.Bytes(uint64(bytes)), d.Path)
	t.warn("the system in the machine has to enlarge its partition and filesystem itself")
	t.plan.NoUndo = "making a disk smaller again could destroy data"
	size := strconv.FormatInt(bytes, 10)
	if block {
		t.step("enlarge the volume", func(ctx context.Context) error {
			return c.extend(ctx, x, v, bytes)
		}, nil)
	}
	switch {
	case m.Active():
		if !slices.ContainsFunc(m.Now.Disks, func(y Disk) bool { return y.Target == d.Target && y.Path == d.Path }) {
			return errors.New("the running machine does not have this disk yet")
		}
		t.step("enlarge the disk of the running machine", func(ctx context.Context) error {
			_, err := c.run(ctx, call{args: []string{"blockresize", "--domain", m.UUID, "--path", d.Target, "--size", size + "B"}, limit: 30 * time.Minute, whole: true})
			return err
		}, nil)
	case !block:
		a := []string{"resize", "-f", l[0].Format}
		if l[0].Format == "raw" {
			a = append(a, "--preallocation=falloc")
		}
		t.step("enlarge "+d.Path, func(ctx context.Context) error { _, err := c.img(ctx, append(a, "--", d.Path, size)...); return err }, nil)
	}
	t.verify = func(ctx context.Context) error {
		if pooled {
			_ = c.do(ctx, "pool-refresh", "--pool", x.UUID)
		}
		return c.holds(ctx, d.Path, l[0].Format, bytes)
	}
	return nil
}

// --- network cards

// NICChange changes the network cards of a machine.
type NICChange struct {
	UUID   string    `json:"uuid"`
	Action string    `json:"action"` // add, detach or change
	MAC    string    `json:"mac,omitempty"`
	NIC    NICParams `json:"nic"`
	Now    bool      `json:"now,omitempty"`
}

func cardAt(def *node, mac string) *node {
	if def == nil {
		return nil
	}
	for _, d := range def.all("devices/interface") {
		if strings.EqualFold(d.at("mac").get("address"), mac) {
			return d
		}
	}
	return nil
}

func changeNIC(ctx context.Context, env *operation.Env, t *task, p NICChange) error {
	c, m, err := editable(ctx, env, t, p.UUID)
	if err != nil {
		return err
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return err
	}
	ms, err := c.machines(ctx)
	if err != nil {
		return err
	}
	def, subject := m.def.clone(), "machine "+m.Name
	now := p.Now && m.Active()
	if m.Active() && !p.Now {
		t.warn("the machine runs. The change counts from its next start: it has to be shut down and started again")
	}
	old := cardAt(def, p.MAC)
	if p.Action != Add && old == nil {
		return errors.New("the machine does not have this network card any more")
	}
	live := cardAt(m.live, p.MAC)
	if p.Action != Add && now && live == nil {
		return errors.New("the running machine does not have this network card")
	}
	plug := func(n *node) func(context.Context) error {
		return func(ctx context.Context) error {
			x, ok, err := c.again(ctx, m.UUID)
			if err != nil || !ok || cardAt(x.live, n.at("mac").get("address")) != nil {
				return err
			}
			return c.feed(ctx, n.String(), "attach-device", "--domain", m.UUID, "--file", input, "--live")
		}
	}
	var check func(*node) error
	switch p.Action {
	case Add:
		if len(m.Next.NICs) >= 8 {
			return errors.New("DAST gives a machine up to 8 network cards")
		}
		if err := p.NIC.check(ctx, env, c, nets, ms, t); err != nil {
			return err
		}
		n := p.NIC.node()
		def.need("devices").add(n)
		t.plan.Summary = "Add a network card to " + m.Name
		t.change(subject, "add", "a card %s", p.NIC.words())
		t.store(c, m, def)
		if now {
			t.step("add it to the running machine", plug(n), func(ctx context.Context) error { return c.unplug(ctx, m.UUID, "interface", n) })
		}
		check = func(x *node) error {
			if cardAt(x, p.NIC.MAC) == nil {
				return errors.New("the machine did not get the card")
			}
			return nil
		}
	case Detach:
		t.plan.Summary = "Take a network card from " + m.Name
		t.change(subject, "take away", "the card %s", p.MAC)
		def.at("devices").drop("interface", func(x *node) bool { return x == old })
		t.store(c, m, def)
		if now {
			t.warn("connections over this card break")
			back := bare(live)
			back.drop("target", nil)
			t.step("take it from the running machine", func(ctx context.Context) error { return c.unplug(ctx, m.UUID, "interface", live) }, plug(back))
		}
		check = func(x *node) error {
			if cardAt(x, p.MAC) != nil {
				return errors.New("the machine still has the card")
			}
			return nil
		}
	case Change:
		p.NIC.MAC = newMAC() // only to pass the check; the old one stays
		if err := p.NIC.check(ctx, env, c, nets, ms, t); err != nil {
			return err
		}
		if k := old.get("type"); k != "network" && k != "bridge" {
			return fmt.Errorf("the card is of a kind (%s) that DAST does not know. Take it away and add another", clean(k))
		}
		p.NIC.MAC = old.at("mac").get("address")
		to := p.NIC.node()
		swap := func(n *node) *node {
			n = bare(n)
			n.set("type", to.get("type"))
			for _, x := range []string{"source", "vlan", "target", "virtualport"} {
				n.drop(x, nil)
			}
			n.with(to.at("source"))
			if v := to.at("vlan"); v != nil {
				n.with(v)
			}
			return n
		}
		next := swap(old)
		*old = *next
		t.plan.Summary = "Connect a network card of " + m.Name + " to another network"
		t.change(subject, "connect", "the card %s %s", p.MAC, p.NIC.words())
		if def.canon() == m.def.canon() && !now {
			t.plan.Nothing = true
			return nil
		}
		t.store(c, m, def)
		if now {
			t.warn("connections over this card break, and the system in the machine may need a new address: take the cable out and in there, or restart it")
			update := func(n *node) func(context.Context) error {
				return func(ctx context.Context) error {
					return c.feed(ctx, n.String(), "update-device", "--domain", m.UUID, "--file", input, "--live")
				}
			}
			back := bare(live)
			back.drop("target", nil)
			// Libvirt describes the present network in the source as well.
			for _, a := range []string{"portid", "bridge"} {
				if back.get("type") == "network" {
					back.at("source").unset(a)
				}
			}
			t.step("change it in the running machine", update(swap(live)), update(back))
		}
		check = func(x *node) error {
			n := cardAt(x, p.MAC)
			if n == nil || n.get("type") != to.get("type") || n.at("source").get("network") != p.NIC.Network || p.NIC.Bridge != "" && n.at("source").get("bridge") != p.NIC.Bridge {
				return errors.New("libvirt did not take over the network")
			}
			return nil
		}
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	t.expect(c, m.UUID, func(x Machine) error {
		if now && x.live != nil {
			if err := check(x.live); err != nil {
				return fmt.Errorf("the running machine: %w", err)
			}
		}
		return check(x.def)
	})
	return nil
}

package virt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/operation"
)

// CloneParams copies a machine that is switched off.
type CloneParams struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	Pool string `json:"pool"` // for all disks
}

// renew gives a definition a name and an identity of its own.
func renew(d *node, name, uuid string) {
	d.need("name").put(name)
	d.need("uuid").put(uuid)
	d.drop("genid", nil)
	// The serial number of the mainboard usually repeats the UUID.
	for _, s := range d.all("sysinfo/system") {
		s.drop("entry", func(e *node) bool { return e.get("name") == "uuid" || e.get("name") == "serial" })
	}
	for _, n := range d.all("devices/interface") {
		n.need("mac").set("address", newMAC())
	}
	fresh(d)
}

// fresh removes what belongs to one place and one moment.
func fresh(d *node) {
	for _, n := range d.all("devices/interface") {
		n.drop("target", func(t *node) bool { return strings.HasPrefix(t.get("dev"), "vnet") })
	}
	for _, c := range d.all("devices/channel") {
		if s := c.at("source"); c.get("type") == "unix" && strings.Contains(s.get("path"), "/libvirt/") {
			c.drop("source", nil)
		}
	}
	for _, g := range d.all("devices/graphics") {
		if g.get("autoport") != "yes" && (g.get("type") == VNC || g.get("type") == SPICE) {
			g.unset("port")
			g.unset("tlsPort")
			g.set("autoport", "yes")
		}
	}
	for _, x := range d.all("devices/disk") {
		x.drop("backingStore", nil)
	}
	unseed(d)
}

// unseed takes away the disk with the data for the first start.
func unseed(d *node) {
	for _, s := range d.all("metadata/" + ownTag) {
		d.at("devices").drop("disk", func(x *node) bool {
			f := x.at("source")
			return s.get("seed") != "" && (f.get("file") == s.get("seed") || f.get("dev") == s.get("seed"))
		})
	}
	d.at("metadata").drop(ownTag, nil)
}

// relocate points a disk to another place.
func relocate(n *node, p, format string, block bool) {
	kind, attr := "file", "file"
	if block {
		kind, attr = "block", "dev"
	}
	n.set("type", kind)
	n.drop("source", nil)
	n.drop("backingStore", nil)
	n.kids = slices.Insert(n.kids, 0, elem("source", attr, p))
	d := n.need("driver")
	d.set("name", "qemu").set("type", format)
	if !block {
		d.unset("io")
	}
}

// asleep refuses machines whose disks may change during a copy.
func asleep(m Machine) error {
	switch {
	case m.Active():
		return errors.New("shut the machine down first")
	case m.Saved:
		return errors.New("the memory of the machine is saved, and its disks are in the middle of their work. Start it and shut it down first")
	case !m.Persistent:
		return errTransient
	}
	return nil
}

// plainDisks examines the disks that a copy needs.
func (c client) plainDisks(ctx context.Context, m Machine) (map[string]image, error) {
	out := map[string]image{}
	for _, d := range m.Next.Disks {
		if !d.Writable() {
			continue
		}
		if !path.IsAbs(d.Path) || d.Missing {
			return nil, fmt.Errorf("DAST cannot read the disk %s (%s)", d.Target, orElse(d.Path, d.Type))
		}
		l, err := c.chain(ctx, d.Path, d.Format)
		if err != nil {
			return nil, err
		}
		out[d.Target] = l[0]
	}
	return out, nil
}

// suffix is the usual ending for a format.
func suffix(p Pool, format string) string {
	switch {
	case p.Type == LVMPool:
		return ""
	case format == "qcow2":
		return ".qcow2"
	}
	return ".img"
}

func clone(ctx context.Context, env *operation.Env, t *task, p CloneParams) error {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	if err := asleep(m); err != nil {
		return err
	}
	if err := c.unused(ctx, p.Name); err != nil {
		return err
	}
	images, err := c.plainDisks(ctx, m)
	if err != nil {
		return err
	}
	x, err := c.poolNamed(ctx, p.Pool)
	if err != nil {
		return err
	}
	t.before(c, m)
	t.plan.Summary = fmt.Sprintf("Copy the machine %s to %s", m.Name, p.Name)
	t.change("machine "+p.Name, "create", "with the same settings, and new addresses and IDs")
	id, def := newUUID(), m.def.clone()
	renew(def, p.Name, id)
	pools := map[string]*Pool{p.Pool: &x}
	n := 0
	for _, d := range m.Next.Disks {
		i, ok := images[d.Target]
		if !ok {
			continue
		}
		t.state(c.seen(d.Path))
		format := "qcow2"
		if x.Type == LVMPool || i.Format == "raw" {
			format = "raw"
		}
		name := p.Name
		if n++; n > 1 {
			name += fmt.Sprintf("-%d", n)
		}
		to := DiskParams{Pool: p.Pool, Name: name + suffix(x, format), Format: format, Size: (i.Size + 511) / 512 * 512}
		var at made
		if err := c.newDisk(ctx, t, pools, to, func(y made, f string) {
			at = y
			relocate(diskAt(def, d.Target), y.path, f, c.isBlock(y.path))
		}); err != nil {
			return err
		}
		if format != "raw" {
			if i.Used > x.Available {
				return fmt.Errorf("the copies need more than is free in the pool %s", x.Name)
			}
			x.Available -= i.Used
		}
		t.step("copy the disk "+d.Target, func(ctx context.Context) error {
			if err := c.copyDisk(ctx, d.Path, i.Format, at.path, format); err != nil {
				return err
			}
			return c.sameDisk(ctx, d.Path, i.Format, at.path, format)
		}, nil)
	}
	if old := m.Next.NVRAM; old != "" && m.def.at("os/nvram") != nil && env.FS.Exists(old) {
		vars := strings.TrimSuffix(c.varsName(p.Name), ".qcow2") + path.Ext(old)
		def.at("os/nvram").put(vars)
		t.plan.Artifacts = append(t.plan.Artifacts, vars)
		made := ""
		t.step("copy the UEFI settings", func(ctx context.Context) (err error) {
			made, err = c.copyVars(ctx, old, m.Next.NVFormat, vars)
			return
		}, func(context.Context) error {
			return unmake(env.FS, vars, made)
		})
	} else if n := def.at("os"); n != nil {
		n.drop("nvram", nil) // libvirt makes new settings
	}
	if m.Snapshots > 0 {
		t.warn("the snapshots are not copied, only the present state")
	}
	if m.Next.TPM != "" {
		t.warn("the copy gets an empty TPM. Disks whose encryption uses the TPM need their recovery key")
	}
	if m.secret() {
		t.warn("the copy has the same password for its screen")
	}
	if len(m.Next.Passed) > 0 {
		t.warn("the copy uses the same devices and directories of this computer: %s. Both machines may not run at the same time", strings.Join(m.Next.Passed, ", "))
	}
	t.warn("the system inside is an exact copy. Before both run in one network, change in the copy: its name (hostnamectl), its SSH host keys, its ID (/etc/machine-id), and fixed addresses")
	t.plan.Artifacts = append(t.plan.Artifacts, path.Join(machineDir, p.Name+".xml"))
	t.plan.Undo = "the copy is deleted again"
	t.settle(c, id, def)
	t.out = IDParams{id}
	return nil
}

// settle defines a machine that was prepared, as a step, and checks it.
func (t *task) settle(c client, id string, def *node) {
	t.step("define the machine", func(ctx context.Context) error { return c.feed(ctx, def.String(), "define", "--file", input) }, c.discard(id, def.at("os/loader") != nil))
	t.verify = func(ctx context.Context) error {
		m, ok, err := c.again(ctx, id)
		if err != nil || !ok {
			return errors.Join(err, errors.New("the machine is not there"))
		}
		return took(def, m)
	}
	t.same = func(ctx context.Context) error {
		if _, ok, err := c.again(ctx, id); err != nil || ok {
			return errors.Join(err, errors.New("the machine is still there"))
		}
		return nil
	}
}

// copyVars copies the settings of a UEFI firmware.
func (c client) copyVars(ctx context.Context, from, format, to string) (string, error) {
	if _, err := c.env.FS.Lstat(to); err == nil {
		return "", fmt.Errorf("%s is there already", to)
	}
	if _, err := c.img(ctx, "convert", "-U", "-f", format, "-O", format, from, to); err != nil {
		_ = os.Remove(c.env.FS.Host(to)) // half of it
		return "", err
	}
	id, err := identity(c.env.FS, to)
	if err != nil {
		return "", err
	}
	return id, chmod(c.env.FS, to, 0o600)
}

package app

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/storage"
	"github.com/germanloera/dast/internal/ui"
)

func (a *App) storage() {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		for _, d := range v.Disks {
			m.add(diskTitle(d), diskUse(v, d), func() { a.disk(d.Path) })
		}
		m.add("Everything as a tree", "", func() { a.UI.Show(treeDocument(v)) })
		m.add("Mounted at every start", fmt.Sprint(len(v.Fstab)), a.mounts)
		m.add("Volume groups (LVM)", fmt.Sprint(len(v.Groups)), a.groups)
		m.add("Mirrors (RAID)", fmt.Sprint(len(v.Arrays)), a.arrays)
		if !a.choose("Storage Management", storageState(v), m) {
			return
		}
	}
}

func storageState(v storage.View) string {
	s := "DAST changes only disks that are not in use, and never the disk of the running system."
	for _, x := range v.Arrays {
		if x.Missing > 0 && x.Action == "" {
			s = fmt.Sprintf("The RAID %s lacks %d of %d devices. Give it a new one soon.", x.Name, x.Missing, x.Disks)
		}
	}
	for _, g := range v.Groups {
		if g.Missing > 0 {
			s = fmt.Sprintf("The volume group %s lacks %d devices.", g.Name, g.Missing)
		}
	}
	if len(v.Notes) > 0 {
		s += " " + strings.Join(v.Notes, " ")
	}
	return s
}

func diskTitle(d *storage.Node) string {
	return strings.TrimSpace(fmt.Sprintf("%s  %s  %s", d.Path, storage.Size(d.Size), d.Model))
}

func diskUse(v storage.View, d *storage.Node) string {
	if v.System(d) != "" {
		return "the running system"
	}
	if len(v.Uses(d)) > 0 {
		return "in use"
	}
	if d.FS == "" && len(d.Children) == 0 {
		return "empty"
	}
	return "not in use"
}

// describe says in a few words what a device is and holds.
func describe(n *storage.Node) string {
	s := storage.Size(n.Size)
	switch n.FS {
	case "":
		if n.Table != "" && n.Type == "disk" {
			s += ", partition table " + n.Table
		}
	case "crypto_LUKS":
		s += ", encrypted"
	case "linux_raid_member":
		s += ", part of a RAID"
	case "LVM2_member":
		s += ", part of the volume group " + orUnknown(n.Group)
	default:
		s += ", " + n.FS
	}
	if n.Label != "" {
		s += fmt.Sprintf(" %q", n.Label)
	}
	if len(n.Mounts) > 0 {
		s += ", at " + strings.Join(n.Mounts, " and ")
	}
	return s
}

func treeDocument(v storage.View) ui.Document {
	b := ui.Block{Headers: []string{"Device", "Kind", "Size", "Content", "Mounted at"}}
	v.Walk(func(n *storage.Node, above []*storage.Node) {
		fs := n.FS
		if n.Label != "" {
			fs += fmt.Sprintf(" %q", n.Label)
		}
		b.Rows = append(b.Rows, []string{strings.Repeat("  ", len(above)) + n.Name, n.Type, storage.Size(n.Size), orDash(fs), orDash(strings.Join(n.Mounts, ", "))})
	})
	return ui.Document{Title: "Storage", Blocks: []ui.Block{b}}
}

func nodeDocument(v storage.View, n *storage.Node) ui.Document {
	var b ui.Block
	b.Add("Kind", "%s", n.Type)
	b.Add("Size", "%s", storage.Size(n.Size))
	if n.Type == "disk" {
		b.Add("Model", "%s", orUnknown(n.Model))
		b.Add("Serial number", "%s", orUnknown(n.Serial))
		b.Add("Connected by", "%s", orUnknown(n.Bus))
		b.Add("Removable", "%s", yesNo(n.Removable))
		b.Add("Partition table", "%s", orDash(n.Table))
	}
	if n.PartType != "" {
		b.Add("Partition type", "%s", n.PartType)
	}
	b.Add("Content", "%s", orDash(n.FS))
	if n.FS != "" {
		b.Add("Label", "%s", orDash(n.Label))
		b.Add("UUID", "%s", orDash(n.UUID))
	}
	if len(n.Mounts) > 0 {
		b.Add("Mounted at", "%s", strings.Join(n.Mounts, ", "))
	}
	if n.FSSize > 0 {
		b.Add("Free", "%s of %s", storage.Size(n.Avail), storage.Size(n.FSSize))
	}
	if len(n.Fstab) > 0 {
		b.Add("At every start", "%s", strings.Join(n.Fstab, ", "))
	}
	if err := v.MayChange(n); err != nil {
		b.Notes = []string{capital(err.Error()) + "."}
	}
	return ui.Document{Title: n.Path, Blocks: []ui.Block{b}}
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// tool makes sure that a program is there, and offers its package otherwise.
func (a *App) tool(v storage.View, names ...string) bool {
	var l []string
	for _, n := range names {
		if p := storage.Tools[n]; !v.Has(n) && !slices.Contains(l, p) {
			l = append(l, p)
		}
	}
	if len(l) == 0 {
		return true
	}
	a.message("Needed first", "This needs the package "+strings.Join(l, " and ")+". DAST shows the plan for its installation.")
	_, ok := a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: l, Missing: true})
	return ok
}

// disk shows one disk with everything on it.
func (a *App) disk(p string) {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		d := v.Find(p)
		if d == nil {
			a.message("Not there", p+" does not exist any more.")
			return
		}
		var m menuItems
		v.Walk(func(n *storage.Node, above []*storage.Node) {
			if len(above) > 0 && above[0] == d {
				m.add(strings.Repeat("  ", len(above)-1)+n.Name, describe(n), func() { a.node(n.Path) })
			}
		})
		m.add("Details", "", func() { a.UI.Show(nodeDocument(v, d)) })
		m.add("Health", "", func() { a.health(v, d) })
		intro := "Nothing on this disk is in use."
		if err := v.MayChange(d); err != nil {
			intro = capital(err.Error()) + "."
		} else {
			m.add("Use the whole disk for one filesystem", "deletes everything on it", func() { a.format(v, d, true) })
			m.add("New partition table", "deletes everything on it", func() { a.table(v, d) })
		}
		if d.Table != "" && v.System(d) == "" {
			m.add("Add a partition", "in free space", func() { a.partition(v, d) })
		}
		if !a.choose(diskTitle(d), intro, m) {
			return
		}
	}
}

// node shows a partition or volume.
func (a *App) node(p string) {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		n := v.Find(p)
		if n == nil {
			return // it was deleted
		}
		var m menuItems
		m.add("Details", "", func() { a.UI.Show(nodeDocument(v, n)) })
		mountable := n.UUID != "" && n.Type != "disk" && !slices.Contains([]string{"swap", "LVM2_member", "linux_raid_member", "crypto_LUKS", "zfs_member"}, n.FS)
		if mountable && len(n.Fstab) == 0 && len(n.Mounts) == 0 {
			m.add("Mount at every start", "", func() { a.mount(v, n, nil) })
		}
		if slices.Contains([]string{"ext4", "xfs", "btrfs"}, n.FS) {
			a.grow(v, n, &m)
		}
		intro := describe(n) + "."
		if err := v.MayChange(n); err != nil {
			intro += " " + capital(err.Error()) + "."
		} else {
			if n.Type == "part" || n.Type == "lvm" || strings.HasPrefix(n.Type, "raid") {
				m.add("Make a filesystem", "deletes what is on it", func() { a.format(v, n, false) })
			}
			if n.Type == "part" {
				m.add("Delete the partition", "with what is on it", func() {
					a.change(storage.PartID, "Delete", storage.PartParams{Action: storage.Delete, Path: n.Path})
				})
			}
		}
		if !a.choose(n.Path, intro, m) {
			return
		}
	}
}

func (a *App) grow(v storage.View, n *storage.Node, m *menuItems) {
	run := func(size string) {
		a.change(storage.GrowID, "Enlarge", storage.GrowParams{Path: n.Path, Size: size})
	}
	if n.Type != "lvm" {
		if n.Type == "part" && v.System(n) == "" {
			m.add("Enlarge into the free space behind it", "", func() { run("all") })
		}
		m.add("Enlarge the filesystem to its device", "", func() { run("") })
		return
	}
	m.add("Enlarge", "with free space of its volume group", func() {
		f, ok := a.UI.Form("Enlarge "+n.Path, "Filesystems can be enlarged while they are in use. DAST does not make them smaller again.", []ui.Field{
			{Label: "By how much", Value: "all", Help: "such as 20G, or all that is free", Check: checkSize}})
		if ok {
			run(f[0])
		}
	})
}

func checkSize(s string) error { _, err := storage.ParseSize(s); return err }

func fsNames(with ...string) []string {
	for _, f := range storage.Filesystems {
		with = append(with, f.Name)
	}
	return with
}

const noFS = "none"

func fsHelp() string {
	var l []string
	for _, f := range storage.Filesystems {
		l = append(l, f.Name+": "+f.About)
	}
	return strings.Join(l, "; ")
}

// fsTool returns the program that makes a filesystem.
func fsTool(name string) []string {
	for _, f := range storage.Filesystems {
		if f.Name == name {
			return []string{f.Tool}
		}
	}
	return nil
}

func (a *App) format(v storage.View, n *storage.Node, whole bool) {
	f, ok := a.UI.Form("Make a filesystem on "+n.Path, fsHelp()+".", []ui.Field{
		{Label: "Filesystem", Value: "ext4", Options: fsNames()},
		{Label: "Label", Help: "a name, may be empty"},
	})
	if !ok || !a.tool(v, fsTool(f[0])...) {
		return
	}
	a.change(storage.FormatID, "Delete and format", storage.FormatParams{Path: n.Path, FS: f[0], Label: strings.TrimSpace(f[1]), Whole: whole})
}

func (a *App) table(v storage.View, d *storage.Node) {
	f, ok := a.UI.Form("New partition table on "+d.Path, "gpt is right for all computers of the last ten years and more. dos is for very old ones.", []ui.Field{
		{Label: "Type", Value: "gpt", Options: []string{"gpt", "dos"}}})
	if ok && a.tool(v, "sfdisk") {
		a.change(storage.TableID, "Delete everything", storage.TableParams{Disk: d.Path, Type: f[0]})
	}
}

func (a *App) partition(v storage.View, d *storage.Node) {
	f, ok := a.UI.Form("Add a partition to "+d.Path, fsHelp()+".", []ui.Field{
		{Label: "Size", Value: "all", Help: "such as 20G, or all of the largest free place", Check: checkSize},
		{Label: "Filesystem", Value: "ext4", Options: fsNames(noFS)},
		{Label: "Label", Help: "a name, may be empty"},
	})
	if !ok {
		return
	}
	p := storage.PartParams{Action: storage.Add, Disk: d.Path, Size: f[0], FS: f[1], Label: strings.TrimSpace(f[2])}
	if p.FS == noFS {
		p.FS, p.Label = "", ""
	}
	if a.tool(v, append(fsTool(p.FS), "sfdisk")...) {
		a.change(storage.PartID, "Add", p)
	}
}

// --- health

func (a *App) health(v storage.View, d *storage.Node) {
	if !a.tool(v, "smartctl") {
		return
	}
	for {
		h, ok := query[storage.Health](a, storage.HealthID, storage.HealthParams{Disk: d.Path})
		if !ok {
			return
		}
		var m menuItems
		m.add("Details", "", func() { a.UI.Show(healthDocument(d, h)) })
		if h.CanTest && h.Test == "" {
			test := func(long bool) {
				if _, ok := a.change(storage.TestID, "Start", storage.TestParams{Disk: d.Path, Long: long}); ok {
					a.message("The test runs", "The disk works on it by itself. Look here again later for the result.")
				}
			}
			long := h.Time
			if long == "" {
				long = "up to some hours"
			}
			m.add("Short self-test", "a few minutes", func() { test(false) })
			m.add("Long self-test", long, func() { test(true) })
		}
		s := "State: " + h.Verdict + "."
		for _, r := range h.Reasons {
			s += " " + capital(r) + "."
		}
		if h.Test != "" {
			s += " A self-test runs now: " + h.Test + "."
		}
		if !a.choose("Health of "+d.Path, s, m) {
			return
		}
	}
}

func healthDocument(d *storage.Node, h storage.Health) ui.Document {
	var b ui.Block
	b.Add("State", "%s", h.Verdict)
	b.Add("Model", "%s", orUnknown(h.Model))
	b.Add("Serial number", "%s", orUnknown(h.Serial))
	if h.Celsius > 0 {
		b.Add("Temperature", "%d °C", h.Celsius)
	}
	if h.Hours > 0 {
		b.Add("Switched on for", "%d hours", h.Hours)
	}
	if h.Cycles > 0 {
		b.Add("Switched on", "%d times", h.Cycles)
	}
	if h.Worn >= 0 {
		b.Add("Expected life used", "%d%%", h.Worn)
	}
	for _, r := range h.Reasons {
		b.Notes = append(b.Notes, capital(r)+".")
	}
	b.Notes = append(b.Notes, "A disk can fail without any warning. Only a backup protects data.")
	doc := ui.Document{Title: "Health of " + d.Path, Blocks: []ui.Block{b}}
	if len(h.Tests) > 0 {
		doc.Blocks = append(doc.Blocks, ui.Block{Heading: "Last self-tests", Notes: h.Tests})
	}
	return doc
}

// --- mounts

func (a *App) mounts() {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		for _, e := range v.Fstab {
			state := "not mounted"
			if e.Mounted {
				state = "mounted"
			} else if e.FS == "swap" {
				state = "swap area"
			}
			m.add(e.Target, e.FS+", "+state, func() { a.entry(v, e) })
		}
		m.add("Add", "a filesystem that is not mounted", func() {
			var l []*storage.Node
			var items []ui.Item
			v.Walk(func(n *storage.Node, _ []*storage.Node) {
				if slices.Contains(append(fsNames(), "ext3", "ext2"), n.FS) && len(n.Mounts) == 0 && len(n.Fstab) == 0 && !slices.Contains(l, n) {
					l, items = append(l, n), append(items, ui.Item{Label: n.Path, Detail: describe(n)})
				}
			})
			if len(l) == 0 {
				a.message("Nothing to add", "Every filesystem that was found is mounted or listed already.")
				return
			}
			if i, ok := a.UI.Menu("Which filesystem?", "", items, "Back"); ok {
				a.mount(v, l[i], nil)
			}
		})
		if !a.choose("Mounted at every start", "These are the entries of /etc/fstab.", m) {
			return
		}
	}
}

func (a *App) entry(v storage.View, e storage.Entry) {
	var b ui.Block
	b.Add("Device", "%s", e.Spec)
	b.Add("Place", "%s", e.Target)
	b.Add("Filesystem", "%s", e.FS)
	b.Add("Options", "%s", e.Options)
	b.Add("Mounted now", "%s", yesNo(e.Mounted))
	b.Add("Start without it", "%s", yesNo(e.Nofail()))
	if e.Vital() {
		b.Notes = []string{"This belongs to the running system. DAST does not change it."}
		a.UI.Show(ui.Document{Title: e.Target, Blocks: []ui.Block{b}})
		return
	}
	var m menuItems
	m.add("Details", "", func() { a.UI.Show(ui.Document{Title: e.Target, Blocks: []ui.Block{b}}) })
	var n *storage.Node
	v.Walk(func(x *storage.Node, _ []*storage.Node) {
		if slices.Contains(x.Fstab, e.Target) {
			n = x
		}
	})
	if n != nil {
		m.add("Change", "", func() { a.mount(v, n, &e) })
	}
	m.add("Remove", "unmounts it; the data stays", func() {
		a.change(storage.MountID, "Remove", storage.MountParams{Action: storage.Delete, Was: e.Target})
	})
	a.choose(e.Target, "", m)
}

// mount asks how to mount a filesystem. With old it changes that entry.
func (a *App) mount(_ storage.View, n *storage.Node, old *storage.Entry) {
	name := n.Label
	if name == "" {
		name = path.Base(n.Path)
	}
	p := storage.MountParams{Action: storage.Add, Device: n.Path, Target: "/srv/" + strings.ToLower(strings.ReplaceAll(name, " ", "-"))}
	needed, options := "no", ""
	if old != nil {
		p = storage.MountParams{Action: storage.Change, Was: old.Target, Target: old.Target}
		options, needed = old.Extra(), yesNo(!old.Nofail())
	}
	f, ok := a.UI.Form("Mount "+n.Path, describe(n)+".", []ui.Field{
		{Label: "Place", Value: p.Target, Help: "a directory, such as /srv/data", Check: storage.CheckTarget},
		{Label: "Owner of the files", Help: "an account, or empty. Works on FAT, exFAT and NTFS, and for a Linux filesystem that is still empty"},
		{Label: "More options", Value: options, Help: "such as noatime,ro; may be empty"},
		{Label: "Start only with it", Value: needed, Options: []string{"no", "yes"}, Help: "with yes the computer does not finish its start if the disk is missing"},
	})
	if !ok {
		return
	}
	p.Target, p.Owner, p.Options, p.Needed = f[0], strings.TrimSpace(f[1]), strings.TrimSpace(f[2]), f[3] == "yes"
	a.change(storage.MountID, "Mount", p)
}

// --- volume groups

// choices lists disks and partitions that could become part of something new.
func choices(v storage.View) (l []*storage.Node, items []ui.Item) {
	v.Walk(func(n *storage.Node, _ []*storage.Node) {
		if n.Type != "disk" && n.Type != "part" && !strings.HasPrefix(n.Type, "raid") || n.Type == "disk" && len(n.Children) > 0 || n.ReadOnly || slices.Contains(l, n) {
			return
		}
		if v.MayChange(n) == nil {
			l, items = append(l, n), append(items, ui.Item{Label: n.Path, Detail: describe(n)})
		}
	})
	return
}

// pick lets the person choose a device whose content will be deleted.
func (a *App) pick(v storage.View, title string, but ...string) (string, bool) {
	l, items := choices(v)
	for i := len(l) - 1; i >= 0; i-- {
		if slices.Contains(but, l[i].Path) {
			l, items = slices.Delete(l, i, i+1), slices.Delete(items, i, i+1)
		}
	}
	if len(l) == 0 {
		a.message("No free device", "There is no disk or partition that is not in use. A disk with partitions needs a new partition table first, or a partition of it is chosen.")
		return "", false
	}
	i, ok := a.UI.Menu(title, "Everything on the chosen device will be deleted.", items, "Back")
	if !ok {
		return "", false
	}
	return l[i].Path, true
}

func checkNewName(s string) error {
	if s == "" {
		return errors.New("this must not be empty")
	}
	return storage.CheckName(s)
}

func (a *App) groups() {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		for _, g := range v.Groups {
			m.add(g.Name, fmt.Sprintf("%s, %s free, %d volumes", storage.Size(g.Size), storage.Size(g.Free), len(g.Volumes)), func() { a.group(g.Name) })
		}
		m.add("New volume group", "", func() {
			if !a.tool(v, "lvm") {
				return
			}
			p, ok := a.pick(v, "First device of the group")
			if !ok {
				return
			}
			if f, ok := a.UI.Form("New volume group", "", []ui.Field{{Label: "Name", Value: "data", Check: checkNewName}}); ok {
				a.change(storage.GroupID, "Delete everything and make the group", storage.GroupParams{Action: storage.Add, Name: f[0], Devices: []string{p}})
			}
		})
		if !a.choose("Volume groups", "A volume group joins disks into one space. Volumes in it can be enlarged while they are in use.", m) {
			return
		}
	}
}

func (a *App) group(name string) {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		g, ok := v.Group(name)
		if !ok {
			return
		}
		var m menuItems
		for _, x := range g.Volumes {
			m.add(x.Name, storage.Size(x.Size), func() { a.volume(v, g, x) })
		}
		if g.Free > 0 {
			m.add("New volume", storage.Size(g.Free)+" free", func() { a.newVolume(v, g) })
		}
		m.add("Add a device", "", func() {
			if p, ok := a.pick(v, "Add to "+name); ok {
				a.change(storage.GroupID, "Delete everything and add it", storage.GroupParams{Action: storage.Change, Name: name, Devices: []string{p}})
			}
		})
		if len(g.Volumes) == 0 {
			m.add("Delete the group", "", func() {
				a.change(storage.GroupID, "Delete", storage.GroupParams{Action: storage.Delete, Name: name})
			})
		}
		if !a.choose("Volume group "+name, "Devices: "+strings.Join(g.Members, ", "), m) {
			return
		}
	}
}

func (a *App) newVolume(v storage.View, g storage.Group) {
	f, ok := a.UI.Form("New volume in "+g.Name, fsHelp()+".", []ui.Field{
		{Label: "Name", Check: checkNewName},
		{Label: "Size", Value: "all", Help: "such as 20G, or all that is free. Free space is useful for later", Check: checkSize},
		{Label: "Filesystem", Value: "ext4", Options: fsNames(noFS)},
	})
	if !ok {
		return
	}
	p := storage.VolumeParams{Action: storage.Add, Group: g.Name, Name: f[0], Size: f[1], FS: f[2]}
	if p.FS == noFS {
		p.FS = ""
	}
	if a.tool(v, fsTool(p.FS)...) {
		a.change(storage.VolumeID, "Make", p)
	}
}

func (a *App) volume(v storage.View, g storage.Group, x storage.Volume) {
	var m menuItems
	if n := v.Find(storage.Mapped(g.Name, x.Name)); n != nil {
		m.add("Open", describe(n), func() { a.node(n.Path) })
	}
	m.add("Delete the volume", "with what is on it", func() {
		a.change(storage.VolumeID, "Delete", storage.VolumeParams{Action: storage.Delete, Group: g.Name, Name: x.Name})
	})
	a.choose(g.Name+"/"+x.Name, "", m)
}

// --- mirrors

func (a *App) arrays() {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		for _, x := range v.Arrays {
			m.add(x.Name, arrayState(x), func() { a.array(x.Name) })
		}
		m.add("New mirror (RAID 1)", "from two disks", func() {
			if !a.tool(v, "mdadm") {
				return
			}
			one, ok := a.pick(v, "First device")
			if !ok {
				return
			}
			two, ok := a.pick(v, "Second device, on another disk", one)
			if !ok {
				return
			}
			if f, ok := a.UI.Form("New mirror", "", []ui.Field{{Label: "Name", Value: "mirror", Check: checkNewName}}); ok {
				a.change(storage.RaidID, "Delete everything and make the mirror", storage.RaidParams{Action: storage.Add, Name: f[0], Devices: []string{one, two}})
			}
		})
		if !a.choose("Mirrors (RAID)", "A mirror keeps all data on two disks, so one of them may fail. It does not replace a backup.", m) {
			return
		}
	}
}

func arrayState(x storage.Array) string {
	s := fmt.Sprintf("%s, %s", x.Level, storage.Size(x.Size))
	switch {
	case x.Action != "":
		s += fmt.Sprintf(", %s %d%%", x.Action, x.Percent)
	case x.Missing > 0:
		s += fmt.Sprintf(", LACKS %d of %d devices", x.Missing, x.Disks)
	default:
		s += ", complete"
	}
	return s
}

func (a *App) array(name string) {
	for {
		v, ok := query[storage.View](a, storage.ViewID, struct{}{})
		if !ok {
			return
		}
		x, ok := v.Array(name)
		if !ok {
			return
		}
		var m menuItems
		replace := func(old string) {
			if p, ok := a.pick(v, "New device for "+x.Name); ok && a.tool(v, "mdadm") {
				a.change(storage.RaidID, "Delete everything and put it in", storage.RaidParams{Action: storage.Replace, Name: x.Name, Old: old, Devices: []string{p}})
			}
		}
		if n := v.Find(x.Dev); n != nil {
			m.add("Open", describe(n), func() { a.node(n.Path) })
		}
		mirror := x.Level == "raid1"
		for _, d := range x.Members {
			m.add(d.Path, strings.ReplaceAll(d.State, "in_sync", "works"), func() {
				var m menuItems
				if mirror {
					m.add("Replace by another device", "", func() { replace(d.Path) })
				}
				if d.State == storage.Gone || strings.Contains(d.State, "faulty") {
					m.add("Take out", "", func() {
						a.change(storage.RaidID, "Take out", storage.RaidParams{Action: storage.Release, Name: x.Name, Old: d.Path})
					})
				}
				a.choose(d.Path, "Part of "+x.Name+", state: "+d.State, m)
			})
		}
		if x.Missing > 0 && mirror {
			m.add("Fill the empty place", "with a new device", func() { replace("") })
		}
		m.add("Delete the RAID", "with what is on it", func() {
			a.change(storage.RaidID, "Delete", storage.RaidParams{Action: storage.Delete, Name: x.Name})
		})
		if !a.choose("RAID "+x.Name, arrayState(x), m) {
			return
		}
	}
}

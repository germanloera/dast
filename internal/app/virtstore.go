package app

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
	"github.com/germanloera/dast/internal/virt"
)

// --- networks

func (a *App) virtNetworks() {
	for {
		v, ok := a.virtView(true)
		if !ok {
			return
		}
		var m menuItems
		for _, n := range v.Networks {
			d := map[bool]string{true: "active", false: "switched off"}[n.Active] + ", " + n.Kind
			if len(n.Subnets) > 0 {
				d += ", " + strings.Join(n.Subnets, " ")
			}
			m.add(n.Name, d, func() { a.virtNetwork(n.UUID) })
		}
		m.add("Create a network", "", a.newVirtNetwork)
		if !a.choose("Networks of machines", "Bridges of this computer are made in Network Management.", m) {
			return
		}
	}
}

func (a *App) virtNetwork(id string) {
	for {
		v, ok := a.virtView(true)
		if !ok {
			return
		}
		n, ok := v.Network(id)
		if !ok {
			return
		}
		var m menuItems
		do := func(label, detail, action string) {
			m.add(label, detail, func() { a.change(virt.NetworkID, label, virt.NetworkParams{Action: action, UUID: id}) })
		}
		m.add("Details", "", func() { a.UI.Show(virtNetworkDocument(v, n)) })
		if n.Active {
			do("Switch off", "", virt.Stop)
		} else {
			do("Start", "", virt.Start)
		}
		if n.Persistent {
			if n.Autostart {
				do("Do not start with the computer", "", virt.Manual)
			} else {
				do("Start with the computer", "", virt.Auto)
			}
			if len(n.Subnets) > 0 {
				m.add("Fixed addresses and names", fmt.Sprint(len(n.Hosts)+len(n.Names)), func() { a.virtHosts(v, n) })
			}
			do("Delete", "", virt.Remove)
		}
		if !a.choose("Network "+n.Name, capital(virt.KindWords(n.Kind))+".", m) {
			return
		}
	}
}

func virtNetworkDocument(v virt.View, n virt.Network) ui.Document {
	var b, l, u ui.Block
	b.Add("Kind", "%s", virt.KindWords(n.Kind))
	b.Add("State", "%s", map[bool]string{true: "active", false: "switched off"}[n.Active])
	b.Add("With the computer", "%s", yesNo(n.Autostart))
	b.Add("Link here", "%s", orElse(n.Bridge, "none"))
	b.Add("Addresses", "%s", orNone(n.Subnets))
	b.Add("This computer", "%s", orNone(n.Gateways))
	for _, s := range n.DHCP {
		b.Add("Given out", "%s to %s", s.From, s.To)
	}
	if n.VLAN != "" {
		b.Add("VLAN", "%s", n.VLAN)
	}
	if n.Domain != "" {
		b.Add("Names end with", "%s", n.Domain)
	}
	for _, h := range n.Hosts {
		b.Add("Fixed", "%s for %s", h.IP, strings.TrimSpace(h.MAC+" "+h.Name))
	}
	for _, h := range n.Names {
		b.Add("Name", "%s is %s", strings.Join(h.Names, " "), h.IP)
	}
	l.Heading = "Addresses in use"
	for _, x := range n.Leases {
		l.Add(x.Address, "%s %s", x.MAC, x.Name)
	}
	u.Heading = "Machines"
	for _, m := range v.Machines {
		for _, c := range m.Next.NICs {
			if c.Type == "network" && c.Source == n.Name {
				u.Add(m.Name, "%s", c.MAC)
			}
		}
	}
	return ui.Document{Title: "Network " + n.Name, Blocks: nonEmpty(b, u, l)}
}

func (a *App) virtHosts(v virt.View, n virt.Network) {
	var m menuItems
	for _, h := range n.Hosts {
		m.add("Remove "+h.IP, strings.TrimSpace(h.MAC+" "+h.Name), func() {
			a.change(virt.HostID, "Remove", virt.HostParams{UUID: n.UUID, Remove: true, MAC: h.MAC, IP: h.IP, Name: h.Name})
		})
	}
	for _, h := range n.Names {
		for _, name := range h.Names {
			m.add("Remove the name "+name, h.IP, func() {
				a.change(virt.HostID, "Remove", virt.HostParams{UUID: n.UUID, Remove: true, IP: h.IP, Name: name})
			})
		}
	}
	m.add("Fixed address for a machine", "", func() {
		var items []ui.Item
		var macs, names []string
		for _, x := range v.Machines {
			for _, c := range x.Next.NICs {
				if c.Type == "network" && c.Source == n.Name {
					items = append(items, ui.Item{Label: x.Name, Detail: c.MAC})
					macs, names = append(macs, c.MAC), append(names, x.Name)
				}
			}
		}
		mac, name := "", ""
		if len(items) > 0 {
			items = append(items, ui.Item{Label: "Another network card"})
			k, ok := a.UI.Menu("For which machine?", "", items, "Back")
			if !ok {
				return
			}
			if k < len(macs) {
				mac, name = macs[k], names[k]
			}
		}
		f, ok := a.UI.Form("Fixed address", "The network always gives this address to this card.", []ui.Field{
			{Label: "Network card", Value: mac, Help: "such as 52:54:00:12:34:56", Check: virt.ValidMAC},
			{Label: "Address", Help: "free, from " + strings.Join(n.Subnets, " "), Check: validation.IP},
			{Label: "Name", Value: name, Help: "machines in this network can use it", Check: optional(virt.ValidHost)},
		})
		if ok {
			a.change(virt.HostID, "Save", virt.HostParams{UUID: n.UUID, MAC: f[0], IP: f[1], Name: f[2]})
		}
	})
	m.add("Name for an address", "", func() {
		f, ok := a.UI.Form("Name", "Machines in this network find the address under this name.", []ui.Field{
			{Label: "Address", Check: validation.IP},
			{Label: "Name", Check: virt.ValidHost},
		})
		if ok {
			a.change(virt.HostID, "Save", virt.HostParams{UUID: n.UUID, IP: f[0], Name: f[1]})
		}
	})
	a.choose("Fixed addresses and names in "+n.Name, "", m)
}

func (a *App) newVirtNetwork() {
	s, ok := query[virt.Suggestion](a, virt.FreeID, struct{}{})
	if !ok {
		return
	}
	kinds := []string{virt.NAT, virt.Isolated, virt.Bridged}
	n, ok := a.UI.Menu("What kind of network?", "", []ui.Item{
		{Label: "Behind this computer (NAT)", Detail: "machines reach the outside, but are not reached from there"},
		{Label: "Isolated", Detail: "machines reach only each other and this computer"},
		{Label: "Over a bridge", Detail: "machines are in the same network as this computer"},
	}, "Back")
	if !ok {
		return
	}
	p := virt.NetworkParams{Action: virt.Create, Kind: kinds[n]}
	name := ui.Field{Label: "Name", Value: p.Kind, Check: virt.ValidName}
	if p.Kind == virt.Bridged {
		var l, help []string
		for _, b := range s.Bridges {
			l, help = append(l, b.Name), append(help, b.Name+" with "+orNone(b.Members))
		}
		if len(l) == 0 {
			a.message("No bridge", "This computer has no bridge. Network Management can make one, and takes it back if your connection breaks.")
			return
		}
		f, ok := a.UI.Form("Network over a bridge", "", []ui.Field{
			name,
			{Label: "Bridge", Value: l[0], Options: l, Help: strings.Join(help, "; ")},
			{Label: "VLAN", Value: "0", Help: "a number from 1 to 4094 on a bridge that keeps VLANs apart, 0 for none", Check: checkVLAN},
		})
		if !ok {
			return
		}
		p.Name, p.Bridge = f[0], f[1]
		p.VLAN, _ = strconv.Atoi(f[2]) // checked by the form
	} else {
		from, to := spanOf(s.Subnet)
		f, ok := a.UI.Form("Network", "DAST compares the addresses with the networks of this computer, of Docker and of other machines.", []ui.Field{
			name,
			{Label: "Addresses", Value: s.Subnet, Help: "this computer gets the first one", Check: virt.ValidSubnet},
			{Label: "Give out from", Value: from, Help: "empty: the network gives out no addresses", Check: optional(validation.IP)},
			{Label: "to", Value: to, Check: optional(validation.IP)},
			{Label: "Names end with", Help: "such as lab.home. Empty for nothing", Check: optional(virt.ValidHost)},
		})
		if !ok {
			return
		}
		p.Name, p.Subnet, p.From, p.To, p.Domain = f[0], f[1], f[2], f[3], f[4]
		if p.Subnet != s.Subnet && p.From == from && p.To == to {
			p.From, p.To = spanOf(p.Subnet) // only the subnet was changed
		}
	}
	a.change(virt.NetworkID, "Create", p)
}

// spanOf suggests the addresses that are given out: the second half of a
// network of usual size, so that the first half is free for fixed ones.
func spanOf(subnet string) (from, to string) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 28 {
		return "", ""
	}
	b := p.Masked().Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	all := uint32(1) << (32 - p.Bits())
	at := func(i uint32) string {
		x := n + i
		return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)}).String()
	}
	return at(all / 2), at(all - 2)
}

// --- pools

func (a *App) pools() {
	for {
		v, ok := a.virtView(true)
		if !ok {
			return
		}
		var m menuItems
		for _, p := range v.Pools {
			d := poolWords(p)
			if p.Active {
				d += ", " + size(p.Available) + " of " + size(p.Capacity) + " free"
			}
			m.add(p.Name, d, func() { a.pool(p.UUID) })
		}
		m.add("Make a pool", "", func() { a.newPool(v) })
		if !a.choose("Storage pools", "A pool is a place for the disks of machines.", m) {
			return
		}
	}
}

func poolWords(p virt.Pool) string {
	s := map[string]string{virt.DirPool: "directory " + p.Path, virt.FSPool: "filesystem on " + p.Source, virt.LVMPool: "volume group " + p.Source}[p.Type]
	if s == "" {
		s = p.Type
	}
	if !p.Active {
		s += ", switched off"
	}
	return s
}

func (a *App) pool(id string) {
	for {
		v, ok := a.virtView(true)
		if !ok {
			return
		}
		p, ok := v.Pool(id)
		if !ok {
			return
		}
		var m menuItems
		do := func(label, detail, action string) {
			m.add(label, detail, func() { a.change(virt.PoolID, label, virt.PoolChange{Action: action, UUID: id}) })
		}
		if p.Active {
			l, ok := query[[]virt.Volume](a, virt.VolumesID, virt.PoolParams{UUID: id})
			if !ok {
				return
			}
			for _, x := range l {
				m.add(x.Name, volumeWords(x), func() { a.poolVolume(p, x) })
			}
			if p.Usable() {
				m.add("New disk", "empty", func() { a.newPoolVolume(v, p) })
				m.add("Copy a file into the pool", "", func() { a.importVolume(v, p) })
				if p.Type != virt.LVMPool {
					m.add("Download an image", "you give the address and the checksum", func() { a.downloadImage(p) })
				}
			}
			do("Switch off", "the disks stay", virt.Stop)
		} else {
			do("Start", "", virt.Start)
		}
		if p.Persistent {
			if p.Autostart {
				do("Do not start with the computer", "", virt.Manual)
			} else {
				do("Start with the computer", "", virt.Auto)
			}
			do("Forget the pool", "the disks stay where they are", virt.Remove)
		}
		if !a.choose("Pool "+p.Name, capital(poolWords(p))+".", m) {
			return
		}
	}
}

func volumeWords(x virt.Volume) string {
	s := orElse(x.Format, "unknown format") + ", " + size(x.Size)
	if x.Used >= 0 && x.Used != x.Size {
		s += ", " + size(x.Used) + " used"
	}
	if len(x.Users) > 0 {
		s += ", used by " + strings.Join(x.Users, ", ")
	}
	if x.Trouble != "" {
		s += ", " + x.Trouble
	}
	return s
}

func (a *App) poolVolume(p virt.Pool, x virt.Volume) {
	var b ui.Block
	b.Add("File", "%s", x.Path)
	b.Add("Kind", "%s", volumeWords(x))
	if x.Backing != "" {
		b.Add("Based on", "%s", x.Backing)
	}
	var m menuItems
	m.add("Details", "", func() { a.UI.Show(ui.Document{Title: x.Name, Blocks: []ui.Block{b}}) })
	if p.Usable() {
		m.add("Enlarge", "", func() {
			f, ok := a.UI.Form("Enlarge "+x.Name, "Disks cannot shrink.", []ui.Field{{Label: "New size", Value: sizeText(x.Size), Check: checkDiskSize}})
			if ok {
				n, _ := readSize(f[0]) // checked by the form
				a.change(virt.VolumeID, "Enlarge", virt.VolumeParams{Action: virt.Grow, Pool: p.UUID, Name: x.Name, Size: n})
			}
		})
		m.add("Delete", "cannot be undone", func() {
			a.change(virt.VolumeID, "Delete", virt.VolumeParams{Action: virt.Remove, Pool: p.UUID, Name: x.Name})
		})
	}
	a.choose("Disk "+x.Name, capital(volumeWords(x))+".", m)
}

func (a *App) newPoolVolume(v virt.View, p virt.Pool) {
	formats := []string{"qcow2", "raw"}
	if p.Type == virt.LVMPool {
		formats = formats[1:]
	}
	f, ok := a.UI.Form("New disk in "+p.Name, "", []ui.Field{
		{Label: "Name", Value: "data", Check: virt.ValidName},
		{Label: "Size", Value: "20G", Check: checkDiskSize},
		{Label: "Format", Value: formats[0], Options: formats},
	})
	if ok {
		n, _ := readSize(f[1]) // checked by the form
		a.change(virt.VolumeID, "Create", virt.VolumeParams{Action: virt.Create, Pool: p.UUID, Name: fileName(v, p.Name, f[0], f[2]), Size: n, Format: f[2]})
	}
}

func (a *App) importVolume(v virt.View, p virt.Pool) {
	f, ok := a.UI.Form("Copy a file into "+p.Name, "The file stays as it is.", []ui.Field{
		{Label: "File", Help: "a disk (qcow2, raw) or a CD (iso)", Check: validation.AbsPath},
		{Label: "Name", Help: "empty: that of the file", Check: optional(virt.ValidName)},
	})
	if !ok {
		return
	}
	x, ok := query[virt.File](a, virt.InspectID, virt.FileParams{Path: f[0]})
	if !ok {
		return
	}
	name := orElse(f[1], path.Base(f[0]))
	if f[1] != "" {
		name = fileName(v, p.Name, f[1], x.Format)
	}
	a.change(virt.VolumeID, "Copy", virt.VolumeParams{Action: virt.Import, Pool: p.UUID, Name: name, From: f[0]})
}

func (a *App) downloadImage(p virt.Pool) {
	f, ok := a.UI.Form("Download an image into "+p.Name, "DAST knows no addresses. Take the address and the checksum from the page of the system, and compare them there.", []ui.Field{
		{Label: "Address", Help: "begins with https://", Check: virt.ValidURL},
		{Label: "Checksum", Help: "SHA-256 or SHA-512 of the file", Check: virt.ValidSum},
		{Label: "Name", Help: "empty: that in the address", Check: optional(virt.ValidName)},
	})
	if !ok {
		return
	}
	name := f[2]
	if name == "" {
		u, _, _ := strings.Cut(f[0], "?")
		if name = path.Base(u); virt.ValidName(name) != nil {
			a.message("Not accepted", "The address does not end with a usable name. Enter one.")
			return
		}
	}
	a.change(virt.DownloadID, "Download", virt.DownloadParams{URL: f[0], Sum: f[1], Pool: p.Name, Name: name})
}

func (a *App) newPool(v virt.View) {
	kinds := []string{virt.DirPool, virt.FSPool, virt.LVMPool}
	items := []ui.Item{
		{Label: "A directory", Detail: "disks are files; usual"},
		{Label: "A filesystem", Detail: "a partition only for machines, mounted by libvirt"},
		{Label: "An LVM volume group", Detail: "each disk is a logical volume"},
	}
	if !v.Host.LVM {
		items = items[:2]
	}
	n, ok := a.UI.Menu("What kind of pool?", "", items, "Back")
	if !ok {
		return
	}
	p := virt.PoolChange{Action: virt.Create, Type: kinds[n]}
	name := usualPool.Name
	for _, x := range v.Pools {
		if x.Name == name {
			name = map[string]string{virt.DirPool: "disks", virt.FSPool: "filesystem", virt.LVMPool: "lvm"}[p.Type]
		}
	}
	f := []ui.Field{{Label: "Name", Value: name, Check: virt.ValidName}}
	place := ui.Field{Label: "Directory", Value: usualPool.Path, Help: "QEMU has to reach it, so a home directory does not work", Check: validation.AbsPath}
	if name != usualPool.Name {
		place.Value = "/srv/" + name
	}
	switch p.Type {
	case virt.DirPool:
		f = append(f, place)
	case virt.FSPool:
		f = append(f, ui.Field{Label: "Partition", Help: "such as /dev/sdb1, with a filesystem. Storage Management can make one", Check: validation.AbsPath}, place)
	case virt.LVMPool:
		f = append(f, ui.Field{Label: "Volume group", Help: "it must exist. Storage Management can make one", Check: func(s string) error {
			if s == "" || strings.ContainsAny(s, "/ ") {
				return errors.New("enter the name of a volume group")
			}
			return nil
		}})
	}
	w, ok := a.UI.Form("New storage pool", "", f)
	if !ok {
		return
	}
	switch p.Name = w[0]; p.Type {
	case virt.DirPool:
		p.Path = w[1]
	case virt.FSPool:
		p.Source, p.Path = w[1], w[2]
	case virt.LVMPool:
		p.Source = w[1]
	}
	a.change(virt.PoolID, "Create", p)
}

// --- backups

// machineBackups lists backups, "" for the usual directory.
func (a *App) machineBackups(dir string) {
	for {
		l, ok := query[[]virt.Saved](a, virt.BackupsID, virt.BackupsParams{Dir: dir})
		if !ok {
			return
		}
		var m menuItems
		for _, s := range l {
			m.add(orElse(s.Name, path.Base(s.Dir)), savedWords(s), func() { a.machineBackup(s) })
		}
		m.add("Look in another directory", "", func() {
			if f, ok := a.UI.Form("Backups", "", []ui.Field{{Label: "Directory", Value: orElse(dir, virt.BackupDir), Check: validation.AbsPath}}); ok {
				dir = f[0]
			}
		})
		if !a.choose("Backups of machines", "In "+orElse(dir, virt.BackupDir)+". A backup on the same disk does not help if the disk breaks: copy it elsewhere, for example with SCP.", m) {
			return
		}
	}
}

func savedWords(s virt.Saved) string {
	if s.Damaged != "" {
		return "damaged: " + s.Damaged
	}
	t := s.Time.Local().Format("2006-01-02 15:04") + ", " + size(s.Total())
	switch {
	case s.Frozen:
		t += ", made while it ran"
	case s.Live:
		t += ", made while it ran, as after a power failure"
	}
	return t
}

func (a *App) machineBackup(s virt.Saved) {
	var m menuItems
	if s.Damaged == "" {
		m.add("Restore", "as a machine with a free name", func() {
			v, ok := a.virtView(true)
			if !ok {
				return
			}
			pool, ok := poolField(v, "Pool")
			if !ok {
				a.message("No storage pool", "There is no storage pool for the disks.")
				return
			}
			same, name := true, s.Name
			for _, x := range v.Machines {
				same = same && x.UUID != s.UUID
			}
			name = strings.TrimSpace(name)
			taken := func(n string) bool {
				for _, x := range v.Machines {
					if x.Name == n {
						return true
					}
				}
				return false
			}
			for i := 2; taken(name); i++ {
				name = fmt.Sprintf("%s-%d", s.Name, i)
			}
			f, ok := a.UI.Form("Restore "+s.Name, "DAST compares all checksums first.", []ui.Field{
				{Label: "Name", Value: name, Check: virt.ValidName},
				pool,
				onOff("The same machine again", same, "yes keeps its identity and network addresses, which works only if the old one is gone. no makes a new one beside it"),
			})
			if ok {
				a.change(virt.RestoreID, "Restore", virt.RestoreParams{Dir: s.Dir, Name: f[0], Pool: f[1], Same: f[2] == "yes"})
			}
		})
	}
	m.add("Delete the backup", "cannot be undone", func() {
		a.change(virt.RestoreID, "Delete", virt.RestoreParams{Dir: s.Dir, Remove: true})
	})
	a.choose("Backup of "+orElse(s.Name, path.Base(s.Dir)), capital(savedWords(s))+".", m)
}

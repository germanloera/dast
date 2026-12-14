package app

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/sshkeys"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
	"github.com/germanloera/dast/internal/virt"
)

// usualPool is where libvirt keeps disks if nobody says something else.
var usualPool = virt.PoolChange{Action: virt.Create, Name: "default", Type: virt.DirPool, Path: "/var/lib/libvirt/images"}

// readyForMachines offers what a first machine needs: a pool and a network.
func (a *App) readyForMachines() (virt.View, bool) {
	v, ok := a.virtView(true)
	if !ok {
		return v, false
	}
	if !v.Asked {
		a.message("Not available", "libvirt does not answer. Start it first.", v.Trouble)
		return v, false
	}
	if len(usablePools(v)) == 0 {
		if i := slices.IndexFunc(v.Pools, func(p virt.Pool) bool { return p.Usable() }); i >= 0 {
			a.message("Storage", "The storage pool "+v.Pools[i].Name+" is switched off. A machine needs one, so DAST offers to start it.")
			_, ok = a.change(virt.PoolID, "Start", virt.PoolChange{Action: virt.Start, UUID: v.Pools[i].UUID})
		} else {
			a.message("Storage", "There is no place for the disks of machines yet. DAST offers to make the usual one.")
			_, ok = a.change(virt.PoolID, "Make it", usualPool)
		}
		if !ok {
			return v, false
		}
	}
	if !slices.ContainsFunc(v.Networks, func(n virt.Network) bool { return n.Active }) {
		if i := slices.IndexFunc(v.Networks, func(n virt.Network) bool { return n.Name == "default" }); i >= 0 {
			a.message("Network", "No virtual network is active. DAST offers to start the usual one. You can also go on without it.")
			a.change(virt.NetworkID, "Start", virt.NetworkParams{Action: virt.Start, UUID: v.Networks[i].UUID})
		}
	}
	return a.virtView(true)
}

// draft is a machine that is being described.
type draft struct {
	p    virt.CreateParams
	sys  virt.System
	from string // what it starts from
}

const (
	fromISO   = "An installation CD (ISO file)"
	fromCloud = "A ready image for clouds"
	fromDisk  = "An existing disk"
	fromNet   = "The network (PXE)"
)

func (a *App) newMachine() {
	v, ok := a.readyForMachines()
	if !ok {
		return
	}
	near, ok := query[virt.Suggestion](a, virt.FreeID, struct{}{})
	if !ok {
		return
	}
	d := draft{}
	if d.sys, ok = a.chooseSystem(); !ok {
		return
	}
	from := []string{fromISO, fromCloud, fromDisk, fromNet}
	n, ok := a.UI.Menu("What does the machine start from?", "", []ui.Item{
		{Label: from[0], Detail: "you install the system yourself"},
		{Label: from[1], Detail: "DAST copies it and sets up a user (cloud-init)"},
		{Label: from[2], Detail: "a file or device that has a system already"},
		{Label: from[3], Detail: "a server in the network gives the system"},
	}, "Back")
	if !ok {
		return
	}
	d.from = from[n]
	if !a.simpleMachine(v, near, &d) {
		return
	}
	for {
		var m menuItems
		done := false
		m.add("Create the machine", "shows the plan first", func() { _, done = a.change(virt.CreateID, "Create", d.p) })
		m.add("More: processors", cpuWords(d.p.CPU), func() { a.moreCPU(v, &d.p.CPU) })
		m.add("More: memory", sizeText(d.p.Memory.Size), func() { a.moreMemory(&d.p.Memory) })
		m.add("More: disks", fmt.Sprint(len(d.p.Disks)), func() { a.moreDisks(v, &d) })
		m.add("More: network cards", fmt.Sprint(len(d.p.NICs)), func() { a.moreCards(v, near, &d.p) })
		m.add("More: firmware", strings.ToUpper(d.p.Firmware)+map[bool]string{true: ", TPM 2.0"}[d.p.TPM], func() { a.moreFirmware(&d.p) })
		m.add("More: screen and start", strings.ToUpper(d.p.Screen.Type), func() { a.moreScreen(&d.p) })
		if !a.choose("New machine "+d.p.Name, machineWords(d), m) || done {
			return
		}
	}
}

func cpuWords(p virt.CPUParams) string {
	s := strconv.Itoa(p.Count)
	if p.Pin != "" {
		s += ", bound to " + p.Pin
	}
	return s
}

func machineWords(d draft) string {
	s := orElse(d.sys.Name, "Unknown system") + ", " + count(d.p.CPU.Count, "processor") + ", " + sizeText(d.p.Memory.Size) + " memory"
	for _, x := range d.p.Disks {
		if x.Path != "" {
			s += ", disk " + x.Path
		} else {
			s += ", disk " + sizeText(x.Size) + " in " + x.Pool
		}
	}
	for _, n := range d.p.NICs {
		s += ", " + orElse(n.Network, n.Bridge)
	}
	return s + "."
}

func (a *App) chooseSystem() (virt.System, bool) {
	l := virt.Systems(a.Host.FS)
	items := []ui.Item{{Label: "Another system, or not known", Detail: "general settings"}}
	for _, s := range l {
		d := s.Date
		if s.Ended != "" {
			d += ", without updates since " + s.Ended
		}
		items = append(items, ui.Item{Label: s.Name, Detail: d})
	}
	n, ok := a.UI.Menu("Which system will run in it?", "DAST uses this for suggestions.", items, "Back")
	if !ok || n == 0 {
		return virt.System{}, ok
	}
	return l[n-1], true
}

// simpleMachine asks for what every machine needs.
func (a *App) simpleMachine(v virt.View, near virt.Suggestion, d *draft) bool {
	windows := d.sys.Windows()
	memory, disk, cpus := int64(2<<30), int64(20<<30), 2
	if d.sys.Memory > 0 {
		memory = d.sys.Memory
	}
	if d.sys.Disk > 0 {
		disk = d.sys.Disk
	}
	cpus = min(max(cpus, d.sys.CPUs), max(1, len(v.Host.CPUs)))
	pool, ok := poolField(v, "Storage pool")
	if !ok {
		a.message("No storage pool", "There is no storage pool where DAST can make a disk.")
		return false
	}
	nets := append(where(v, near), "none")
	f := []ui.Field{
		{Label: "Name", Value: freeName(v, d.sys), Check: func(s string) error {
			if slices.ContainsFunc(v.Machines, func(m virt.Machine) bool { return m.Name == s }) {
				return errors.New("there is already a machine with this name")
			}
			return virt.ValidName(s)
		}},
		{Label: "Processors", Value: strconv.Itoa(cpus), Check: validation.IntRange(1, 255), Help: fmt.Sprintf("this computer has %d", len(v.Host.CPUs))},
		{Label: "Memory", Value: sizeText(memory), Check: checkDiskSize, Help: size(v.Host.Available) + " are available now"},
		{Label: "Network", Value: nets[0], Options: nets},
		pool,
		{Label: "Size of the disk", Value: sizeText(disk), Check: checkDiskSize},
	}
	switch d.from {
	case fromISO:
		f = append(f, ui.Field{Label: "ISO file", Help: "for example " + usualPool.Path + "/debian.iso. QEMU must be able to read it", Check: validation.AbsPath})
	case fromCloud:
		f = append(f, ui.Field{Label: "Image", Help: "file with the image. It is copied and stays as it is. A pool can download one", Check: validation.AbsPath})
	case fromDisk:
		f = append(f[:4], ui.Field{Label: "Disk", Help: "file or device. The machine uses it itself and writes to it", Check: validation.AbsPath})
	}
	w, ok := a.UI.Form("New machine", "The rest has usual values and can be changed afterwards.", f)
	if !ok {
		return false
	}
	p := virt.CreateParams{Name: w[0], System: d.sys.ID, Firmware: virt.BIOS, Serial: true, Start: true}
	p.CPU = virt.CPUParams{Model: virt.Same}
	p.CPU.Count, _ = strconv.Atoi(w[1]) // checked by the form
	p.Memory.Balloon = true
	p.Memory.Size, _ = readSize(w[2])
	p.Screen.Type = virt.VNC
	if _, ok := v.Host.UEFI(false); ok {
		p.Firmware = virt.UEFI
	}
	if windows {
		p.CPU.Sockets, p.CPU.Cores, p.CPU.Threads = 1, p.CPU.Count, 1
		if _, ok := v.Host.UEFI(true); ok {
			p.Firmware = virt.Secure
		}
		p.TPM = v.Host.TPM
	}
	if w[3] != "none" {
		n := cardOf(w[3])
		n.Plain = windows
		p.NICs = []virt.NICParams{n}
	}
	if d.from == fromDisk {
		p.Disks = []virt.DiskParams{{Path: w[4], Plain: windows}}
	} else {
		x := virt.DiskParams{Pool: w[4], Name: fileName(v, w[4], p.Name, "qcow2"), Format: "qcow2", Plain: windows}
		x.Size, _ = readSize(w[5])
		for _, y := range v.Pools {
			if y.Name == x.Pool && y.Type == virt.LVMPool {
				x.Format = "raw"
			}
		}
		p.Disks = []virt.DiskParams{x}
	}
	switch d.from {
	case fromISO:
		p.ISO = w[6]
		p.Boot = []string{virt.BootDisk, virt.BootCD}
	case fromCloud:
		p.Disks[0].From = w[6]
		c, ok := a.cloudUser(p.Name)
		if !ok {
			return false
		}
		p.Cloud = c
	case fromNet:
		p.Boot = []string{virt.BootDisk, virt.BootNet}
	}
	d.p = p
	return true
}

func freeName(v virt.View, s virt.System) string {
	base := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s.Name))
	base = orElse(base, "machine")
	if len(base) > 40 {
		base = base[:40]
	}
	name := base
	for i := 2; slices.ContainsFunc(v.Machines, func(m virt.Machine) bool { return m.Name == name }); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

// cloudUser asks for the user that cloud-init makes. The password is scrambled
// here and goes nowhere else.
func (a *App) cloudUser(name string) (*virt.Cloud, bool) {
	keys := []string{"none"}
	var have []sshkeys.Key
	if a.Home != "" {
		l, ok := a.localKeys()
		if !ok {
			return nil, false
		}
		for _, k := range l {
			if k.Public && k.Line != "" {
				keys, have = append(keys, k.Name()), append(have, k)
			}
		}
	}
	first := keys[len(keys)-1]
	if len(keys) > 1 {
		first = keys[1]
	}
	for {
		f, ok := a.UI.Form("User in the machine", "The machine makes this user at its first start. Choose a key, a password, or both.", []ui.Field{
			{Label: "Name of the machine", Value: strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name)), Check: virt.ValidHost},
			{Label: "User", Value: orElse(a.User, "admin"), Check: virt.ValidUser},
			{Label: "SSH key", Value: first, Options: keys, Help: "yours; its public part goes into the machine"},
			{Label: "Password", Secret: true, Help: "empty for none. Only a scrambled form is stored"},
			{Label: "Repeat the password", Secret: true},
		})
		if !ok {
			return nil, false
		}
		c := &virt.Cloud{Host: f[0], User: f[1]}
		for _, k := range have {
			if k.Name() == f[2] {
				c.Keys = []string{k.Line}
			}
		}
		switch {
		case f[3] != f[4]:
			a.message("Not accepted", "The two passwords differ.")
			continue
		case f[3] == "" && len(c.Keys) == 0:
			a.message("Not accepted", "Without a key and without a password nobody could log in.")
			continue
		case f[3] != "":
			c.Hash = virt.Scramble(f[3])
		}
		return c, true
	}
}

// --- more

func (a *App) moreCPU(v virt.View, p *virt.CPUParams) {
	s, c, t := p.Sockets, p.Cores, p.Threads
	if s == 0 {
		s, c, t = 1, p.Count, 1
	}
	most := max(p.Max, p.Count)
	f, ok := a.UI.Form("Processors", fmt.Sprintf("This computer has the processors %s.", spans(v.Host.CPUs)), []ui.Field{
		{Label: "Processors", Value: strconv.Itoa(p.Count), Check: validation.IntRange(1, 255)},
		{Label: "At most", Value: strconv.Itoa(most), Help: "how many it can get while it runs", Check: validation.IntRange(1, 255)},
		{Label: "Sockets", Value: strconv.Itoa(s), Help: "sockets times cores times threads must give the number above", Check: validation.IntRange(1, 255)},
		{Label: "Cores", Value: strconv.Itoa(c), Check: validation.IntRange(1, 255)},
		{Label: "Threads", Value: strconv.Itoa(t), Check: validation.IntRange(1, 8)},
		{Label: "Bound to", Value: p.Pin, Help: "processors of this computer, such as 2-5. Empty for none", Check: checkPins},
		{Label: "Processor", Value: map[bool]string{true: "similar", false: "as here"}[p.Model == virt.Similar], Options: []string{"as here", "similar"}, Help: "as here is fastest, similar can move to other computers"},
	})
	if !ok {
		return
	}
	n := virt.CPUParams{Pin: f[5], Model: map[string]string{"as here": virt.Same, "similar": virt.Similar}[f[6]]}
	for i, x := range []*int{&n.Count, &n.Max, &n.Sockets, &n.Cores, &n.Threads} {
		*x, _ = strconv.Atoi(f[i]) // checked by the form
	}
	n.Max = max(n.Max, n.Count)
	if n.Sockets*n.Cores*n.Threads != n.Max {
		if n.Sockets == s && n.Cores == c && n.Threads == t {
			n.Sockets, n.Cores, n.Threads = 1, n.Max, 1 // only the number was changed
		} else {
			a.message("Not accepted", fmt.Sprintf("%d sockets with %d cores and %d threads give %d processors, not %d.", n.Sockets, n.Cores, n.Threads, n.Sockets*n.Cores*n.Threads, n.Max))
			return
		}
	}
	*p = n
}

// spans writes 0 1 2 3 8 as 0-3, 8.
func spans(l []int) string {
	var s []string
	for i := 0; i < len(l); {
		j := i
		for j+1 < len(l) && l[j+1] == l[j]+1 {
			j++
		}
		if j > i {
			s = append(s, fmt.Sprintf("%d-%d", l[i], l[j]))
		} else {
			s = append(s, strconv.Itoa(l[i]))
		}
		i = j + 1
	}
	return strings.Join(s, ", ")
}

func (a *App) moreMemory(p *virt.MemoryParams) {
	f, ok := a.UI.Form("Memory", "", []ui.Field{
		{Label: "Memory", Value: sizeText(p.Size), Check: checkDiskSize},
		{Label: "At most", Value: sizeText(max(p.Max, p.Size)), Help: "how far it can grow while it runs", Check: checkDiskSize},
		onOff("Balloon", p.Balloon, "lets the machine give memory back while it runs"),
		onOff("Large pages", p.Huge, "faster with much memory; they have to be set aside before"),
	})
	if !ok {
		return
	}
	was := max(p.Max, p.Size)
	p.Size, _ = readSize(f[0]) // checked by the form
	p.Max, _ = readSize(f[1])
	if p.Max == was || p.Max < p.Size {
		p.Max = max(p.Size, map[bool]int64{true: p.Max}[was > p.Size])
	}
	p.Balloon, p.Huge = f[2] == "yes", f[3] == "yes"
}

func (a *App) moreDisks(v virt.View, d *draft) {
	for {
		var m menuItems
		for i, x := range d.p.Disks {
			label := orElse(x.Path, x.Name)
			m.add(label, orElse(x.Pool, "used itself")+" "+x.Format, func() {
				if n, ok := a.UI.Menu("Disk "+label, "", []ui.Item{{Label: "Change"}, {Label: "Leave it out"}}, "Back"); ok && n == 1 {
					d.p.Disks = slices.Delete(d.p.Disks, i, i+1)
				} else if ok {
					if y, ok := a.describeDisk(v, x); ok {
						d.p.Disks[i] = y
					}
				}
			})
		}
		m.add("Another new disk", "", func() {
			x := virt.DiskParams{Name: fmt.Sprintf("%s-%d", d.p.Name, len(d.p.Disks)+1), Size: 20 << 30, Format: "qcow2", Plain: d.sys.Windows()}
			if y, ok := a.describeDisk(v, x); ok {
				d.p.Disks = append(d.p.Disks, y)
			}
		})
		m.add("Another existing disk", "", func() {
			if y, ok := a.describeDisk(v, virt.DiskParams{Path: "/", Plain: d.sys.Windows()}); ok {
				d.p.Disks = append(d.p.Disks, y)
			}
		})
		if !a.choose("Disks of "+d.p.Name, "", m) {
			return
		}
	}
}

func (a *App) describeDisk(v virt.View, x virt.DiskParams) (virt.DiskParams, bool) {
	plain := onOff("Simple connection", x.Plain, "SATA, for systems that do not know the fast one (virtio), such as Windows")
	if x.Path != "" {
		f, ok := a.UI.Form("Existing disk", "The machine uses the file or device itself, and writes to it.", []ui.Field{{Label: "File or device", Value: x.Path, Check: validation.AbsPath}, plain})
		if ok {
			x.Path, x.Plain = f[0], f[1] == "yes"
		}
		return x, ok
	}
	pool, ok := poolField(v, "Pool")
	if !ok {
		return x, false
	}
	if x.Pool != "" {
		pool.Value = x.Pool
	}
	f, ok := a.UI.Form("New disk", "", []ui.Field{
		pool,
		{Label: "Name", Value: x.Name, Check: virt.ValidName},
		{Label: "Size", Value: sizeText(x.Size), Check: checkDiskSize},
		{Label: "Format", Value: x.Format, Options: []string{"qcow2", "raw"}, Help: "qcow2 grows with its content and can have snapshots, raw takes all its space at once"},
		plain,
	})
	if !ok {
		return x, false
	}
	base := f[1]
	if f[3] != x.Format || f[0] != x.Pool { // the ending belongs to the format
		base = strings.TrimSuffix(strings.TrimSuffix(base, ".qcow2"), ".img")
	}
	x.Pool, x.Format, x.Plain = f[0], f[3], f[4] == "yes"
	x.Name = fileName(v, x.Pool, base, x.Format)
	x.Size, _ = readSize(f[2]) // checked by the form
	return x, true
}

func (a *App) moreCards(v virt.View, near virt.Suggestion, p *virt.CreateParams) {
	l := where(v, near)
	if len(l) == 0 {
		a.message("No network", "There is no network that runs, and no bridge.")
		return
	}
	for {
		var m menuItems
		form := func(n virt.NICParams) (virt.NICParams, bool) {
			old := "network " + n.Network
			if n.Bridge != "" {
				old = "bridge " + n.Bridge
			}
			if !slices.Contains(l, old) {
				old = l[0]
			}
			f, ok := a.UI.Form("Network card", "", []ui.Field{
				{Label: "Connected with", Value: old, Options: l},
				{Label: "VLAN", Value: strconv.Itoa(n.VLAN), Help: "a number from 1 to 4094 on a bridge that keeps VLANs apart, 0 for none", Check: checkVLAN},
				{Label: "Address", Value: n.MAC, Help: "such as 52:54:00:12:34:56. Empty: DAST makes one", Check: optional(virt.ValidMAC)},
				onOff("Simple card", n.Plain, "for systems that do not know the fast one (virtio)"),
			})
			if !ok {
				return n, false
			}
			x := cardOf(f[0])
			x.VLAN, _ = strconv.Atoi(f[1]) // checked by the form
			x.MAC, x.Plain = f[2], f[3] == "yes"
			return x, true
		}
		for i, n := range p.NICs {
			m.add(fmt.Sprintf("Card %d", i+1), orElse(n.Network, n.Bridge), func() {
				if k, ok := a.UI.Menu(fmt.Sprintf("Card %d", i+1), "", []ui.Item{{Label: "Change"}, {Label: "Leave it out"}}, "Back"); ok && k == 1 {
					p.NICs = slices.Delete(p.NICs, i, i+1)
				} else if ok {
					if x, ok := form(n); ok {
						p.NICs[i] = x
					}
				}
			})
		}
		m.add("Another card", "", func() {
			if x, ok := form(virt.NICParams{}); ok {
				p.NICs = append(p.NICs, x)
			}
		})
		if !a.choose("Network cards of "+p.Name, "", m) {
			return
		}
	}
}

func (a *App) moreFirmware(p *virt.CreateParams) {
	order := []string{"disk, CD, network", "CD, disk, network", "network, disk, CD"}
	kinds := [][]string{{virt.BootDisk, virt.BootCD, virt.BootNet}, {virt.BootCD, virt.BootDisk, virt.BootNet}, {virt.BootNet, virt.BootDisk, virt.BootCD}}
	now := order[0]
	if len(p.Boot) > 0 {
		for i, k := range kinds {
			if k[0] == p.Boot[0] {
				now = order[i]
			}
		}
	}
	f, ok := a.UI.Form("Firmware", "", []ui.Field{
		{Label: "Firmware", Value: p.Firmware, Options: []string{virt.BIOS, virt.UEFI, virt.Secure}, Help: "secure is UEFI that starts only signed systems"},
		onOff("TPM 2.0", p.TPM, "an imitated security chip, needed by Windows 11"),
		{Label: "Start order", Value: now, Options: order, Help: "an empty disk is skipped, so the CD comes first by itself"},
	})
	if !ok {
		return
	}
	p.Firmware, p.TPM = f[0], f[1] == "yes"
	p.Boot = nil
	for _, k := range kinds[slices.Index(order, f[2])] {
		if k == virt.BootDisk && len(p.Disks) > 0 || k == virt.BootCD && p.ISO != "" || k == virt.BootNet && len(p.NICs) > 0 {
			p.Boot = append(p.Boot, k)
		}
	}
}

func (a *App) moreScreen(p *virt.CreateParams) {
	now := virt.Display{Type: p.Screen.Type, Listen: orElse(p.Screen.Listen, "127.0.0.1")}
	f, ok := a.UI.Form("Screen and start", "", append(screenFields(now),
		onOff("Serial console", p.Serial, "text console inside DAST"),
		onOff("Start with the computer", p.Autostart, ""),
		onOff("Start it now", p.Start, "")))
	if !ok {
		return
	}
	s, ok := a.readScreen(f, virt.Display{})
	if !ok {
		return
	}
	p.Screen, p.Serial, p.Autostart, p.Start = s, f[2] == "yes", f[3] == "yes", f[4] == "yes"
}

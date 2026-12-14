package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
	"github.com/germanloera/dast/internal/virt"
)

func machineState(m virt.Machine) string {
	s := m.State
	if m.Saved {
		s += ", its memory is saved"
	}
	if m.Damaged != "" {
		s += ", " + m.Damaged
	}
	return s
}

func (a *App) machines() {
	for {
		v, ok := a.virtView(false)
		if !ok {
			return
		}
		var m menuItems
		for _, x := range v.Machines {
			c := x.Current()
			d := fmt.Sprintf("%s, %d processors, %s", machineState(x), c.CPUs, size(c.Memory))
			if x.Autostart {
				d += ", starts with the computer"
			}
			m.add(x.Name, d, func() { a.machine(x.UUID) })
		}
		if v.Complete() {
			m.add("Create a machine", "", a.newMachine)
		}
		if !a.choose("Machines", "", m) {
			return
		}
	}
}

func (a *App) machine(id string) {
	for {
		v, ok := a.virtView(false)
		if !ok {
			return
		}
		x, ok := v.Find(id)
		if !ok {
			return // it was deleted
		}
		var m menuItems
		do := func(label, detail, action string) {
			m.add(label, detail, func() { a.change(virt.ActionID, label, virt.ActionParams{UUID: id, Action: action}) })
		}
		m.add("Details and usage", "", func() { a.machineDetails(id) })
		if x.Damaged != "" {
			a.choose("Machine "+x.Name, capital(machineState(x))+".", m)
			return
		}
		c := x.Current()
		if x.Active() {
			if c.Serial {
				m.add("Console", "text, inside DAST", func() { a.machineConsole(x) })
			}
			if len(c.Displays) > 0 {
				m.add("How to see the screen", displayWords(c.Displays), func() { a.screenHelp(x) })
			}
		}
		switch x.State {
		case virt.Paused:
			do("Resume", "", virt.Resume)
			do("Switch off hard", "like pulling the plug: what is not written yet is lost", virt.PowerOff)
		case virt.Off, virt.Crashed:
			do("Start", "", virt.Start)
			if x.Saved {
				do("Forget the saved memory", "it then starts from the beginning", virt.Forget)
			}
		default:
			do("Shut down", "asks the system inside to end", virt.Shutdown)
			do("Restart", "asks the system inside to start again", virt.Restart)
			do("Pause", "keeps its memory", virt.Pause)
			do("Switch off hard", "like pulling the plug: what is not written yet is lost", virt.PowerOff)
		}
		if x.Persistent {
			if x.Autostart {
				do("Do not start with the computer", "", virt.Manual)
			} else {
				do("Start with the computer", "", virt.Auto)
			}
			m.add("Processors and memory", fmt.Sprintf("%d, %s", x.Next.CPUs, size(x.Next.Memory)), func() { a.machineSize(v, x) })
			m.add("Disks", fmt.Sprint(len(x.Next.Disks)), func() { a.machineDisks(id) })
			m.add("Network cards", fmt.Sprint(len(x.Next.NICs)), func() { a.machineCards(id) })
			m.add("Screen", displayWords(x.Next.Displays), func() { a.machineScreen(x) })
			m.add("Firmware, TPM, start order", firmwareWords(x.Next), func() { a.machineFirmware(v, x) })
			m.add("Snapshots", fmt.Sprint(x.Snapshots), func() { a.machineSnapshots(id) })
			m.add("Copy", "a second machine with its own identity", func() { a.cloneMachine(x) })
			m.add("Back up", "", func() {
				a.change(virt.BackupID, "Back up", virt.BackupParams{UUID: id})
			})
			m.add("Move to another computer", "over SSH; it stays here as well", func() { a.moveMachine(x) })
			m.add("Rename", "", func() {
				if f, ok := a.UI.Form("Rename "+x.Name, "", []ui.Field{{Label: "New name", Value: x.Name, Check: virt.ValidName}}); ok {
					a.change(virt.RenameID, "Rename", virt.RenameParams{UUID: id, Name: f[0]})
				}
			})
			if slices.ContainsFunc(x.Next.Disks, func(d virt.Disk) bool { return d.Seed }) {
				m.add("Remove the data for the first start", "they hold the scrambled password", func() { a.change(virt.SeedID, "Remove", virt.IDParams{UUID: id}) })
			}
			m.add("Delete", "its disks stay unless you choose them", func() { a.deleteMachine(x) })
		}
		intro := capital(machineState(x)) + "."
		if w := x.Waiting(); len(w) > 0 {
			intro += " Changes that wait for its next start: " + strings.Join(w, ", ") + "."
		}
		if !a.choose("Machine "+x.Name, intro, m) {
			return
		}
	}
}

func displayWords(l []virt.Display) string {
	var s []string
	for _, d := range l {
		x := strings.ToUpper(d.Type)
		if !d.Local() {
			x += " for others"
		}
		s = append(s, x)
	}
	return orNone(s)
}

func firmwareWords(c virt.Config) string {
	s := map[string]string{virt.BIOS: "BIOS", virt.UEFI: "UEFI", virt.Secure: "UEFI with Secure Boot"}[c.Firmware]
	if c.TPM != "" {
		s += ", TPM " + c.TPM
	}
	return s
}

func (a *App) machineDetails(id string) {
	d, ok := query[virt.Details](a, virt.DetailsID, virt.IDParams{UUID: id})
	if !ok {
		return
	}
	a.UI.Show(machineDocument(d))
}

// both shows the present value, and the one for the next start if it differs.
func both(x virt.Machine, f func(virt.Config) string) string {
	next := f(x.Next)
	if x.Now == nil || !x.Persistent {
		return f(x.Current())
	}
	if now := f(*x.Now); now != next {
		return now + " now, " + next + " after the next start"
	}
	return next
}

func diskWords(d virt.Disk) string {
	s := d.Path
	if s == "" {
		s = "empty"
	}
	s = d.Target + " (" + d.Device + "): " + s
	if d.Size >= 0 && d.Path != "" {
		s += ", " + size(d.Size)
		if d.Used >= 0 {
			s += ", " + size(d.Used) + " used"
		}
	}
	for _, x := range []struct {
		on   bool
		text string
	}{{d.Missing, "MISSING"}, {d.ReadOnly && d.Device == "disk", "read-only"}, {d.Shared, "shared with others"}, {d.Seed, "data for the first start"}} {
		if x.on {
			s += ", " + x.text
		}
	}
	return s
}

func cardWords(n virt.NIC) string {
	s := n.MAC + ": " + n.Type + " " + n.Source
	if n.VLAN != "" {
		s += ", VLAN " + n.VLAN
	}
	if n.Model != "" {
		s += ", " + n.Model
	}
	if len(n.Addresses) > 0 {
		s += ", " + strings.Join(n.Addresses, " ")
	}
	return s
}

func machineDocument(d virt.Details) ui.Document {
	x := d.Machine
	var b, u, k, s, n ui.Block
	b.Add("State", "%s", machineState(x))
	b.Add("UUID", "%s", x.UUID)
	if x.System != "" {
		b.Add("System", "%s", x.System)
	}
	b.Add("Kind", "%s", both(x, func(c virt.Config) string { return c.Type + ", " + c.Arch + ", " + c.Model }))
	b.Add("Processors", "%s", both(x, func(c virt.Config) string {
		t := strconv.Itoa(c.CPUs)
		if c.MaxCPUs > c.CPUs {
			t += fmt.Sprintf(" of up to %d", c.MaxCPUs)
		}
		if c.Cores > 0 {
			t += fmt.Sprintf(" (%d sockets, %d cores, %d threads)", c.Sockets, c.Cores, c.Threads)
		}
		if c.CPU != "" {
			t += ", " + c.CPU
		}
		return t
	}))
	b.Add("Bound to processors", "%s", both(x, func(c virt.Config) string { return orNone(c.Pins) }))
	b.Add("Memory", "%s", both(x, func(c virt.Config) string {
		t := size(c.Memory)
		if c.Max > c.Memory {
			t += " of up to " + size(c.Max)
		}
		if !c.Balloon {
			t += ", fixed"
		}
		if c.Huge {
			t += ", in large pages"
		}
		return t
	}))
	b.Add("Firmware", "%s", both(x, firmwareWords))
	b.Add("Start order", "%s", both(x, func(c virt.Config) string { return orNone(c.Boot) }))
	b.Add("Screen", "%s", both(x, func(c virt.Config) string { return displayWords(c.Displays) }))
	b.Add("Serial console", "%s", both(x, func(c virt.Config) string { return yesNo(c.Serial) }))
	b.Add("Starts with the computer", "%s", yesNo(x.Autostart))
	if p := x.Current().Passed; len(p) > 0 {
		b.Add("Parts of this computer", "%s", strings.Join(p, ", "))
	}
	if x.Use != nil {
		u.Heading = "Usage"
		u.Add("Processor", "%.0f %% of one processor", d.CPU)
		u.Add("Memory here", "%s", size(x.Use.Resident))
		u.Add("Disks", "%s read, %s written", size(x.Use.Read), size(x.Use.Written))
		u.Add("Network", "%s received, %s sent", size(x.Use.Received), size(x.Use.Sent))
	}
	k.Heading = "Disks and network cards"
	c := x.Current()
	for _, y := range c.Disks {
		k.Add("Disk", "%s", diskWords(y))
		for _, f := range d.Chain[y.Target] {
			k.Add("", "based on %s", f)
		}
	}
	for _, y := range c.NICs {
		k.Add("Card", "%s", cardWords(y))
	}
	if w := x.Waiting(); len(w) > 0 {
		k.Add("After the next start", "other %s", strings.Join(w, ", "))
	}
	if len(d.Snapshots) > 0 {
		s.Heading = "Snapshots"
		for _, y := range d.Snapshots {
			s.Add(y.Name, "%s", snapshotWords(y))
		}
	}
	if len(d.Notes) > 0 {
		n.Heading = "Please note"
		for _, y := range d.Notes {
			n.Add("!", "%s", y)
		}
	}
	return ui.Document{Title: "Machine " + x.Name, Blocks: nonEmpty(b, u, k, s, n)}
}

// --- changes

// nowToo asks whether a running machine is changed at once.
func nowToo(x virt.Machine, f []ui.Field) []ui.Field {
	if x.Active() {
		f = append(f, onOff("Now as well", true, "no: the change counts only from its next start"))
	}
	return f
}

func saysNow(x virt.Machine, v []string) bool { return x.Active() && v[len(v)-1] == "yes" }

func (a *App) machineSize(v virt.View, x virt.Machine) {
	c := x.Next
	model := map[string]string{virt.Same: "as here", virt.Similar: "similar"}[c.CPU]
	models := []string{"as here", "similar"}
	if model == "" {
		model = "unchanged"
		models = append(models, model)
	}
	pins := "unchanged"
	if len(c.Pins) == 0 {
		pins = ""
	}
	f, ok := a.UI.Form("Processors and memory of "+x.Name, fmt.Sprintf("This computer has %d processors and %s of memory.", len(v.Host.CPUs), size(v.Host.Memory)), nowToo(x, []ui.Field{
		{Label: "Processors", Value: strconv.Itoa(c.CPUs), Check: validation.IntRange(1, 255)},
		{Label: "At most", Value: strconv.Itoa(c.MaxCPUs), Help: "how many it can get while it runs", Check: validation.IntRange(1, 255)},
		{Label: "Bound to", Value: pins, Help: "processors of this computer, such as 2-5. Empty for none, unchanged to leave it", Check: checkPins},
		{Label: "Processor", Value: model, Options: models, Help: "as here is fastest, similar can move to other computers"},
		{Label: "Memory", Value: sizeText(c.Memory), Check: checkDiskSize},
		{Label: "Memory at most", Value: sizeText(c.Max), Help: "how far it can grow while it runs", Check: checkDiskSize},
		onOff("Balloon", c.Balloon, "lets the machine give memory back while it runs"),
		onOff("Large pages", c.Huge, "faster with much memory; they have to be set aside before"),
	}))
	if !ok {
		return
	}
	p := virt.EditParams{UUID: x.UUID, Now: saysNow(x, f)}
	cpu := virt.CPUParams{Pin: f[2], Model: map[string]string{"as here": virt.Same, "similar": virt.Similar}[f[3]]}
	cpu.Count, _ = strconv.Atoi(f[0]) // checked by the form
	cpu.Max, _ = strconv.Atoi(f[1])
	if f[2] == "unchanged" {
		cpu.Pin = virt.Keep
	}
	if cpu.Max == c.MaxCPUs {
		cpu.Sockets, cpu.Cores, cpu.Threads = c.Sockets, c.Cores, c.Threads
	}
	if f[0] != strconv.Itoa(c.CPUs) || f[1] != strconv.Itoa(c.MaxCPUs) || f[2] != pins || f[3] != model {
		p.CPU = &cpu
	}
	mem := virt.MemoryParams{Balloon: f[6] == "yes", Huge: f[7] == "yes"}
	mem.Size, _ = readSize(f[4])
	mem.Max, _ = readSize(f[5])
	if f[4] != sizeText(c.Memory) || f[5] != sizeText(c.Max) || mem.Balloon != c.Balloon || mem.Huge != c.Huge {
		mem.Max = max(mem.Max, mem.Size)
		p.Memory = &mem
	}
	if p.CPU == nil && p.Memory == nil {
		a.message("Nothing to do", "You changed nothing.")
		return
	}
	a.change(virt.EditID, "Change", p)
}

func checkPins(s string) error {
	if s != "" && s != "unchanged" && strings.Trim(s, "0123456789-, ") != "" {
		return errors.New("write numbers such as 2-5 or 1,3")
	}
	return nil
}

// screenFields ask how the screen of a machine can be seen.
func screenFields(now virt.Display) []ui.Field {
	kind := orElse(now.Type, virt.NoScreen)
	return []ui.Field{
		{Label: "Screen", Value: kind, Options: []string{virt.VNC, virt.SPICE, virt.NoScreen}, Help: "VNC works with most programs, SPICE is nicer on a desktop"},
		onOff("Others may reach it", now.Type != "" && !now.Local(), "no is safe: you reach it through SSH. yes needs a password, and the picture is not encrypted"),
	}
}

// readScreen asks for the rest, if others may reach the screen.
func (a *App) readScreen(f []string, now virt.Display) (p virt.ScreenParams, ok bool) {
	p.Type = f[0]
	if p.Type == virt.NoScreen || f[1] != "yes" {
		return p, true
	}
	l := []string{"0.0.0.0"}
	if ifs, err := net.InterfaceAddrs(); err == nil {
		for _, i := range ifs {
			if n, ok := i.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				l = append(l, n.IP.String())
			}
		}
	}
	old := l[0]
	if now.Type == p.Type && !now.Local() {
		if old = now.Listen; !slices.Contains(l, old) {
			l = append(l, old)
		}
	}
	help := "only the first 8 characters of a VNC password count"
	if now.Password && now.Type == p.Type {
		help += ". Empty keeps the old one"
	}
	v, ok := a.UI.Form("Screen for others", "Everybody who reaches this address can try passwords. The picture and the keys are not encrypted.", []ui.Field{
		{Label: "Address", Value: old, Options: l, Help: "0.0.0.0 means all addresses of this computer"},
		{Label: "Password", Secret: true, Help: help, Check: func(s string) error {
			if s == "" && now.Password && now.Type == p.Type {
				return nil
			}
			return virt.ValidScreenPassword(p.Type, s)
		}},
	})
	if ok {
		p.Listen, p.Password, p.Keep = v[0], v[1], v[1] == ""
	}
	return p, ok
}

func (a *App) machineScreen(x virt.Machine) {
	var now virt.Display
	if len(x.Next.Displays) > 0 {
		now = x.Next.Displays[0]
	}
	f, ok := a.UI.Form("Screen of "+x.Name, "A change counts from the next start of the machine.", screenFields(now))
	if !ok {
		return
	}
	if p, ok := a.readScreen(f, now); ok {
		a.change(virt.EditID, "Change", virt.EditParams{UUID: x.UUID, Screen: &p})
	}
}

func (a *App) machineFirmware(v virt.View, x virt.Machine) {
	c := x.Next
	f := []ui.Field{
		{Label: "Firmware", Value: c.Firmware, Options: []string{virt.BIOS, virt.UEFI, virt.Secure}, Help: "a system that is installed usually starts only with the one it was installed with"},
		onOff("TPM 2.0", c.TPM != "", "taking it away destroys the keys in it"),
		{Label: "Start order", Value: strings.Join(c.Boot, " "), Help: "devices, separated by spaces. There are: " + strings.Join(bootNames(c), " ")},
	}
	w, ok := a.UI.Form("Firmware of "+x.Name, "The machine has to be switched off for changes of the firmware and the TPM.", f)
	if !ok {
		return
	}
	p := virt.EditParams{UUID: x.UUID}
	if w[0] != c.Firmware {
		p.Firmware = w[0]
	}
	if tpm := w[1] == "yes"; tpm != (c.TPM != "") {
		p.TPM = &tpm
	}
	if l := strings.Fields(w[2]); !slices.Equal(l, c.Boot) {
		p.Boot = l
	}
	if p.Firmware == "" && p.TPM == nil && p.Boot == nil {
		a.message("Nothing to do", "You changed nothing.")
		return
	}
	a.change(virt.EditID, "Change", p)
}

func bootNames(c virt.Config) (out []string) {
	for _, d := range c.Disks {
		if !d.Seed {
			out = append(out, d.Target)
		}
	}
	for _, n := range c.NICs {
		out = append(out, n.MAC)
	}
	return
}

func (a *App) machineDisks(id string) {
	for {
		v, ok := a.virtView(true)
		if !ok {
			return
		}
		x, ok := v.Find(id)
		if !ok {
			return
		}
		var m menuItems
		for _, d := range x.Next.Disks {
			m.add(d.Target, strings.TrimPrefix(diskWords(d), d.Target+" "), func() { a.machineDisk(v, x, d) })
		}
		m.add("Add a new disk", "", func() { a.addDisk(v, x) })
		m.add("Add an existing file or device", "", func() {
			f, ok := a.UI.Form("Existing disk", "The machine uses the file or device itself, and writes to it.", nowToo(x, []ui.Field{{Label: "File or device", Help: "such as /srv/disks/data.qcow2", Check: validation.AbsPath}}))
			if ok {
				a.change(virt.DiskID, "Add", virt.DiskChange{UUID: id, Action: virt.Add, Disk: virt.DiskParams{Path: f[0]}, Now: saysNow(x, f)})
			}
		})
		if !a.choose("Disks of "+x.Name, "", m) {
			return
		}
	}
}

func (a *App) addDisk(v virt.View, x virt.Machine) {
	pool, ok := poolField(v, "Pool")
	if !ok {
		a.message("No storage pool", "There is no storage pool where DAST can make a disk. Make or start one first.")
		return
	}
	f, ok := a.UI.Form("New disk for "+x.Name, "", nowToo(x, []ui.Field{
		pool,
		{Label: "Name", Value: fmt.Sprintf("%s-%d", x.Name, len(x.Next.Disks)+1), Check: virt.ValidName},
		{Label: "Size", Value: "20G", Check: checkDiskSize},
		{Label: "Format", Value: "qcow2", Options: []string{"qcow2", "raw"}, Help: "qcow2 grows with its content and can have snapshots, raw takes all its space at once"},
	}))
	if !ok {
		return
	}
	d := virt.DiskParams{Pool: f[0], Format: f[3]}
	d.Size, _ = readSize(f[2]) // checked by the form
	d.Name = fileName(v, d.Pool, f[1], d.Format)
	a.change(virt.DiskID, "Add", virt.DiskChange{UUID: x.UUID, Action: virt.Add, Disk: d, Now: saysNow(x, f)})
}

// fileName gives a disk in a directory the ending that people expect.
func fileName(v virt.View, pool, name, format string) string {
	for _, p := range v.Pools {
		if p.Name == pool && p.Type != virt.LVMPool && !strings.Contains(name, ".") {
			return name + map[string]string{"raw": ".img"}[format] + map[bool]string{true: ".qcow2"}[format != "raw"]
		}
	}
	return name
}

func (a *App) machineDisk(v virt.View, x virt.Machine, d virt.Disk) {
	var m menuItems
	if d.Seed {
		a.message("Data for the first start", "This disk holds the data for cloud-init. Remove them with the item in the menu of the machine.")
		return
	}
	if d.Device == "cdrom" {
		m.add("Insert a CD", "", func() {
			f, ok := a.UI.Form("Insert a CD", "", nowToo(x, []ui.Field{{Label: "Image", Value: d.Path, Help: "file that ends with .iso", Check: validation.AbsPath}}))
			if ok {
				a.change(virt.DiskID, "Insert", virt.DiskChange{UUID: x.UUID, Action: virt.Insert, Target: d.Target, Path: f[0], Now: saysNow(x, f)})
			}
		})
		if d.Path != "" {
			m.add("Take the CD out", "", func() {
				a.change(virt.DiskID, "Take out", virt.DiskChange{UUID: x.UUID, Action: virt.Insert, Target: d.Target, Now: x.Active()})
			})
		}
	} else {
		m.add("Enlarge", "", func() {
			f, ok := a.UI.Form("Enlarge "+d.Target, "Disks cannot shrink. Afterwards the partitions and filesystems inside the machine have to grow as well.", []ui.Field{{Label: "New size", Value: sizeText(d.Size), Check: checkDiskSize}})
			if ok {
				n, _ := readSize(f[0]) // checked by the form
				a.change(virt.DiskID, "Enlarge", virt.DiskChange{UUID: x.UUID, Action: virt.Grow, Target: d.Target, Size: n, Now: x.Active()})
			}
		})
		m.add("Move to another pool", "", func() {
			pool, ok := poolField(v, "Pool")
			if !ok {
				a.message("No storage pool", "There is no storage pool where DAST can make a disk.")
				return
			}
			f, ok := a.UI.Form("Move "+d.Target, "DAST copies the disk, compares the copy, and only then uses it.", []ui.Field{
				pool,
				{Label: "Name", Value: strings.TrimSuffix(strings.TrimSuffix(d.Path[strings.LastIndex(d.Path, "/")+1:], ".qcow2"), ".img"), Check: virt.ValidName},
				{Label: "Format", Value: "qcow2", Options: []string{"qcow2", "raw"}},
				onOff("Delete the old disk", false, "after the copy was compared"),
			})
			if ok {
				a.change(virt.DiskID, "Move", virt.DiskChange{UUID: x.UUID, Action: virt.Move, Target: d.Target, Delete: f[3] == "yes",
					Disk: virt.DiskParams{Pool: f[0], Name: fileName(v, f[0], f[1], f[2]), Format: f[2]}})
			}
		})
	}
	m.add("Take it away", "its file stays", func() {
		a.change(virt.DiskID, "Take away", virt.DiskChange{UUID: x.UUID, Action: virt.Detach, Target: d.Target, Now: x.Active()})
	})
	a.choose("Disk "+d.Target, diskWords(d), m)
}

func (a *App) machineCards(id string) {
	for {
		v, ok := a.virtView(true)
		if !ok {
			return
		}
		x, ok := v.Find(id)
		if !ok {
			return
		}
		form := func(title string, now virt.NICParams, f func(virt.NICParams, bool)) {
			s, ok := query[virt.Suggestion](a, virt.FreeID, struct{}{})
			if !ok {
				return
			}
			l := where(v, s)
			if len(l) == 0 {
				a.message("No network", "There is no network that runs, and no bridge. Make or start a network first.")
				return
			}
			old := "network " + now.Network
			if now.Bridge != "" {
				old = "bridge " + now.Bridge
			}
			if !slices.Contains(l, old) {
				old = l[0]
			}
			w, ok := a.UI.Form(title, "", nowToo(x, []ui.Field{
				{Label: "Connected with", Value: old, Options: l},
				{Label: "VLAN", Value: strconv.Itoa(now.VLAN), Help: "a number from 1 to 4094 on a bridge that keeps VLANs apart, 0 for none", Check: checkVLAN},
				onOff("Simple card", now.Plain, "for old systems that do not know the fast one (virtio)"),
			}))
			if !ok {
				return
			}
			p := cardOf(w[0])
			p.VLAN, _ = strconv.Atoi(w[1]) // checked by the form
			p.Plain = w[2] == "yes"
			f(p, saysNow(x, w))
		}
		var m menuItems
		for _, n := range x.Next.NICs {
			addr := strings.Join(n.Addresses, " ")
			if x.Now != nil {
				for _, y := range x.Now.NICs {
					if y.MAC == n.MAC {
						addr = strings.Join(y.Addresses, " ")
					}
				}
			}
			m.add(n.MAC, strings.TrimPrefix(cardWords(n), n.MAC+": ")+"  "+addr, func() {
				var m menuItems
				m.add("Change", "", func() {
					now := virt.NICParams{MAC: n.MAC, Plain: n.Model != "virtio"}
					now.VLAN, _ = strconv.Atoi(n.VLAN) // "" is none
					if n.Type == "bridge" {
						now.Bridge = n.Source
					} else {
						now.Network = n.Source
					}
					form("Network card "+n.MAC, now, func(p virt.NICParams, at bool) {
						p.MAC = n.MAC
						a.change(virt.NICID, "Change", virt.NICChange{UUID: id, Action: virt.Change, MAC: n.MAC, NIC: p, Now: at})
					})
				})
				m.add("Take it away", "", func() {
					a.change(virt.NICID, "Take away", virt.NICChange{UUID: id, Action: virt.Detach, MAC: n.MAC, Now: x.Active()})
				})
				a.choose("Network card "+n.MAC, cardWords(n), m)
			})
		}
		m.add("Add a network card", "", func() {
			form("New network card", virt.NICParams{}, func(p virt.NICParams, at bool) {
				a.change(virt.NICID, "Add", virt.NICChange{UUID: id, Action: virt.Add, NIC: p, Now: at})
			})
		})
		if !a.choose("Network cards of "+x.Name, "", m) {
			return
		}
	}
}

func (a *App) deleteMachine(x virt.Machine) {
	var items []ui.Item
	var paths []string
	for _, d := range x.Next.Disks {
		if d.Path != "" && d.Writable() {
			items, paths = append(items, ui.Item{Label: d.Path, Detail: size(d.Size)}), append(paths, d.Path)
		}
	}
	p := virt.DeleteParams{UUID: x.UUID}
	if len(items) > 0 {
		on, ok := a.UI.Checklist("Delete disks as well?", "Nothing is marked: the disks stay. A deleted disk cannot be brought back.", items, make([]bool, len(items)))
		if !ok {
			return
		}
		for i := range on {
			if on[i] {
				p.Disks = append(p.Disks, paths[i])
			}
		}
	}
	a.change(virt.DeleteID, "Delete", p)
}

// --- snapshots and copies

func snapshotWords(s virt.Snapshot) string {
	t := time.Unix(s.Created, 0).Local().Format("2006-01-02 15:04") + ", machine " + s.State
	if s.Memory {
		t += ", with its memory"
	}
	if s.Outside {
		t += ", kept in other files by another program"
	}
	if s.Current {
		t += ", the latest"
	}
	if s.Note != "" {
		t += ": " + s.Note
	}
	return t
}

func (a *App) machineSnapshots(id string) {
	for {
		d, ok := query[virt.Details](a, virt.DetailsID, virt.IDParams{UUID: id})
		if !ok {
			return
		}
		x := d.Machine
		var m menuItems
		for _, s := range d.Snapshots {
			m.add(s.Name, snapshotWords(s), func() {
				if s.Outside {
					a.message("Snapshot "+s.Name, "Another program made this snapshot in other files. DAST shows it, but does not change it.")
					return
				}
				var m menuItems
				m.add("Go back to it", "everything since then is lost", func() {
					a.change(virt.SnapshotID, "Go back", virt.SnapshotParams{UUID: id, Action: virt.Revert, Name: s.Name})
				})
				m.add("Delete it", "the machine stays as it is now", func() {
					a.change(virt.SnapshotID, "Delete", virt.SnapshotParams{UUID: id, Action: virt.Remove, Name: s.Name})
				})
				a.choose("Snapshot "+s.Name, snapshotWords(s), m)
			})
		}
		m.add("Make a snapshot", map[bool]string{true: "with the memory, because the machine runs", false: "of the disks"}[x.Active()], func() {
			f, ok := a.UI.Form("New snapshot of "+x.Name, "", []ui.Field{
				{Label: "Name", Value: time.Now().Format("2006-01-02-1504"), Check: virt.ValidSnapshot},
				{Label: "Note", Help: "what it is for"},
			})
			if ok {
				a.change(virt.SnapshotID, "Make it", virt.SnapshotParams{UUID: id, Action: virt.Create, Name: f[0], Note: f[1]})
			}
		})
		if !a.choose("Snapshots of "+x.Name, "A snapshot is in the same files as the disk. It does not replace a backup.", m) {
			return
		}
	}
}

func (a *App) cloneMachine(x virt.Machine) {
	v, ok := a.virtView(true)
	if !ok {
		return
	}
	pool, ok := poolField(v, "Pool")
	if !ok {
		a.message("No storage pool", "There is no storage pool for the disks of the copy.")
		return
	}
	f, ok := a.UI.Form("Copy of "+x.Name, "The copy gets new disks, a new identity and new network addresses.", []ui.Field{{Label: "Name", Value: x.Name + "-2", Check: virt.ValidName}, pool})
	if ok {
		a.change(virt.CloneID, "Copy", virt.CloneParams{UUID: x.UUID, Name: f[0], Pool: f[1]})
	}
}

// --- console and screen

// rawScreen connects a console with this terminal. It takes the terminal only
// when the first output arrives, because sudo may ask for a password before.
type rawScreen struct {
	fd    int
	out   *os.File
	keys  *virt.Keys
	clean interface{ Write([]byte) (int, error) }
	old   *term.State
	once  sync.Once
	end   sync.Once
}

func (r *rawScreen) Write(p []byte) (n int, err error) {
	r.once.Do(func() {
		r.old, err = term.MakeRaw(r.fd)
		r.keys.Start()
	})
	if err != nil {
		return 0, err
	}
	return r.clean.Write(p)
}

// Close gives the terminal back as it was.
func (r *rawScreen) Close() error {
	r.end.Do(func() {
		r.keys.Stop()
		if r.old != nil {
			// What the machine asked the terminal may still be answered.
			time.Sleep(50 * time.Millisecond)
			_ = unix.IoctlSetInt(r.fd, unix.TCFLSH, unix.TCIFLUSH)
			_, _ = r.out.WriteString(virt.ResetScreen)
			_ = term.Restore(r.fd, r.old)
		}
	})
	return nil
}

func (a *App) machineConsole(x virt.Machine) {
	fd := int(os.Stdin.Fd())
	if a.DryRun || !term.IsTerminal(fd) || !term.IsTerminal(int(os.Stdout.Fd())) {
		a.message("Console", "The console needs a terminal, and is not opened in a dry run. The command for it is: virsh -c qemu:///system console "+x.Name)
		return
	}
	k, err := virt.NewKeys(fd)
	if err != nil {
		a.message("Not possible", err.Error())
		return
	}
	s := &rawScreen{fd: fd, out: os.Stdout, keys: k, clean: virt.Screen(os.Stdout)}
	defer s.Close()
	b, err := json.Marshal(virt.IDParams{UUID: x.UUID})
	if err != nil {
		a.message("Internal error", err.Error())
		return
	}
	r, err := a.call(permissions.Request{Action: permissions.ActionExecute, Operation: virt.ConsoleID, Params: b, Follow: true, Input: k, Output: s})
	switch {
	case err != nil:
		a.message("The console ended", err.Error())
	case r.Outcome.Status != operation.Done:
		a.message("The console ended", r.Outcome.Error)
	}
}

func (a *App) screenHelp(x virt.Machine) {
	host := a.report.OS.Hostname
	if host == "" {
		host = "this-computer"
	}
	var b ui.Block
	for _, d := range x.Current().Displays {
		if d.Port <= 0 {
			b.Add(strings.ToUpper(d.Type), "has no address yet")
			continue
		}
		b.Add(strings.ToUpper(d.Type), "%s, port %d", orElse(d.Listen, "127.0.0.1"), d.Port)
		view := fmt.Sprintf("%s://127.0.0.1:%d", d.Type, d.Port)
		if d.Local() {
			b.Add("On this computer", "remote-viewer %s", view)
			b.Add("From another one", "ssh -N -L %d:127.0.0.1:%d USER@%s", d.Port, d.Port, host)
			b.Add("", "leave this running there, and open %s", view)
			b.Notes = append(b.Notes, "the screen can be reached only from this computer. Through SSH it is encrypted and nobody else can see it")
		} else {
			b.Notes = append(b.Notes, "others can reach this screen with the password, and the picture is not encrypted")
		}
	}
	a.UI.Show(ui.Document{Title: "Screen of " + x.Name, Blocks: []ui.Block{b}})
}

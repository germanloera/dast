package app

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/storage"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/virt"
)

// virtView shows what is there. With ask, libvirt is started if it waits for
// somebody who needs it.
func (a *App) virtView(ask bool) (virt.View, bool) {
	return query[virt.View](a, virt.ViewID, virt.ViewParams{Ask: ask})
}

func (a *App) virtualization() {
	for {
		v, ok := a.virtView(false)
		if !ok {
			return
		}
		var m menuItems
		if v.Daemon.Known() {
			running := 0
			for _, x := range v.Machines {
				if x.Active() {
					running++
				}
			}
			m.add("Machines", fmt.Sprintf("%d, %d of them running", len(v.Machines), running), a.machines)
			if v.Complete() {
				m.add("Create a machine", "", a.newMachine)
			}
			m.add("Networks", fmt.Sprint(len(v.Networks)), a.virtNetworks)
			m.add("Storage pools", fmt.Sprint(len(v.Pools)), a.pools)
			m.add("Backups of machines", "", func() { a.machineBackups("") })
			m.add("Start and stop libvirt", v.Daemon.Active+", "+v.Daemon.Startup, func() { a.virtService(v) })
		}
		if l := v.Lacks(); !v.Complete() || l.UEFI || l.TPM || l.Systems || l.LVM {
			label := "Install virtualization"
			if v.Complete() {
				label = "Install more"
			}
			m.add(label, "from the repositories of this system", func() { a.virtInstall(v) })
		}
		m.add("Details", "", func() { a.UI.Show(virtDocument(v)) })
		if !a.choose("Virtualization", virtState(v), m) {
			return
		}
	}
}

func virtState(v virt.View) string {
	var s []string
	if t := v.Host.Trouble(); t != "" {
		s = append(s, capital(t)+".")
	}
	if v.Host.Inside != "" {
		s = append(s, "This computer is itself a virtual machine ("+v.Host.Inside+").")
	}
	switch {
	case !v.Daemon.Known():
		s = append(s, "KVM, QEMU and libvirt are not installed.")
	case v.Trouble != "":
		s = append(s, "libvirt does not answer: "+v.Trouble+".")
	case v.Asked:
		s = append(s, "libvirt "+v.Version+" runs.")
	default:
		x := "libvirt rests (" + v.Daemon.Active + ")."
		if v.Daemon.Socket {
			x += " The next program that needs it starts it."
		}
		s = append(s, x)
	}
	if len(v.Others) > 0 {
		var l []string
		for _, o := range v.Others {
			l = append(l, o.Name+" of "+o.User)
		}
		s = append(s, "Machines that belong to single users are only named here: "+strings.Join(l, ", ")+".")
	}
	return strings.Join(append(s, v.Notes...), " ")
}

func virtDocument(v virt.View) ui.Document {
	var b, p ui.Block
	h := v.Host
	b.Add("State", "%s", virtState(v))
	b.Add("Processor", "%s, %d processors, %s", h.Arch, len(h.CPUs), orElse(h.Technology, "no support for virtual machines"))
	b.Add("KVM", "%s", map[bool]string{true: "/dev/kvm is there", false: "not available, so machines would be very slow"}[h.KVM])
	b.Add("Kernel modules", "%s", orNone(h.Modules))
	b.Add("Machines in machines", "%s", orElse(h.Nested, "not known"))
	b.Add("IOMMU", "%s", map[bool]string{true: "active", false: "not active. It is needed only to hand over devices, which DAST does not do"}[h.IOMMU])
	b.Add("Memory", "%s, %s of it available", size(h.Memory), size(h.Available))
	for _, g := range h.Hugepages {
		b.Add("Large pages", "%d of %s, %d free", g.Total, size(g.Size), g.Free)
	}
	secure, plain := false, false
	for _, f := range h.Firmware {
		secure, plain = secure || f.Secure && f.Keys, plain || !f.Secure
	}
	b.Add("UEFI", "%s", map[bool]string{true: "available", false: "not installed"}[plain])
	b.Add("Secure Boot", "%s", map[bool]string{true: "available", false: "not available"}[secure])
	b.Add("TPM 2.0", "%s", map[bool]string{true: "available", false: "not installed"}[h.TPM])
	b.Add("Known systems", "%d", h.Systems)
	b.Add("QEMU", "%s", orElse(h.Emulator, "not installed"))
	if v.Daemon.Known() {
		b.Add("Services", "%s", strings.Join(v.Daemon.Units, ", "))
		b.Add("With the computer", "%s", v.Daemon.Startup)
	}
	b.Add("Group libvirt", "%s. Its members can do nearly everything that root can", orNone(v.Members))
	p.Heading = "Packages"
	for _, x := range v.Parts {
		p.Add(x.Package, "%s", x.Version)
	}
	blocks := []ui.Block{b}
	if len(v.Parts) > 0 {
		blocks = append(blocks, p)
	}
	return ui.Document{Title: "Virtualization", Blocks: blocks}
}

func (a *App) virtInstall(v virt.View) {
	l := v.Lacks()
	var items []ui.Item
	var set []func(*virt.InstallParams)
	var on []bool
	add := func(missing bool, label, detail string, want bool, f func(*virt.InstallParams)) {
		if missing {
			items, set, on = append(items, ui.Item{Label: label, Detail: detail}), append(set, f), append(on, want)
		}
	}
	add(l.UEFI, "UEFI", "modern firmware, with Secure Boot", true, func(p *virt.InstallParams) { p.UEFI = true })
	add(l.TPM, "TPM 2.0", "an imitated security chip, needed by Windows 11", true, func(p *virt.InstallParams) { p.TPM = true })
	add(l.Systems, "Names of systems", "lets DAST suggest memory and disks for each system", true, func(p *virt.InstallParams) { p.Systems = true })
	add(l.LVM, "LVM", "disks of machines as logical volumes", false, func(p *virt.InstallParams) { p.LVM = true })
	p := virt.InstallParams{}
	if len(items) > 0 {
		on, ok := a.UI.Checklist("What is installed as well?", "Choose what is installed in addition to KVM, QEMU and libvirt.", items, on)
		if !ok {
			return
		}
		for i := range on {
			if on[i] {
				set[i](&p)
			}
		}
	}
	a.change(virt.InstallID, "Install", p)
}

func (a *App) virtService(v virt.View) {
	var m menuItems
	add := func(label, detail, action string) {
		m.add(label, detail, func() { a.change(virt.ServiceID, label, virt.ServiceParams{Action: action}) })
	}
	if v.Daemon.Running() || v.Daemon.Socket {
		add("Stop", "running machines go on", services.Stop)
		add("Restart", "running machines go on", services.Restart)
	}
	if !v.Daemon.Running() {
		add("Start", "", services.Start)
	}
	if strings.HasPrefix(v.Daemon.Startup, "enabled") {
		add("Do not start with the computer", "", services.Disable)
	} else {
		add("Start with the computer", "", services.Enable)
	}
	a.choose("Start and stop libvirt", virtState(v), m)
}

// --- small helpers

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

func size(n int64) string {
	if n < 0 {
		return "unknown"
	}
	return ui.Bytes(uint64(n))
}

// sizeText writes a size so that readSize gives back the same.
func sizeText(n int64) string {
	if n > 0 && n%(1<<30) == 0 {
		return strconv.FormatInt(n>>30, 10) + "G"
	}
	return strconv.FormatInt(n>>20, 10) + "M"
}

func readSize(s string) (int64, error) {
	if strings.EqualFold(strings.TrimSpace(s), "all") {
		return 0, errors.New("write a size such as 500M or 20G")
	}
	n, err := storage.ParseSize(s)
	return int64(n), err
}

func checkDiskSize(s string) error { _, err := readSize(s); return err }

// onOff asks for yes or no in a form.
func onOff(label string, on bool, help string) ui.Field {
	return ui.Field{Label: label, Value: yesNo(on), Options: []string{"no", "yes"}, Help: help}
}

// usablePools are those where DAST can make disks.
func usablePools(v virt.View) (out []string) {
	for _, p := range v.Pools {
		if p.Active && p.Usable() {
			out = append(out, p.Name)
		}
	}
	return
}

// poolField lets a person choose a pool.
func poolField(v virt.View, label string) (ui.Field, bool) {
	l := usablePools(v)
	if len(l) == 0 {
		return ui.Field{}, false
	}
	var help []string
	for _, p := range v.Pools {
		if slices.Contains(l, p.Name) {
			help = append(help, p.Name+": "+size(p.Available)+" free")
		}
	}
	return ui.Field{Label: label, Value: l[0], Options: l, Help: strings.Join(help, ", ")}, true
}

// where lists the networks and bridges that a card can join.
func where(v virt.View, s virt.Suggestion) (names []string) {
	for _, n := range v.Networks {
		if n.Active {
			names = append(names, "network "+n.Name)
		}
	}
	for _, b := range s.Bridges {
		names = append(names, "bridge "+b.Name)
	}
	return
}

// cardOf reads an entry of where.
func cardOf(s string) (p virt.NICParams) {
	if b, ok := strings.CutPrefix(s, "bridge "); ok {
		p.Bridge = b
	} else {
		p.Network = strings.TrimPrefix(s, "network ")
	}
	return
}

func checkVLAN(s string) error {
	if n, err := strconv.Atoi(s); err != nil || n < 0 || n > 4094 {
		return errors.New("enter a number from 1 to 4094, or 0 for none")
	}
	return nil
}

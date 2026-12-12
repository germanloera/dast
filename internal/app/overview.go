package app

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/compatibility"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/ui"
)

// section turns one part of a report into a screen. The summary is the short
// text next to the menu entry.
type section struct {
	id, title string
	build     func(*detection.Report) (summary string, blocks []ui.Block)
}

var statusText = map[detection.Status]string{
	detection.Absent:         "not installed",
	detection.Unknown:        "could not be checked",
	detection.NeedsPrivilege: "partly visible, needs root",
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func uptime(sec int64) string {
	d := time.Duration(sec) * time.Second
	return fmt.Sprintf("%d days %d h %d min", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
}

var sections = []section{
	{"os", "Operating system", func(r *detection.Report) (string, []ui.Block) {
		o := r.OS
		var b ui.Block
		b.Add("Distribution", "%s", orUnknown(o.Name))
		b.Add("Version", "%s %s", o.VersionID, o.Codename)
		b.Add("Architecture", "%s (%s)", o.Machine, orUnknown(o.DebArch))
		b.Add("Kernel", "%s", o.Kernel)
		b.Add("Kernel build", "%s", o.KernelBuild)
		b.Add("Host name", "%s", o.Hostname)
		b.Add("Init system", "%s", o.Init)
		b.Add("Uptime", "%s", uptime(o.UptimeSeconds))
		b.Add("Load average", "%s", o.LoadAverage)
		b.Add("Date and time", "%s", o.LocalTime.Format("2006-01-02 15:04:05 MST"))
		b.Add("Time zone", "%s", orUnknown(o.Timezone))
		b.Add("Virtual machine", "%s", o.VirtualPlatform)
		return orUnknown(o.Name), []ui.Block{b}
	}},
	{"hardware", "Hardware", func(r *detection.Report) (string, []ui.Block) {
		w := r.Hardware
		var b ui.Block
		b.Add("Computer", "%s", orUnknown(strings.TrimSpace(w.Vendor+" "+w.Product)))
		b.Add("Mainboard", "%s", orUnknown(w.Board))
		b.Add("Firmware", "%s", w.Firmware)
		b.Add("Processor", "%s", orUnknown(w.CPUModel))
		cores := "unknown"
		if w.CPUCores > 0 {
			cores = fmt.Sprint(w.CPUCores)
		}
		b.Add("Cores / threads", "%s / %d", cores, w.CPUThreads)
		b.Add("Memory", "%s, %s available", ui.Bytes(w.MemTotal), ui.Bytes(w.MemAvail))
		b.Add("Swap", "%s, %s free", ui.Bytes(w.SwapTotal), ui.Bytes(w.SwapFree))
		pci := ui.Block{Heading: "PCI devices", Headers: []string{"Slot", "Class", "ID", "Driver", "Name"}}
		for _, d := range w.PCI {
			pci.Rows = append(pci.Rows, []string{d.Slot, d.Class, d.ID, orDash(d.Driver), orDash(d.Name)})
		}
		usb := ui.Block{Heading: "USB devices", Headers: []string{"Port", "ID", "Name"}}
		for _, d := range w.USB {
			usb.Rows = append(usb.Rows, []string{d.Slot, d.ID, orDash(d.Name)})
		}
		return fmt.Sprintf("%d threads, %s memory", w.CPUThreads, ui.Bytes(w.MemTotal)), nonEmpty(b, pci, usb)
	}},
	{"storage", "Storage", func(r *detection.Report) (string, []ui.Block) {
		disks := ui.Block{Heading: "Disks and partitions", Headers: []string{"Device", "Size", "Kind", "Filesystem", "Label or model"}}
		for _, d := range r.Storage.Disks {
			disks.Rows = append(disks.Rows, []string{d.Name, ui.Bytes(d.Size), d.Kind, orDash(d.FSType), orDash(d.Model)})
			for _, p := range d.Partitions {
				disks.Rows = append(disks.Rows, []string{"  " + p.Name, ui.Bytes(p.Size), "partition", orDash(p.FSType), orDash(p.Label)})
			}
		}
		mounts := ui.Block{Heading: "Mounted filesystems", Headers: []string{"Mounted on", "Type", "Size", "Available", "Used", "Device"}}
		sum := "no mounted filesystems"
		for _, m := range r.Storage.Mounts {
			row := []string{m.Target, m.FSType, "not measured", "-", "-", m.Source}
			if m.Measured {
				row[2], row[3], row[4] = ui.Bytes(m.Total), ui.Bytes(m.Avail), fmt.Sprintf("%d%%", m.UsedPercent())
			}
			if m.Target == "/" {
				sum = "/ is " + row[4] + " full"
			}
			mounts.Rows = append(mounts.Rows, row)
		}
		swap := ui.Block{Heading: "Swap", Headers: []string{"Area", "Type", "Size", "Used"}}
		for _, s := range r.Storage.Swap {
			swap.Rows = append(swap.Rows, []string{s.Name, s.Type, ui.Bytes(s.Size), ui.Bytes(s.Used)})
		}
		return sum, nonEmpty(disks, mounts, swap)
	}},
	{"network", "Network", func(r *detection.Report) (string, []ui.Block) {
		n := r.Network
		ifs := ui.Block{Heading: "Interfaces", Headers: []string{"Name", "Kind", "State", "Address", "MAC", "Driver"}}
		addr := "no address"
		gwIf := ""
		if len(n.Gateways) > 0 {
			gwIf = n.Gateways[0].Interface
		}
		for _, i := range n.Interfaces {
			first := "-"
			if len(i.Addresses) > 0 {
				first = i.Addresses[0]
				if i.Name == gwIf {
					addr = first + " on " + i.Name
				}
			}
			ifs.Rows = append(ifs.Rows, []string{i.Name, i.Kind, i.State, first, orDash(i.MAC), orDash(i.Driver)})
			for k := 1; k < len(i.Addresses); k++ {
				ifs.Rows = append(ifs.Rows, []string{"", "", "", i.Addresses[k], "", ""})
			}
		}
		var b ui.Block
		for _, g := range n.Gateways {
			b.Add("Gateway", "%s via %s (metric %d)", g.Address, g.Interface, g.Metric)
		}
		if len(n.Gateways) == 0 {
			b.Add("Gateway", "none")
		}
		b.Add("DNS servers", "%s (from %s)", orNone(n.DNS), n.Resolver)
		b.Add("Search domains", "%s", orNone(n.Search))
		for _, m := range n.Managers {
			state := "installed, not active"
			if m.Active {
				state = "active"
			}
			if m.Detail != "" {
				state += ", " + m.Detail
			}
			b.Add("Managed by", "%s (%s)", m.Name, state)
		}
		return addr, nonEmpty(b, ifs)
	}},
	{"ports", "Listening ports", func(r *detection.Report) (string, []ui.Block) {
		b := ui.Block{Headers: []string{"Protocol", "Port", "Address", "Reachable from", "Program"}}
		open := 0
		for _, p := range r.Ports {
			from := "network"
			if p.Local() {
				from = "this computer"
			} else if p.Protocol == "tcp" {
				open++
			}
			b.Rows = append(b.Rows, []string{p.Protocol, fmt.Sprint(p.Port), p.Address, from, orDash(p.Process)})
		}
		b.Notes = []string{"\"network\" means the program accepts outside connections; a firewall may still block them"}
		return fmt.Sprintf("%d TCP sockets open to the network", open), []ui.Block{b}
	}},
	{"services", "Services", func(r *detection.Report) (string, []ui.Block) {
		s := r.Services
		var b ui.Block
		b.Add("Service manager", "%s", s.Manager)
		b.Add("Overall state", "%s", orUnknown(s.State))
		b.Add("Starts into", "%s", orUnknown(s.DefaultTarget))
		b.Add("Active / failed", "%d / %d", s.Count("active"), s.Count("failed"))
		list := ui.Block{Heading: "Services", Headers: []string{"Name", "State", "Detail", "Description"}}
		units := append([]detection.Service(nil), s.Units...)
		rank := map[string]int{"failed": 0, "activating": 1, "active": 2}
		at := func(i int) int {
			if n, ok := rank[units[i].Active]; ok {
				return n
			}
			return 3
		}
		sort.SliceStable(units, func(i, j int) bool { return at(i) < at(j) })
		for _, u := range units {
			list.Rows = append(list.Rows, []string{u.Name, u.Active, orDash(u.Sub), u.Description})
		}
		return fmt.Sprintf("%d active, %d failed", s.Count("active"), s.Count("failed")), nonEmpty(b, list)
	}},
	{"packages", "Package management", func(r *detection.Report) (string, []ui.Block) {
		p := r.Packages
		var b ui.Block
		b.Add("APT version", "%s", orUnknown(p.APT))
		b.Add("Installed packages", "%d", p.Installed)
		b.Add("Incomplete packages", "%s", orNone(p.Broken))
		b.Add("Active source files", "%s", orNone(p.Sources))
		b.Add("Suites", "%s", orNone(p.Suites))
		b.Add("Other tools", "%s", orNone(p.Others))
		b.Notes = []string{"available updates are not checked in this version"}
		return fmt.Sprintf("%d packages", p.Installed), []ui.Block{b}
	}},
	{"firewall", "Firewall", func(r *detection.Report) (string, []ui.Block) {
		b := ui.Block{Headers: []string{"Tool", "State", "Detail"}}
		var active []string
		unknown := false
		for _, f := range r.Firewall.Backends {
			b.Rows = append(b.Rows, []string{f.Name, f.Status, orDash(f.Detail)})
			if f.Status == "active" {
				active = append(active, f.Name)
			}
			unknown = unknown || f.Status == "unknown"
		}
		sum := "no rules are active"
		if len(active) > 0 {
			sum = strings.Join(active, ", ") + " active"
		} else if unknown {
			sum = "state is visible only to root"
		}
		return sum, []ui.Block{b}
	}},
	{"containers", "Containers", func(r *detection.Report) (string, []ui.Block) {
		b := ui.Block{Headers: []string{"Engine", "Service", "Version", "Plugins"}}
		var names []string
		for _, e := range r.Containers.Engines {
			b.Rows = append(b.Rows, []string{e.Name, e.Daemon, orDash(e.Version), orNone(e.Plugins)})
			names = append(names, e.Name)
		}
		return strings.Join(names, ", "), []ui.Block{b}
	}},
	{"virtualization", "Virtualization", func(r *detection.Report) (string, []ui.Block) {
		v := r.Virtualization
		var b ui.Block
		b.Add("Processor support", "%s", v.CPU)
		b.Add("KVM device", "%s", yesNo(v.KVMDevice))
		b.Add("QEMU systems", "%s", orNone(v.QEMU))
		b.Add("libvirt", "%s", v.Libvirt)
		b.Add("libvirt bridges", "%s", orNone(v.Networks))
		return "libvirt " + v.Libvirt, []ui.Block{b}
	}},
	{"cockpit", "Cockpit", func(r *detection.Report) (string, []ui.Block) {
		var b ui.Block
		b.Add("Socket", "%s", orUnknown(r.Cockpit.Socket))
		b.Add("At startup", "%s", orUnknown(r.Cockpit.Startup))
		return r.Cockpit.Socket, []ui.Block{b}
	}},
	{"accounts", "Users and groups", func(r *detection.Report) (string, []ui.Block) {
		a := r.Accounts
		var b ui.Block
		b.Add("Current user", "%s (uid %d)", orUnknown(a.CurrentUser), a.CurrentUID)
		b.Add("Administrators", "%s", orNone(a.Admins))
		b.Add("Accounts / groups", "%d / %d", len(a.Users), len(a.Groups))
		t := ui.Block{Heading: "Personal accounts", Headers: []string{"Name", "UID", "Home", "Shell", "Info"}}
		for _, u := range a.Users {
			if u.Human {
				t.Rows = append(t.Rows, []string{u.Name, fmt.Sprint(u.UID), u.Home, u.Shell, orDash(u.Info)})
			}
		}
		g := ui.Block{Heading: "Groups with members", Headers: []string{"Name", "GID", "Members"}}
		for _, x := range a.Groups {
			if len(x.Members) > 0 {
				g.Rows = append(g.Rows, []string{x.Name, fmt.Sprint(x.GID), strings.Join(x.Members, ", ")})
			}
		}
		return fmt.Sprintf("%d personal, administrators: %s", len(t.Rows), orNone(a.Admins)), nonEmpty(b, t, g)
	}},
	{"desktop", "Desktop environments", func(r *detection.Report) (string, []ui.Block) {
		d := r.Desktop
		var b ui.Block
		b.Add("Graphical startup", "%s", d.GraphicalBoot)
		b.Add("Display servers", "%s", orNone(d.DisplayServers))
		for _, m := range d.DisplayManagers {
			var s []string
			if m.Default {
				s = append(s, "default")
			}
			if m.Running {
				s = append(s, "running")
			}
			b.Add("Display manager", "%s (%s)", m.Name, orDash(strings.Join(s, ", ")))
		}
		def := "not set system-wide"
		if d.DefaultSession != "" {
			def = d.DefaultSession + " (from " + d.DefaultSource + ")"
		}
		b.Add("Default session", "%s", def)
		t := ui.Block{Heading: "Installed sessions", Headers: []string{"Session", "Type", "Name", "Program", "Usable"}}
		for _, s := range d.Sessions {
			t.Rows = append(t.Rows, []string{s.ID, s.Type, s.Name, s.Program, yesNo(s.Usable)})
		}
		l := ui.Block{Heading: "Login sessions", Headers: []string{"User", "Type", "Desktop", "Seat", "Remote", "Active"}}
		sum := fmt.Sprintf("%d sessions installed", len(d.Sessions))
		for _, s := range d.Logins {
			l.Rows = append(l.Rows, []string{s.User, s.Type, orDash(s.Desktop), orDash(s.Seat), yesNo(s.Remote), yesNo(s.Active)})
			if s.Active && (s.Type == "x11" || s.Type == "wayland") {
				sum = orUnknown(s.Desktop) + " on " + s.Type + " is running"
			}
		}
		return sum, nonEmpty(b, t, l)
	}},
	{"security", "Security facts", func(r *detection.Report) (string, []ui.Block) {
		s := r.Security
		var b ui.Block
		b.Add("SSH server", "%s", s.SSHServer)
		for _, k := range []struct{ key, label string }{{"port", "SSH port"}, {"permitrootlogin", "SSH root login"},
			{"passwordauthentication", "SSH passwords"}, {"pubkeyauthentication", "SSH keys"}} {
			if v, ok := s.SSHSettings[k.key]; ok {
				b.Add(k.label, "%s", v)
			}
		}
		b.Add("AppArmor", "%s", s.AppArmor)
		b.Add("SELinux", "%s", s.SELinux)
		b.Add("Secure Boot", "%s", s.SecureBoot)
		b.Add("Automatic updates", "%s", s.AutomaticUpdates)
		b.Add("Restart needed", "%s", yesNo(s.RebootRequired))
		b.Add("sudo installed", "%s", yesNo(s.SudoInstalled))
		b.Add("Brute force service", "%s", s.BruteForceService)
		b.Notes = []string{"these are facts, not a rating; the security audit is planned for a later version"}
		return "SSH server " + s.SSHServer, []ui.Block{b}
	}},
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func nonEmpty(blocks ...ui.Block) []ui.Block {
	var out []ui.Block
	for _, b := range blocks {
		if len(b.Facts) > 0 || len(b.Rows) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// screen builds the summary and document of a section. Data from a probe that
// did not succeed is replaced or qualified by its status.
func (s section) screen(r *detection.Report) (string, ui.Document) {
	c := r.Checks[s.id]
	doc := ui.Document{Title: s.title}
	summary := statusText[c.Status]
	if c.Status == detection.OK || c.Status == detection.NeedsPrivilege {
		sum, blocks := s.build(r)
		doc.Blocks = blocks
		if c.Status == detection.OK {
			summary = sum
		}
	} else {
		var b ui.Block
		b.Add("Status", "%s", summary)
		doc.Blocks = []ui.Block{b}
	}
	if len(c.Notes) > 0 {
		doc.Blocks = append(doc.Blocks, ui.Block{Notes: c.Notes})
	}
	return summary, doc
}

func compatScreen(p compatibility.Profile) (string, ui.Document) {
	var b ui.Block
	b.Add("Family", "%s", p.Family)
	b.Add("Base release", "%s", orUnknown(p.BaseCodename))
	b.Add("Channel", "%s", p.Channel)
	t := ui.Block{Heading: "What DAST can work with here", Headers: []string{"Area", "Provided by", "Missing"}}
	for _, c := range p.Capabilities {
		t.Rows = append(t.Rows, []string{c.Name, orDash(c.Backend), orDash(c.Required)})
	}
	t.Notes = p.Warnings
	sum := string(p.Family) + " family, " + p.Channel
	if n := len(p.Warnings); n > 0 {
		sum += fmt.Sprintf(", %d warnings", n)
	}
	return sum, ui.Document{Title: "Compatibility", Blocks: []ui.Block{b, t}}
}

// WriteReport prints every section as plain text.
func WriteReport(w io.Writer, r *detection.Report) {
	_, doc := compatScreen(compatibility.Resolve(r))
	doc.Plain(w)
	for _, s := range sections {
		_, doc := s.screen(r)
		fmt.Fprintln(w)
		doc.Plain(w)
	}
}

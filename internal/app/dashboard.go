package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/ui"
)

// updateInfo is what the dashboard knows about updates.
type updateInfo struct {
	err             error
	total, security int
	lists           time.Time
}

// tile is a line of the dashboard. Choosing it opens the place that shows
// more or where the problem can be solved.
type tile struct {
	label, detail string
	open          func(*App)
}

func openSection(id string) func(*App) {
	return func(a *App) {
		for _, s := range sections {
			if s.id == id {
				_, doc := s.screen(a.report)
				a.UI.Show(doc)
			}
		}
	}
}

const (
	diskAlert  = 90 // percent
	staleLists = 14 * 24 * time.Hour
)

// alerts lists what needs attention.
func alerts(r *detection.Report, u updateInfo, now time.Time) (out []tile) {
	add := func(open func(*App), format string, a ...any) {
		out = append(out, tile{"! " + fmt.Sprintf(format, a...), "", open})
	}
	if n := r.Services.Count("failed"); n > 0 {
		var names []string
		for _, s := range r.Services.Units {
			if s.Active == "failed" {
				names = append(names, strings.TrimSuffix(s.Name, ".service"))
			}
		}
		add((*App).services, "%s failed: %s", count(n, "service"), shortList(names))
	}
	for _, m := range r.Storage.Mounts {
		// Read-only images such as snaps are always full.
		if m.Measured && !m.ReadOnly && m.UsedPercent() > diskAlert {
			add(openSection("storage"), "%s is %d%% full, %s left", m.Target, m.UsedPercent(), ui.Bytes(m.Avail))
		}
	}
	if n := len(r.Packages.Broken); n > 0 {
		add((*App).software, "%s not completely installed: %s (use Repair)", count(n, "package"), shortList(r.Packages.Broken))
	}
	if u.security > 0 {
		add((*App).updates, "%s waiting", count(u.security, "security update"))
	}
	if r.Security.RebootRequired {
		add(openSection("security"), "a restart is needed to finish updates")
	}
	var active, unknown []string
	for _, b := range r.Firewall.Backends {
		switch b.Status {
		case "active":
			active = append(active, b.Name)
		case "unknown":
			unknown = append(unknown, b.Name)
		}
	}
	switch {
	case len(active) > 1:
		add(openSection("firewall"), "several firewalls are active: %s", strings.Join(active, ", "))
	case len(active) == 0 && len(unknown) > 0:
		add(openSection("firewall"), "it is not known whether the firewall is active (%s)", strings.Join(unknown, ", "))
	}
	s := r.Security
	protected := strings.Contains(strings.ReplaceAll(s.BruteForceService, "not running", ""), " running")
	open := s.SSHServer == "running" || s.SSHServer == "starts on demand"
	switch {
	case strings.HasPrefix(s.BruteForceService, "DAST protection") && !protected:
		add((*App).guard, "%s", s.BruteForceService)
	case open && !protected && strings.HasPrefix(s.SSHSettings["passwordauthentication"], "yes"):
		add((*App).guard, "SSH accepts passwords, and nothing limits how often they can be guessed")
	}
	if u.err == nil && !u.lists.IsZero() && now.Sub(u.lists) > staleLists {
		add((*App).software, "the package lists are %d days old; updates may be missing", int(now.Sub(u.lists).Hours())/24)
	}
	return out
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func shortList(s []string) string {
	if len(s) > 2 {
		return strings.Join(s[:2], ", ") + " ..."
	}
	return strings.Join(s, ", ")
}

// facts is the part of the dashboard that is always shown.
func facts(r *detection.Report, u updateInfo) []tile {
	// state replaces a value that could not be read.
	state := func(id, v string) string {
		switch c := r.Checks[id]; c.Status {
		case detection.Unknown:
			return "unknown"
		case detection.NeedsPrivilege:
			return "needs administrator rights"
		default:
			return v
		}
	}
	load, _, _ := strings.Cut(r.OS.LoadAverage, " ")
	mem := r.Hardware.MemTotal - min(r.Hardware.MemAvail, r.Hardware.MemTotal)
	var full detection.Mount
	for _, m := range r.Storage.Mounts {
		if m.Measured && !m.ReadOnly && m.UsedPercent() >= full.UsedPercent() && m.Total > 0 {
			full = m
		}
	}
	disk := "no file system measured"
	if full.Total > 0 {
		disk = fmt.Sprintf("fullest: %s, %d%% of %s", full.Target, full.UsedPercent(), ui.Bytes(full.Total))
	}
	net := "not connected"
	for _, i := range r.Network.Interfaces {
		if len(r.Network.Gateways) > 0 && i.Name == r.Network.Gateways[0].Interface {
			net = i.Name
			if len(i.Addresses) > 0 {
				net += ", " + i.Addresses[0]
			}
		}
	}
	upd := "not available"
	if u.err == nil {
		upd = fmt.Sprintf("%d waiting, %d of them security; lists from %s", u.total, u.security, age(u.lists))
	}
	fw := []string{}
	for _, b := range r.Firewall.Backends {
		fw = append(fw, b.Name+" "+b.Status)
	}
	var ctr []string
	for _, e := range r.Containers.Engines {
		ctr = append(ctr, e.Name+" ("+e.Daemon+")")
	}
	cockpit := "not installed"
	if r.Cockpit.Installed {
		cockpit = r.Cockpit.Socket
	}
	var desktops []string
	for _, s := range r.Desktop.Sessions {
		if s.Usable && !slices.Contains(desktops, s.Name) {
			desktops = append(desktops, s.Name)
		}
	}
	none := func(s []string) string {
		if len(s) == 0 {
			return "none"
		}
		return strings.Join(s, ", ")
	}
	return []tile{
		{"System", fmt.Sprintf("%s, up %s", orUnknown(r.OS.Name), uptime(r.OS.UptimeSeconds)), openSection("os")},
		{"Load, memory", fmt.Sprintf("load %s on %d threads; %s of %s used", load, r.Hardware.CPUThreads, ui.Bytes(mem), ui.Bytes(r.Hardware.MemTotal)), openSection("hardware")},
		{"Disks", state("storage", disk), openSection("storage")},
		{"Network", state("network", net), openSection("network")},
		{"Updates", upd, (*App).updates},
		{"Services", state("services", fmt.Sprintf("%d active, %d failed", r.Services.Count("active"), r.Services.Count("failed"))), (*App).services},
		{"Firewall", state("firewall", none(fw)), openSection("firewall")},
		{"SSH protection", state("security", r.Security.BruteForceService), (*App).guard},
		{"Containers", state("containers", none(ctr)), openSection("containers")},
		{"Virtualization", state("virtualization", r.Virtualization.CPU+"; libvirt "+r.Virtualization.Libvirt), openSection("virtualization")},
		{"Cockpit", state("cockpit", cockpit), openSection("cockpit")},
		{"Desktop", state("desktop", none(desktops)), openSection("desktop")},
	}
}

func (a *App) dashboard() {
	var u updateInfo
	fresh := false
	for {
		if a.stale {
			a.detect()
			fresh = false
		}
		if !fresh {
			a.UI.Busy("Looking for updates", func() {
				var s []packages.Step
				s, u.err = a.apt().Upgradable(context.Background())
				u.lists, u.total, u.security = a.apt().ListsUpdated(), len(s), 0
				for _, x := range s {
					if x.Action == "upgrade" && x.Security() {
						u.security++
					}
				}
			})
			fresh = true
		}
		al := alerts(a.report, u, time.Now())
		tiles := append(slices.Clone(al), facts(a.report, u)...)
		intro := "Nothing needs attention."
		if len(al) > 0 {
			intro = "Lines with ! need attention."
		}
		intro += " As of " + a.report.Time.Format("15:04:05") + ". Choose a line to open it."
		items := make([]ui.Item, len(tiles), len(tiles)+1)
		w := 0
		for _, t := range tiles[len(al):] {
			w = max(w, len(t.label))
		}
		for i, t := range tiles {
			items[i].Label = t.label
			if t.detail != "" {
				// In one column, so that long alerts do not push it aside.
				items[i].Label = fmt.Sprintf("%-*s  %s", w, t.label, t.detail)
			}
		}
		n, ok := a.UI.Menu("Dashboard", intro, append(items, ui.Item{Label: "Refresh"}), "Back")
		switch {
		case !ok:
			return
		case n == len(tiles):
			a.detect()
			fresh = false
		default:
			tiles[n].open(a)
		}
	}
}

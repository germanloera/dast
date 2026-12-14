package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/journal"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

func (a *App) cockpit() {
	for {
		v, ok := query[cockpit.View](a, cockpit.ViewID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		if v.Installed && v.Systemd {
			if v.Active {
				m.add("Connect to it", "", func() { a.UI.Show(cockpitWays(v, a.User, a.report.OS.Hostname)) })
			}
			m.add("Who can connect", v.Reach, func() { a.cockpitAccess(v.Settings) })
			m.add("Port", strconv.Itoa(v.Settings.Port), func() { a.cockpitPort(v.Settings) })
			m.add("Log out after a pause", orElse(minutesText(v.Settings.Idle), "never"), func() { a.cockpitIdle(v.Settings) })
			m.add("Connections without encryption", map[bool]string{true: "accepted", false: "refused"}[v.Settings.Plain], func() { a.cockpitPlain(v.Settings) })
			if v.Active {
				m.add("Check the certificate", "", a.cockpitCheck)
				m.add("Switch off", "now and with the computer", func() { a.change(cockpit.ServiceID, "Switch off", cockpit.ServiceParams{}) })
			} else {
				m.add("Switch on", "now and with the computer", func() { a.change(cockpit.ServiceID, "Switch on", cockpit.ServiceParams{On: true}) })
			}
			m.add("Messages of Cockpit", "", func() { a.category("Messages of Cockpit", journal.Params{Category: journal.Cockpit}) })
		}
		if v.Systemd {
			if l := cockpitMissing(v); !v.Installed {
				m.add("Install Cockpit", "from the repositories of this system", func() { a.cockpitInstall(l, true) })
			} else if len(l) > 0 {
				m.add("Install more parts", "", func() { a.cockpitInstall(l, false) })
			}
		}
		if v.Installed {
			m.add("Remove Cockpit", "", func() { a.change(cockpit.RemoveID, "Remove", struct{}{}) })
		}
		m.add("Details", "", func() { a.UI.Show(cockpitDocument(v)) })
		if !a.choose("Cockpit", cockpitState(v), m) {
			return
		}
	}
}

func minutesText(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d minutes", n)
}

func cockpitState(v cockpit.View) string {
	s := []string{"Cockpit manages this computer in a web browser."}
	switch {
	case !v.Systemd:
		s = append(s, "It needs systemd, which does not run here.")
	case !v.Installed:
		s = append(s, "It is not installed.")
	case v.Open:
		s = append(s, "Connections are possible from: "+v.Reach+". Limit them under \"Who can connect\".")
	default:
		s = append(s, "Connections are possible from: "+v.Reach+".")
	}
	if v.Conflict != "" {
		s = append(s, capital(v.Conflict)+".")
	}
	return strings.Join(append(s, v.Notes...), " ")
}

func cockpitDocument(v cockpit.View) ui.Document {
	var b, p ui.Block
	b.Add("Cockpit", "%s", map[bool]string{true: "installed, version " + v.Version, false: "not installed"}[v.Installed])
	if v.Installed && v.Systemd {
		b.Add("Socket", "%s", map[bool]string{true: "open", false: "closed"}[v.Active])
		b.Add("With the computer", "%s", orUnknown(v.Startup))
		b.Add("Listens on", "%s", orNone(v.Listen))
		b.Add("Connections from", "%s", v.Reach)
		b.Add("Limited by DAST", "%s", yesNo(v.Managed))
	}
	p.Heading = "Parts"
	for _, x := range v.Parts {
		s := "not installed"
		switch {
		case x.Installed:
			s = "installed"
		case x.Why != "":
			s += "; " + x.Why
		case !x.Offered:
			s += "; not in the repositories"
		}
		p.Add(x.Label, "%s", s)
	}
	b.Notes = []string{"the service itself starts when somebody connects, and ends by itself"}
	return ui.Document{Title: "Cockpit", Blocks: []ui.Block{b, p}}
}

// cockpitMissing lists the parts that can be installed.
func cockpitMissing(v cockpit.View) []cockpit.Part {
	return slices.DeleteFunc(slices.Clone(v.Parts), func(p cockpit.Part) bool { return p.Installed || !p.Offered || p.Why != "" })
}

func (a *App) cockpitInstall(l []cockpit.Part, first bool) {
	var items []ui.Item
	on := make([]bool, len(l))
	for i, p := range l {
		items = append(items, ui.Item{Label: p.Label, Detail: p.Help})
		on[i] = first && p.Package == "cockpit-storaged"
	}
	p := cockpit.InstallParams{}
	if len(items) > 0 {
		on, ok := a.UI.Checklist("Which parts?", "Choose the parts of Cockpit to install.", items, on)
		if !ok {
			return
		}
		for i := range on {
			if on[i] {
				p.Parts = append(p.Parts, l[i].Package)
			}
		}
	}
	if first {
		v, ok := a.UI.Form("Install Cockpit", "At first only this computer itself can connect.", []ui.Field{
			{Label: "Port", Value: strconv.Itoa(cockpit.Port), Help: "the usual one is 9090", Check: validation.Port}})
		if !ok {
			return
		}
		p.Port, _ = strconv.Atoi(v[0])
	} else if len(p.Parts) == 0 {
		return
	}
	a.change(cockpit.InstallID, "Install", p)
}

// cockpitAccess chooses the networks. Those of this computer are offered.
func (a *App) cockpitAccess(s cockpit.Settings) {
	e := a.env()
	var o *network.Overview
	var err error
	a.UI.Busy("Looking for networks", func() { o, err = network.System{FS: e.FS, Run: e.Run}.Look(context.Background()) })
	if err != nil {
		a.message("The networks cannot be read", err.Error())
		return
	}
	var items []ui.Item
	var nets []string
	var on []bool
	add := func(n, detail string) {
		if !slices.Contains(nets, n) {
			nets, items, on = append(nets, n), append(items, ui.Item{Label: n, Detail: detail}), append(on, slices.Contains(s.Networks, n))
		}
	}
	for _, l := range o.Links {
		for _, x := range l.Addresses {
			n := x.Prefix.Masked()
			if l.Kind == "loopback" || !cockpit.Private(n) {
				continue
			}
			d := l.Name + ", this computer is " + x.Prefix.Addr().String()
			if x.Dynamic {
				d += " at the moment"
			}
			add(n.String(), d)
		}
	}
	for _, n := range s.Networks {
		add(n, "chosen before")
	}
	items, on = append(items, ui.Item{Label: "Another network or address", Detail: "for example a single computer"}), append(on, false)
	on, ok := a.UI.Checklist("Who can connect to Cockpit", "This computer itself always can. Choose the networks that may connect as well, or none. DAST never opens Cockpit to everybody.", items, on)
	if !ok {
		return
	}
	s.Networks = nil
	for i, n := range nets {
		if on[i] {
			s.Networks = append(s.Networks, n)
		}
	}
	if on[len(nets)] {
		v, ok := a.UI.Form("Another network or address", "It must be a network that this computer belongs to, or a part of it.", []ui.Field{
			{Label: "Network", Help: "for example 192.168.1.20 or 192.168.1.0/28", Check: func(s string) error { _, err := cockpit.ParseNetwork(s); return err }}})
		if !ok {
			return
		}
		s.Networks = append(s.Networks, v[0])
	}
	a.change(cockpit.SetID, "Change", s)
}

func (a *App) cockpitPort(s cockpit.Settings) {
	v, ok := a.UI.Form("Port of Cockpit", "", []ui.Field{{Label: "Port", Value: strconv.Itoa(s.Port), Help: "from 1 to 65535; the usual one is 9090", Check: validation.Port}})
	if ok {
		s.Port, _ = strconv.Atoi(v[0])
		a.change(cockpit.SetID, "Change", s)
	}
}

func (a *App) cockpitIdle(s cockpit.Settings) {
	v, ok := a.UI.Form("Log out after a pause", "", []ui.Field{{Label: "Minutes", Value: strconv.Itoa(s.Idle), Help: "0 means never", Check: func(s string) error {
		if n, err := strconv.Atoi(s); err != nil || n < 0 || n > 1440 {
			return errors.New("enter a number from 0 to 1440")
		}
		return nil
	}}})
	if ok {
		s.Idle, _ = strconv.Atoi(v[0])
		a.change(cockpit.SetID, "Change", s)
	}
}

func (a *App) cockpitPlain(s cockpit.Settings) {
	s.Plain = !s.Plain
	a.change(cockpit.SetID, map[bool]string{true: "Accept", false: "Refuse"}[s.Plain], s)
}

func (a *App) cockpitCheck() {
	c, ok := query[cockpit.Check](a, cockpit.CheckID, struct{}{})
	if ok {
		a.UI.Show(cockpitCheckDocument(c, time.Now()))
	}
}

func cockpitCheckDocument(c cockpit.Check, now time.Time) ui.Document {
	d := ui.Document{Title: "HTTPS of Cockpit"}
	for _, x := range c.Certificates {
		b := ui.Block{Heading: x.Address}
		b.Add("Encryption", "%s", x.Version)
		b.Add("Made for", "%s", orUnknown(x.Subject))
		b.Add("Names", "%s", orNone(x.Names))
		b.Add("Signed by", "%s", map[bool]string{true: "itself", false: orUnknown(x.Issuer)}[x.Own])
		left := int(x.Until.Sub(now).Hours() / 24)
		until := x.Until.Local().Format("2006-01-02")
		if left < 0 {
			until += ", EXPIRED"
		} else {
			until += fmt.Sprintf(", %d days left", left)
		}
		b.Add("Valid until", "%s", until)
		b.Add("Trusted here", "%s", map[bool]string{true: "yes", false: "no: " + x.Why}[x.Trusted])
		b.Add("Fingerprint", "%s", x.Fingerprint)
		d.Blocks = append(d.Blocks, b)
	}
	var b ui.Block
	b.Heading = "Notes"
	b.Add("Without encryption", "connections %s", c.Plain)
	for _, t := range c.Troubles {
		b.Add("Trouble", "%s", t)
	}
	b.Notes = []string{"a browser warns about a certificate that is signed by itself. Compare the fingerprint (SHA-256) once, then accept it",
		"to use your own certificate, put name.cert and name.key into /etc/cockpit/ws-certs.d; the last name in the alphabet counts"}
	d.Blocks = append(d.Blocks, b)
	return d
}

// cockpitWays explains how to get there.
func cockpitWays(v cockpit.View, user, host string) ui.Document {
	port := v.Settings.Port
	var here, tunnel, vpn, proxy ui.Block
	here.Heading = "Directly"
	here.Add("On this computer", "https://localhost:%d", port)
	for _, l := range v.Listen {
		if !strings.HasPrefix(l, "127.") && !strings.HasPrefix(l, "[::1]") && strings.Contains(l, ":") {
			here.Add("From "+orNone(v.Settings.Networks), "https://%s", l)
		}
	}
	tunnel.Heading = "From elsewhere through SSH (recommended)"
	ssh := "ssh "
	if len(v.SSH) > 0 && !slices.Contains(v.SSH, 22) {
		ssh += "-p " + strconv.Itoa(v.SSH[0]) + " "
	}
	tunnel.Add("On the other computer", "%s-L %d:127.0.0.1:%d %s@%s", ssh, port, port, user, host)
	tunnel.Add("Then open there", "https://localhost:%d", port)
	tunnel.Notes = []string{"nothing has to be opened for it; the login to SSH protects Cockpit"}
	vpn.Heading = "Through a VPN"
	vpn.Notes = []string{"when this computer has an address in the VPN, choose its network under \"Who can connect\""}
	proxy.Heading = "Through a reverse proxy"
	proxy.Notes = []string{"the proxy needs a login of its own, with a second factor if possible, and a valid certificate",
		"it runs on this computer and passes everything on to 127.0.0.1, including WebSockets",
		"cockpit.conf needs the address of the proxy under Origins in [WebService]. DAST does not set up a proxy"}
	return ui.Document{Title: "Ways to Cockpit", Blocks: []ui.Block{here, tunnel, vpn, proxy}}
}

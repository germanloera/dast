package app

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/ui"
)

// choice is a menu entry with what it does.
type choice struct {
	ui.Item
	run func()
}

// linkChanges lists what can be changed for a link.
func (a *App) linkChanges(_ *network.Overview, l network.Link) (out []choice) {
	if l.Kind == "loopback" {
		return nil
	}
	virtual := l.Kind == network.VLAN || l.Kind == network.Bridge || l.Kind == network.Bond
	if l.Master == "" && (virtual || l.Kind == "ethernet" || l.Kind == "wifi" && l.UUID != "") {
		out = append(out, choice{ui.Item{Label: "Change Addresses", Detail: "DHCP or fixed, gateway, DNS"}, func() { a.editLink(l) }},
			choice{ui.Item{Label: "Change Routes", Detail: "fixed routes to other networks"}, func() { a.editRoutes(l) }})
	}
	if l.Master == "" && (l.Kind == network.Bridge || l.Kind == network.Bond) {
		out = append(out, choice{ui.Item{Label: "Change Members"}, func() { a.editMembers(l) }})
	}
	if virtual {
		out = append(out, choice{ui.Item{Label: "Remove"}, func() {
			a.change(network.ChangeID, "Remove", network.Params{Remove: true, Settings: network.Settings{Name: l.Name}})
		}})
	}
	return
}

func (a *App) newLinks(o *network.Overview) []choice {
	out := []choice{
		{ui.Item{Label: "New VLAN", Detail: "a separate network on the same cable"}, func() { a.newVLAN(o) }},
		{ui.Item{Label: "New Bridge", Detail: "joins links, for example for virtual machines"}, func() { a.newGroup(o, network.Bridge) }},
		{ui.Item{Label: "New Bond", Detail: "several cables as one link"}, func() { a.newGroup(o, network.Bond) }},
	}
	if slices.ContainsFunc(o.Links, func(l network.Link) bool { return l.Manager == network.Netplan }) {
		if step, _ := a.net().Movable(o); step == network.ToProfiles {
			out = append(out, choice{ui.Item{Label: "Leave Netplan", Detail: "NetworkManager stores the connections itself"}, func() { a.move(o) }})
		} else if step != "" || !o.NM {
			out = append(out, choice{ui.Item{Label: "Switch to NetworkManager", Detail: "instead of systemd-networkd, as on desktops"}, func() { a.move(o) }})
		}
	}
	return out
}

// move hands the links over to NetworkManager.
func (a *App) move(o *network.Overview) {
	step, why := a.net().Movable(o)
	if step == "" {
		lines := []string{strings.ToUpper(why[:1]) + why[1:] + "."}
		if !a.net().Installed() {
			lines = append(lines, "Install the package network-manager in Software & Packages first. On Debian it starts to control network cards as soon as it is installed, so do that while you have another way to this computer.")
		}
		a.message("Not possible", lines...)
		return
	}
	p := network.MigrateParams{Step: step}
	if a.net().CloudInit() {
		_, ok := a.UI.Menu("cloud-init", "cloud-init wrote the network settings of this computer and could bring the old ones back. That part of it must stop for this change. The rest of cloud-init stays.",
			[]ui.Item{{Label: "Stop it and continue"}}, "Cancel")
		if !ok {
			return
		}
		p.CloudInit = true
	}
	a.change(network.MigrateID, "Switch", p)
}

// stored reads the settings of a link, which can need administrator rights.
func (a *App) stored(name string) (network.Stored, bool) {
	s, ok := query[network.Stored](a, network.SettingsID, network.SettingsParams{Name: name})
	if ok && len(s.Extra) > 0 {
		a.message("Not possible", fmt.Sprintf("%s has settings that DAST does not know and would lose: %s.", name, strings.Join(s.Extra, ", ")), "Change it with the tools of "+s.Writer+".")
		return s, false
	}
	return s, ok
}

var methods = []struct{ label, method string }{
	{"Automatic", network.Auto}, {"Fixed addresses", network.Manual}, {"Off", network.Off},
}

func methodLabel(m string) string {
	for _, x := range methods {
		if x.method == m {
			return x.label
		}
	}
	return methods[0].label
}

func methodOf(label string) string {
	for _, x := range methods {
		if x.label == label {
			return x.method
		}
	}
	return network.Auto
}

// addressing asks for addresses, gateway and DNS and returns the result.
func (a *App) addressing(title string, s network.Settings) (network.Settings, bool) {
	var labels []string
	for _, m := range methods {
		labels = append(labels, m.label)
	}
	intro := "Automatic takes everything from the network. Several values are separated by commas."
	for {
		gateway := optional(func(v string) error {
			if _, err := netip.ParseAddr(v); err != nil {
				return errors.New("this is not an address")
			}
			return nil
		})
		v, ok := a.UI.Form(title, intro, []ui.Field{
			{Label: "IPv4", Value: methodLabel(s.IPv4.Method), Options: labels},
			{Label: "IPv4 addresses", Value: strings.Join(s.IPv4.Addresses, ", "), Help: "with prefix length, such as 192.168.1.20/24", Check: checkAddresses},
			{Label: "IPv4 gateway", Value: s.IPv4.Gateway, Help: "the router, only with fixed addresses", Check: gateway},
			{Label: "IPv6", Value: methodLabel(s.IPv6.Method), Options: labels},
			{Label: "IPv6 addresses", Value: strings.Join(s.IPv6.Addresses, ", "), Help: "with prefix length, such as 2001:db8::20/64", Check: checkAddresses},
			{Label: "IPv6 gateway", Value: s.IPv6.Gateway, Check: gateway},
			{Label: "DNS servers", Value: strings.Join(s.DNS, ", "), Help: "empty: those the network offers", Check: checkServers},
			{Label: "Search domains", Value: strings.Join(s.Search, ", "), Help: "are added to short names"},
		})
		if !ok {
			return s, false
		}
		s.IPv4 = network.Family{Method: methodOf(v[0]), Addresses: words(v[1]), Gateway: v[2]}
		s.IPv6 = network.Family{Method: methodOf(v[3]), Addresses: words(v[4]), Gateway: v[5]}
		s.DNS, s.Search = words(v[6]), words(v[7])
		if err := s.Validate(); err != nil {
			a.message("Please correct this", err.Error())
			continue
		}
		return s, true
	}
}

// putLink makes the change. cloud tells that cloud-init may write the files.
func (a *App) putLink(action string, s network.Settings, cloud bool) {
	p := network.Params{Settings: s}
	if cloud {
		n, ok := a.UI.Menu("cloud-init", "cloud-init wrote the network settings of this computer, as usual on rented and virtual machines. It may write them again.",
			[]ui.Item{{Label: "Keep it as it is", Detail: "only the link changes"}, {Label: "Stop it from writing network settings", Detail: "your settings stay for good"}}, "Cancel")
		if !ok {
			return
		}
		p.CloudInit = n == 1
	}
	a.change(network.ChangeID, action, p)
}

func (a *App) editLink(l network.Link) {
	s, ok := a.stored(l.Name)
	if !ok {
		return
	}
	if n, ok := a.addressing("Addresses of "+l.Name, s.Settings); ok {
		a.putLink("Change", n, s.CloudInit)
	}
}

func (a *App) editRoutes(l network.Link) {
	s, ok := a.stored(l.Name)
	if !ok {
		return
	}
	c := s.Settings
	for {
		items := []ui.Item{{Label: "Add a route"}}
		for _, r := range c.Routes {
			items = append(items, ui.Item{Label: r.To, Detail: "through " + r.Via + " (choose to remove)"})
		}
		items = append(items, ui.Item{Label: "Apply"})
		n, ok := a.UI.Menu("Routes of "+l.Name, "Nothing changes before you choose Apply and confirm.", items, "Cancel")
		switch {
		case !ok:
			return
		case n == 0:
			v, ok := a.UI.Form("New route", "", []ui.Field{
				{Label: "Network", Help: "such as 10.1.0.0/16", Check: required},
				{Label: "Router", Help: "its address in a network of " + l.Name, Check: required},
				{Label: "Priority", Help: "a number, lower wins; empty for the usual one", Check: optional(func(s string) error {
					if _, err := strconv.ParseUint(s, 10, 30); err != nil {
						return errors.New("this is not a number")
					}
					return nil
				})},
			})
			if !ok {
				continue
			}
			m, _ := strconv.Atoi(v[2]) // checked by the form
			t := c
			t.Routes = append(slices.Clone(c.Routes), network.StaticRoute{To: v[0], Via: v[1], Metric: m})
			if err := t.Validate(); err != nil {
				a.message("Please correct this", err.Error())
				continue
			}
			c = t
		case n == len(items)-1:
			a.putLink("Change routes", c, s.CloudInit)
			return
		default:
			c.Routes = slices.Delete(slices.Clone(c.Routes), n-1, n)
		}
	}
}

// pickMembers offers the network cards that are free or belong to own.
func (a *App) pickMembers(o *network.Overview, own string) ([]string, bool) {
	var items []ui.Item
	var names []string
	var on []bool
	for _, l := range o.Links {
		if l.Kind != "ethernet" || l.Master != "" && l.Master != own {
			continue
		}
		d := linkState(l)
		if len(l.Sessions) > 0 {
			d += " (your SSH connection)"
		}
		items, names, on = append(items, ui.Item{Label: l.Name, Detail: d}), append(names, l.Name), append(on, l.Master == own && own != "")
	}
	if len(items) == 0 {
		a.message("Not possible", "There is no free network card.")
		return nil, false
	}
	on, ok := a.UI.Checklist("Members", "Members lose their own addresses.", items, on)
	if !ok {
		return nil, false
	}
	var out []string
	for i, n := range names {
		if on[i] {
			out = append(out, n)
		}
	}
	return out, true
}

func (a *App) editMembers(l network.Link) {
	o, ok := a.lookNetwork()
	if !ok {
		return
	}
	s, ok := a.stored(l.Name)
	if !ok {
		return
	}
	if s.Settings.Members, ok = a.pickMembers(o, l.Name); ok {
		a.putLink("Change members", s.Settings, s.CloudInit)
	}
}

func free(o *network.Overview) func(string) error {
	return func(s string) error {
		if o.Link(s) != nil {
			return errors.New("there is already a link with this name")
		}
		return network.ValidName(s)
	}
}

func fresh(name, kind string) network.Settings {
	return network.Settings{Name: name, Kind: kind, IPv4: network.Family{Method: network.Auto}, IPv6: network.Family{Method: network.Auto}}
}

// mayWrite tells whether cloud-init counts for a new link next to base.
func (a *App) mayWrite(base string) bool {
	s, ok := query[network.Stored](a, network.SettingsID, network.SettingsParams{Name: base})
	return ok && s.CloudInit
}

func (a *App) newVLAN(o *network.Overview) {
	var parents []string
	for _, l := range o.Links {
		if l.Master == "" && (l.Kind == "ethernet" || l.Kind == network.Bond || l.Kind == network.Bridge) {
			parents = append(parents, l.Name)
		}
	}
	if len(parents) == 0 {
		a.message("Not possible", "There is no link for a VLAN.")
		return
	}
	v, ok := a.UI.Form("New VLAN", "The switch must carry this VLAN on the same cable.", []ui.Field{
		{Label: "On link", Value: parents[0], Options: parents},
		{Label: "Number", Help: "1 to 4094", Check: func(s string) error {
			if n, err := strconv.Atoi(s); err != nil || n < 1 || n > 4094 {
				return errors.New("the number must be between 1 and 4094")
			}
			return nil
		}},
		{Label: "Name", Help: "empty: vlan and the number", Check: optional(free(o))},
	})
	if !ok {
		return
	}
	if v[2] == "" {
		v[2] = "vlan" + v[1]
	}
	s := fresh(v[2], network.VLAN)
	s.Parent = v[0]
	s.ID, _ = strconv.Atoi(v[1]) // checked by the form
	if s, ok = a.addressing("Addresses of "+s.Name, s); ok {
		a.putLink("Create", s, a.mayWrite(s.Parent))
	}
}

func (a *App) newGroup(o *network.Overview, kind string) {
	members, ok := a.pickMembers(o, "")
	if !ok {
		return
	}
	if len(members) == 0 && kind == network.Bond {
		a.message("Not possible", "A bond needs at least one member.")
		return
	}
	name := map[string]string{network.Bridge: "br", network.Bond: "bond"}[kind]
	for i := 0; ; i++ {
		if n := name + strconv.Itoa(i); o.Link(n) == nil {
			name = n
			break
		}
	}
	fields := []ui.Field{{Label: "Name", Value: name, Check: free(o)}}
	if kind == network.Bond {
		fields = append(fields, ui.Field{Label: "Mode", Value: network.BondModes[0], Options: network.BondModes,
			Help: "active-backup works with every switch; 802.3ad needs a setting there"})
	} else {
		fields = append(fields, ui.Field{Label: "Prevent loops (STP)", Value: "no", Options: []string{"no", "yes"}})
	}
	v, ok := a.UI.Form("New "+kind, "", fields)
	if !ok {
		return
	}
	s := fresh(v[0], kind)
	s.Members = members
	if kind == network.Bond {
		s.Mode = v[1]
	} else {
		s.STP = v[1] == "yes"
	}
	// The addresses usually move from the member to the new link.
	for _, m := range members {
		if l := o.Link(m); l != nil && len(l.Addresses) > 0 {
			if old, ok := query[network.Stored](a, network.SettingsID, network.SettingsParams{Name: m}); ok {
				s.IPv4, s.IPv6, s.DNS, s.Search, s.Routes = old.Settings.IPv4, old.Settings.IPv6, old.Settings.DNS, old.Settings.Search, old.Settings.Routes
			}
			break
		}
	}
	if s, ok = a.addressing("Addresses of "+s.Name, s); ok {
		base := s.Name
		if len(members) > 0 {
			base = members[0]
		}
		cloud := len(members) > 0 && a.mayWrite(base)
		a.putLink("Create", s, cloud)
	}
}

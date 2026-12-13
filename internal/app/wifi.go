package app

import (
	"fmt"
	"slices"

	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/ui"
)

var protections = map[string]string{
	network.Open: "open, not encrypted", network.OWE: "encrypted, no password", network.WPA: "WPA password", network.SAE: "WPA3 password",
	network.Company: "company login (802.1X)", network.Outdated: "WEP, outdated and unsafe",
}

func protection(x network.AccessPoint) string {
	if s := protections[x.Security]; s != "" {
		return s
	}
	return x.Words
}

// wifi chooses an adapter.
func (a *App) wifi() {
	o, ok := a.lookNetwork()
	if !ok {
		return
	}
	var items []ui.Item
	var names []string
	for _, l := range o.Links {
		if l.Kind == "wifi" {
			items, names = append(items, ui.Item{Label: l.Name, Detail: wifiState(l)}), append(names, l.Name)
		}
	}
	switch {
	case len(names) == 0:
		a.message("Wi-Fi Management", "This computer has no Wi-Fi adapter that works. If it should have one, its driver or firmware may be missing.")
	case !o.NM:
		lines := []string{"DAST uses NetworkManager for Wi-Fi, and it does not run here."}
		for _, l := range o.Links {
			if l.Kind == "wifi" {
				lines = append(lines, fmt.Sprintf("%s: %s, controlled by %s", l.Name, wifiState(l), noManager(l.Manager)))
			}
		}
		if !a.net().Installed() {
			lines = append(lines, "To use it, install the package network-manager in Software & Packages.")
		}
		a.message("Wi-Fi Management", lines...)
	case len(names) == 1:
		a.adapter(names[0])
	default:
		for {
			n, ok := a.UI.Menu("Wi-Fi Management", "Choose an adapter.", items, "Back")
			if !ok {
				return
			}
			a.adapter(names[n])
		}
	}
}

func wifiState(l network.Link) string {
	if l.UUID == "" {
		return "not connected"
	}
	s := fmt.Sprintf("connected to %s, %s", l.Profile, linkState(l))
	if len(l.Sessions) > 0 {
		s += " (your SSH connection)"
	}
	return s
}

// adapter shows the networks around one adapter. Every round looks again.
func (a *App) adapter(name string) {
	for {
		o, ok := a.lookNetwork()
		if !ok {
			return
		}
		l := o.Link(name)
		if l == nil {
			return
		}
		v, ok := query[network.WifiView](a, network.WifiScanID, network.WifiScanParams{Device: name})
		if !ok {
			return
		}
		var items []ui.Item
		var act []func()
		add := func(label, detail string, f func()) {
			items, act = append(items, ui.Item{Label: label, Detail: detail}), append(act, f)
		}
		set := func(action, do string, uuid string) func() {
			return func() {
				a.change(network.WifiSetID, do, network.WifiSet{Action: action, Device: name, UUID: uuid})
			}
		}
		for _, x := range v.Networks {
			d := fmt.Sprintf("%3d%%  %-7s %s", x.Signal, x.Band, protection(x))
			stored := slices.IndexFunc(v.Known, func(k network.Known) bool { return k.SSID == x.SSID })
			if stored >= 0 {
				d += ", stored"
			}
			if x.InUse {
				d += ", CONNECTED"
			}
			add(x.SSID, d, func() {
				if stored >= 0 {
					a.change(network.WifiConnectID, "Connect", network.WifiParams{Device: name, UUID: v.Known[stored].UUID})
				} else {
					a.join(name, x)
				}
			})
		}
		if v.Radio == "on" {
			add("Look again", "", func() {})
			add("Hidden network", "one that does not show its name", func() { a.hidden(name) })
		}
		if len(v.Known) > 0 {
			add("Stored connections", fmt.Sprint(len(v.Known)), func() { a.storedWifi(name, v.Known) })
		}
		if l.UUID != "" {
			add("Address and DNS", linkState(*l), func() { a.editLink(*l) })
			add("Disconnect", l.Profile, set(network.WifiDisconnect, "Disconnect", ""))
		}
		switch v.Radio {
		case "on":
			add("Switch Wi-Fi off", "for all adapters", set(network.WifiOff, "Switch off", ""))
		case "off":
			add("Switch Wi-Fi on", "", set(network.WifiOn, "Switch on", ""))
		}
		intro := wifiState(*l) + "."
		if v.Radio == "off" {
			intro = "Wi-Fi is switched off."
		} else if v.Radio == "blocked" {
			intro = "Wi-Fi is blocked by a switch on the computer, or by rfkill."
		}
		n, ok := a.UI.Menu("Wi-Fi with "+name, intro, items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

// join connects to a network that is not stored yet.
func (a *App) join(device string, x network.AccessPoint) {
	p := network.WifiParams{Device: device, SSID: x.SSID, Security: x.Security}
	switch x.Security {
	case network.WPA, network.SAE:
		v, ok := a.UI.Form("Connect to "+x.SSID, "", []ui.Field{a.wifiPassword(x.Security)})
		if !ok {
			return
		}
		p.Password = v[0]
	case network.Company:
		a.message("Not possible", "This network asks for a company login (802.1X). DAST does not set that up. Once the connection is stored in NetworkManager, DAST can use it.")
		return
	case network.Outdated:
		a.message("Not possible", "This network uses WEP. Anybody nearby can break it within minutes, so DAST does not set it up.")
		return
	case network.Open, network.OWE:
	default:
		a.message("Not possible", "DAST does not know this kind of protection: "+x.Words)
		return
	}
	a.change(network.WifiConnectID, "Connect", p)
}

func (a *App) wifiPassword(security string) ui.Field {
	return ui.Field{Label: "Password", Secret: true, Check: func(s string) error { return network.ValidWifiPassword(security, s) }}
}

func (a *App) hidden(device string) {
	kinds := []string{protections[network.WPA], protections[network.SAE], protections[network.Open]}
	v, ok := a.UI.Form("Hidden network", "A computer asks for a stored hidden network wherever it is, so others can learn its name. Hiding the name does not protect a network.", []ui.Field{
		{Label: "Name", Help: "exactly as it is set there", Check: required},
		{Label: "Protection", Value: kinds[0], Options: kinds},
	})
	if !ok {
		return
	}
	p := network.WifiParams{Device: device, SSID: v[0], Hidden: true}
	for _, s := range []string{network.WPA, network.SAE, network.Open} {
		if protections[s] == v[1] {
			p.Security = s
		}
	}
	if p.Security != network.Open {
		w, ok := a.UI.Form("Connect to "+p.SSID, "", []ui.Field{a.wifiPassword(p.Security)})
		if !ok {
			return
		}
		p.Password = w[0]
	}
	a.change(network.WifiConnectID, "Connect", p)
}

func (a *App) storedWifi(device string, known []network.Known) {
	items := make([]ui.Item, len(known))
	for i, k := range known {
		items[i].Label = k.SSID
		if k.Name != k.SSID {
			items[i].Detail = "called " + k.Name
		}
	}
	n, ok := a.UI.Menu("Stored connections", "The computer connects to these by itself when they are in reach.", items, "Back")
	if !ok {
		return
	}
	k := known[n]
	m, ok := a.UI.Menu(k.SSID, "", []ui.Item{{Label: "Connect now"}, {Label: "Remove", Detail: "the password is needed again later"}}, "Back")
	switch {
	case !ok:
	case m == 0:
		a.change(network.WifiConnectID, "Connect", network.WifiParams{Device: device, UUID: k.UUID})
	default:
		a.change(network.WifiSetID, "Remove", network.WifiSet{Action: network.WifiForget, Device: device, UUID: k.UUID})
	}
}

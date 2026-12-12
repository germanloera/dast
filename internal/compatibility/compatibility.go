// Package compatibility decides how DAST should treat a distribution. It
// looks at what the system can do; names only serve as hints.
package compatibility

import (
	"fmt"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/detection"
)

// Family tells which archive the base packages come from.
type Family string

// Known families.
const (
	Debian      Family = "debian"
	Ubuntu      Family = "ubuntu"
	Unsupported Family = "unsupported"
)

// Capability is one area and the component that provides it here.
type Capability struct {
	Name     string `json:"name"`
	Backend  string `json:"backend,omitempty"`
	Usable   bool   `json:"usable"`
	Required string `json:"required,omitempty"` // what is missing if not usable
}

// Profile is the adapter later modules consult for distribution differences.
type Profile struct {
	Family       Family       `json:"family"`
	Distribution string       `json:"distribution"`
	BaseCodename string       `json:"base_codename,omitempty"`
	Channel      string       `json:"channel"`
	Capabilities []Capability `json:"capabilities"`
	Warnings     []string     `json:"warnings,omitempty"`
}

// Capability returns the named capability.
func (p Profile) Capability(name string) Capability {
	for _, c := range p.Capabilities {
		if c.Name == name {
			return c
		}
	}
	return Capability{Name: name}
}

// Resolve builds the profile for a detection report.
func Resolve(r *detection.Report) Profile {
	p := Profile{Family: Unsupported, Distribution: r.OS.ID}
	o := r.OS
	hint := func(id string) bool { return o.ID == id || slices.Contains(o.IDLike, id) }
	if r.Packages.APT != "" {
		// The codename field names the base archive, also for Mint and LMDE,
		// whose ID and ID_LIKE values have changed between releases.
		switch {
		case o.UbuntuCodename != "" || hint("ubuntu"):
			p.Family, p.BaseCodename = Ubuntu, o.UbuntuCodename
		default:
			p.Family, p.BaseCodename = Debian, o.DebianCodename
			if p.BaseCodename == "" && !hint("debian") {
				p.Warnings = append(p.Warnings, "this distribution does not identify its base; it is treated as Debian because it uses APT")
			}
		}
		if p.BaseCodename == "" {
			p.BaseCodename = o.Codename
		}
	} else if s := r.Checks["packages"].Status; s == detection.OK || s == detection.Absent {
		p.Warnings = append(p.Warnings, "APT was not found: DAST supports Debian, Ubuntu and their derivatives")
	} else {
		p.Warnings = append(p.Warnings, "the package database could not be read, so the distribution family is undecided")
	}
	p.Channel = channel(r, p.Family)

	add := func(name, backend, required string) {
		c := Capability{Name: name, Backend: backend, Usable: backend != ""}
		if !c.Usable {
			c.Required = required
		}
		p.Capabilities = append(p.Capabilities, c)
	}
	apt := ""
	if r.Packages.APT != "" {
		apt = "apt " + r.Packages.APT
	}
	add("packages", apt, "apt and dpkg")

	svc := ""
	switch r.OS.Init {
	case "systemd", "sysvinit", "openrc":
		svc = r.OS.Init
	}
	add("services", svc, "systemd, sysvinit or OpenRC")

	var active, installed []string
	for _, m := range r.Network.Managers {
		installed = append(installed, m.Name)
		if m.Active {
			active = append(active, m.Name)
		}
	}
	net := ""
	// Netplan writes configuration for one of the others, so it is the place
	// to make changes whenever it is in use.
	for _, n := range []string{"netplan", "NetworkManager", "systemd-networkd", "ifupdown"} {
		if slices.Contains(active, n) {
			net = n
			break
		}
	}
	add("network", net, "NetworkManager, netplan, systemd-networkd or ifupdown")
	if len(active) == 0 && len(installed) > 0 {
		p.Warnings = append(p.Warnings, "network managers are installed but none is active: "+strings.Join(installed, ", "))
	}

	fw, front := "", []string{}
	for _, want := range []string{"active", "unknown", "inactive"} {
		for _, b := range r.Firewall.Backends {
			if b.Status == want && fw == "" {
				fw = b.Name + " (" + b.Status + ")"
			}
		}
	}
	for _, b := range r.Firewall.Backends {
		if b.Status == "active" && (b.Name == "ufw" || b.Name == "firewalld") {
			front = append(front, b.Name)
		}
	}
	add("firewall", fw, "ufw, firewalld, nftables or iptables")
	if len(front) > 1 {
		p.Warnings = append(p.Warnings, "several firewall managers are active at once: "+strings.Join(front, ", "))
	}

	sudo := ""
	if r.Security.SudoInstalled {
		sudo = "sudo"
	}
	add("elevation", sudo, "sudo, or running DAST as root")

	dm := ""
	for _, m := range r.Desktop.DisplayManagers {
		if m.Default || m.Running || dm == "" {
			dm = m.Name
		}
	}
	add("graphical login", dm, "a display manager such as sddm, gdm3 or lightdm")

	if len(r.Packages.Broken) > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%d packages are not fully installed", len(r.Packages.Broken)))
	}
	return p
}

func channel(r *detection.Report, f Family) string {
	switch f {
	case Ubuntu:
		if r.OS.ID == "ubuntu" && strings.Contains(r.OS.Name, "LTS") {
			return "long-term support"
		}
		return "release"
	case Debian:
		// Testing and unstable share /etc/debian_version ("forky/sid"), so
		// only the configured archive suites can tell them apart.
		if r.OS.VersionID != "" && !strings.Contains(r.OS.DebianVersion, "/sid") {
			return "release"
		}
		for _, s := range r.Packages.Suites {
			if s == "sid" || s == "unstable" {
				return "unstable"
			}
		}
		if strings.Contains(r.OS.DebianVersion, "/sid") || slices.Contains(r.Packages.Suites, "testing") {
			return "testing"
		}
		return "rolling or unidentified"
	}
	return "unknown"
}

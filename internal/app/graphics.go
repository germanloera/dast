package app

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/packages/sources"
	"github.com/germanloera/dast/internal/ui"
)

// firmware installs the packages with firmware that the kernel asked for.
func (a *App) firmware(v hardware.View) {
	var names, gone []string
	for _, p := range v.Wanted() {
		if p.Available {
			names = append(names, p.Name)
		} else {
			gone = append(gone, p.Name)
		}
	}
	if len(gone) > 0 {
		if v.Family != "debian" {
			a.message("Not offered", "The repositories in use do not offer "+strings.Join(gone, ", ")+". Refresh the package lists under Software & Packages.")
		} else if a.component("non-free-firmware", "Firmware that is not free software is in a part of Debian of its own. Debian's installer switches it on by itself on most computers.") {
			a.message("Please note", "Choose this entry again to install the firmware.")
			return
		}
	}
	if len(names) == 0 {
		return
	}
	if _, ok := a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: names, Missing: true}); ok {
		a.message("Restart needed", "The kernel reads firmware when it starts to operate a device. Restart the computer, then look here again.")
	}
}

// component switches on a part of Debian in the package sources, such as
// non-free. It returns whether all lists were read again.
func (a *App) component(name, why string) bool {
	files, err := sources.Load(a.Host.FS)
	if err != nil {
		a.message("Not possible", err.Error())
		return false
	}
	var edits []packages.RepositoryParams
	there := false
	for _, f := range files {
		for i, e := range f.Entries {
			ours := strings.Contains(e.SignedBy, "debian-archive") || slices.ContainsFunc(e.URIs, func(u string) bool { return strings.Contains(u, ".debian.org/") })
			if !e.Enabled || !ours || !slices.Contains(e.Components, "main") {
				continue
			}
			if slices.Contains(e.Components, name) {
				there = true
				continue
			}
			e.Components = append(slices.Clone(e.Components), name)
			edits = append(edits, packages.RepositoryParams{Action: packages.Edit, File: f.Path, Index: i, Entry: e})
		}
	}
	if len(edits) == 0 && !there {
		a.message("Please do this by hand", "DAST did not find the repositories of Debian. Add the component "+name+" to them under Software & Packages, Repositories.")
		return false
	}
	if len(edits) > 0 {
		a.message("Switch on "+name, why, fmt.Sprintf("DAST adds it to %d entries of the package sources and asks for each of them.", len(edits)))
	}
	for _, p := range edits {
		if _, ok := a.change(packages.RepositoryID, "Change", p); !ok {
			return false
		}
	}
	_, ok := a.change(packages.RefreshID, "Refresh", struct{}{})
	return ok
}

func (a *App) graphics() {
	for {
		v, ok := query[hardware.GraphicsView](a, hardware.GraphicsID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		for _, c := range v.Cards {
			m.add(c.Title(), orUnknown(c.Driver), func() { a.UI.Show(cardDocument(v, c)) })
		}
		var mesa []string
		for _, c := range v.Cards {
			for _, p := range append(slices.Clone(c.Mesa), c.Packages...) {
				if !p.Installed && p.Available && !c.Nvidia && !slices.Contains(mesa, p.Name) {
					mesa = append(mesa, p.Name)
				}
			}
		}
		if len(mesa) > 0 {
			m.add("Complete the free drivers", strings.Join(mesa, ", "), func() {
				a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: mesa, Missing: true})
			})
		}
		a.nvidia(v, &m)
		if v.SecureBoot {
			m.add("Key for Secure Boot", "for modules that are built on this computer", a.secureBoot)
		}
		if !a.choose("Graphics drivers", graphicsState(v), m) {
			return
		}
	}
}

// nvidia adds what can be done with the driver of NVIDIA.
func (a *App) nvidia(v hardware.GraphicsView, m *menuItems) {
	if _, ok := v.Nvidia(); !ok || v.Foreign != "" {
		return
	}
	const label = "Install the driver of NVIDIA"
	restart := func(id hardware.DriverParams, action string) {
		if _, ok := a.change(hardware.DriverID, action, id); ok {
			a.message("Restart needed", "The change works from the next start of the computer on.")
		}
	}
	switch {
	case v.Installed != "":
		if v.Record != nil && v.Record.State == hardware.Failed {
			m.add("Check the driver again", "at the next start", func() { restart(hardware.DriverParams{Action: hardware.Again}, "Check again") })
		}
		m.add("Back to the free driver", "removes "+v.Installed, func() { restart(hardware.DriverParams{Action: hardware.Remove}, "Remove") })
	case v.Problem != "":
		m.add(label, "not possible", func() { a.message("Not possible", v.Problem) })
	case v.Needs == hardware.NeedsComponent:
		m.add(label, "needs non-free", func() {
			a.component("non-free", "This driver is not free software. Debian offers it in a part of its own, without the support of the security team.")
		})
	case v.Needs == hardware.NeedsTool:
		m.add(label, "first find out which one fits", func() {
			a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: []string{hardware.NeedsTool}})
		})
	case v.Needs == hardware.NeedsLists:
		m.add(label, "first refresh the package lists", func() { a.change(packages.RefreshID, "Refresh", struct{}{}) })
	case v.Needs == hardware.NeedsKey:
		m.add(label, "first needs the key for Secure Boot", a.secureBoot)
	case v.Choice != nil:
		m.add(label, v.Choice.Package, func() {
			restart(hardware.DriverParams{Action: hardware.Install, Package: v.Choice.Package}, "Install")
		})
	}
}

func graphicsState(v hardware.GraphicsView) string {
	var s []string
	if r := v.Record; r != nil {
		switch r.State {
		case hardware.Waiting:
			s = append(s, r.Driver+" is checked at the next start of the computer.")
		case hardware.Failed:
			s = append(s, r.Driver+" DOES NOT WORK, so the computer starts in text mode: "+strings.TrimSuffix(r.Why, ".")+".")
		}
	}
	if v.Foreign != "" {
		s = append(s, "The driver of NVIDIA comes from "+v.Foreign+". DAST shows it and leaves it alone.")
	}
	if _, ok := v.Nvidia(); ok && len(v.Cards) > 1 {
		for _, c := range v.Cards {
			if c.Screen && !c.Nvidia {
				s = append(s, "The screen belongs to "+c.Title()+"; the card of NVIDIA calculates for programs that ask for it.")
			}
		}
	}
	return strings.Join(s, " ")
}

func cardDocument(v hardware.GraphicsView, c hardware.Card) ui.Document {
	doc := deviceDocument(hardware.View{Family: v.Family}, c.Device)
	b := &doc.Blocks[0]
	b.Add("Screen", "%s", yesNo(c.Screen))
	if c.Nvidia {
		if v.Installed != "" {
			b.Add("Driver package", "%s %s", v.Installed, v.Version)
		}
		if v.Choice != nil {
			b.Add("Fitting driver", "%s", v.Choice.Package)
		}
		if v.Problem != "" {
			b.Add("No other driver", "%s", v.Problem)
		}
	}
	if len(c.Mesa) > 0 {
		t := ui.Block{Heading: "3D graphics with the free driver", Headers: []string{"Package", "State"}}
		for _, p := range c.Mesa {
			t.Rows = append(t.Rows, []string{p.Name, packageState(hardware.View{}, p)})
		}
		doc.Blocks = append(doc.Blocks, t)
	}
	return doc
}

func (a *App) secureBoot() {
	s, ok := query[string](a, hardware.KeyViewID, struct{}{})
	if !ok {
		return
	}
	const title = "Key for Secure Boot"
	about := "Secure Boot starts only signed code. Modules that are built on this computer are signed with a key of this computer, which the firmware must know."
	switch s {
	case hardware.KeyUnneeded:
		a.message(title, "Secure Boot is off, so no key is needed.")
		return
	case hardware.KeyKnown:
		a.message(title, about, "The firmware knows the key. Nothing has to be done.")
		return
	case hardware.KeyAsked:
		a.message(title, about, "The request is prepared. Restart the computer and confirm it on the blue screen: press a key within ten seconds, choose \"Enroll MOK\", \"Continue\", \"Yes\", type the password and choose \"Reboot\". If you miss it, the computer starts as usual and the request is gone; prepare it again.")
		return
	case hardware.KeyNoTools:
		a.message(title, about, "Two packages are needed first: "+strings.Join(hardware.KeyTools, " and ")+".")
		if _, ok := a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: hardware.KeyTools}); !ok {
			return
		}
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || hardware.FromAfar(a.Host.FS) {
		a.message("Not possible from here", "You are connected from another computer. The key must be confirmed at the screen and keyboard of this one while it starts, so prepare it there.")
		return
	}
	var pw strings.Builder
	for range 8 {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			a.message("Not possible", err.Error())
			return
		}
		pw.WriteString(n.String())
	}
	if _, ok := a.change(hardware.KeyID, "Prepare", hardware.KeyParams{Password: pw.String()}); ok {
		a.message("Write this down", "Password for the blue screen: "+pw.String(),
			"Restart the computer. Press a key within ten seconds, choose \"Enroll MOK\", \"Continue\", \"Yes\", type the password and choose \"Reboot\".",
			"The password is used only once. Digits are used because the blue screen knows only the American keyboard.")
	}
}

package app

import (
	"fmt"
	"strings"

	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/ui"
)

func (a *App) hardware() {
	for {
		v, ok := query[hardware.View](a, hardware.ViewID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		bad := v.Problems()
		if len(bad) > 0 {
			m.add("Devices that do not work", fmt.Sprint(len(bad)), func() { a.devices(v, "Devices that do not work", bad) })
		}
		if w := v.Wanted(); len(w) > 0 {
			m.add("Install missing firmware", fmt.Sprint(len(w), " packages"), func() { a.firmware(v) })
		}
		if len(v.Of(hardware.Graphics)) > 0 {
			m.add("Graphics drivers", "", a.graphics)
		}
		m.add("Computer", a.report.Hardware.CPUModel, a.computer)
		for _, k := range hardware.Kinds {
			l := v.Of(k)
			if len(l) == 0 {
				continue
			}
			detail := l[0].Title()
			if len(l) > 1 {
				detail = fmt.Sprintf("%d devices", len(l))
			}
			m.add(k, detail, func() { a.devices(v, k, l) })
		}
		if len(v.Other) > 0 {
			m.add("Other missing firmware", fmt.Sprint(len(v.Other)), func() { a.UI.Show(otherFirmware(v)) })
		}
		if !a.choose("Hardware & Drivers", hardwareState(v), m) {
			return
		}
	}
}

func hardwareState(v hardware.View) string {
	s := "Every device that needs a driver has one."
	if n := len(v.Problems()); n == 1 {
		s = "One device does not work."
	} else if n > 1 {
		s = fmt.Sprintf("%d devices do not work.", n)
	}
	if v.NoLog != "" {
		s += " The messages of the kernel could not be read, so missing firmware may go unnoticed."
	}
	return s
}

func (a *App) computer() {
	for _, s := range sections {
		if s.id == "hardware" {
			_, doc := s.screen(a.report)
			doc.Title, doc.Blocks = "Computer", doc.Blocks[:min(1, len(doc.Blocks))]
			a.UI.Show(doc)
		}
	}
}

func (a *App) devices(v hardware.View, title string, l []hardware.Device) {
	for {
		items := make([]ui.Item, len(l))
		for i, d := range l {
			items[i] = ui.Item{Label: d.Title(), Detail: string(d.State)}
		}
		n, ok := a.UI.Menu(title, "", items, "Back")
		if !ok {
			return
		}
		a.UI.Show(deviceDocument(v, l[n]))
	}
}

func deviceDocument(v hardware.View, d hardware.Device) ui.Document {
	var b ui.Block
	b.Add("State", "%s", d.State)
	if d.Why != "" {
		b.Add("Reason", "%s", d.Why)
	}
	b.Add("Kind", "%s", d.Kind)
	b.Add("ID", "%s", d.ID)
	b.Add("Connected at", "%s %s", strings.ToUpper(d.Bus), d.Slot)
	b.Add("Driver", "%s", orDash(d.Driver))
	b.Add("Module", "%s", orDash(d.Module))
	if d.Driver == "" && len(d.Fits) > 0 {
		b.Add("Modules that fit", "%s", strings.Join(d.Fits, ", "))
	}
	blocks := []ui.Block{b}
	if len(d.Missing) > 0 {
		f := ui.Block{Heading: "Firmware that the kernel did not find", Headers: []string{"File"}}
		for _, m := range d.Missing {
			f.Rows = append(f.Rows, []string{m})
		}
		blocks = append(blocks, f)
	}
	p := ui.Block{Heading: "Packages that fit", Headers: []string{"Package", "State"}}
	for _, x := range d.Packages {
		p.Rows = append(p.Rows, []string{x.Name, packageState(v, x)})
	}
	return ui.Document{Title: d.Title(), Blocks: nonEmpty(append(blocks, p)...)}
}

func packageState(v hardware.View, p hardware.Package) string {
	switch {
	case p.Installed:
		return "installed"
	case p.Available:
		return "not installed"
	case v.Family == "debian":
		return "not offered by the repositories in use; Debian has it in non-free-firmware"
	}
	return "not offered by the repositories in use"
}

func otherFirmware(v hardware.View) ui.Document {
	b := ui.Block{Headers: []string{"File", "Package", "State"}, Notes: []string{"The kernel asked for these files and did not find them, but did not say for which device. Often nothing is wrong without them."}}
	for _, l := range v.Other {
		s := "unknown"
		if l.Package.Name != "" {
			s = packageState(v, l.Package)
		}
		b.Rows = append(b.Rows, []string{l.File, orDash(l.Package.Name), s})
	}
	return ui.Document{Title: "Other missing firmware", Blocks: []ui.Block{b}}
}

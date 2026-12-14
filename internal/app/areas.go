package app

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/archive"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

const areasIntro = "A backup of areas is one file. It can be restored area by area, also on another computer."

func areaLabels(ids []string) string {
	var l []string
	for _, a := range archive.All() {
		if slices.Contains(ids, a.ID) {
			l = append(l, a.Label)
		}
	}
	return orNone(l)
}

// backupAreas makes a backup.
func (a *App) backupAreas() {
	all := archive.All()
	items, on := make([]ui.Item, len(all)), make([]bool, len(all))
	for i, x := range all {
		items[i], on[i] = ui.Item{Label: x.Label, Detail: x.Help}, true
	}
	on, ok := a.UI.Checklist("Back up areas", areasIntro+" Choose what to save.", items, on)
	if !ok {
		return
	}
	p := archive.CreateParams{}
	for i := range on {
		if on[i] {
			p.Areas = append(p.Areas, all[i].ID)
		}
	}
	if len(p.Areas) == 0 {
		return
	}
	v, ok := a.UI.Form("Back up areas", "", []ui.Field{
		{Label: "Description", Value: "Settings of this computer"},
		{Label: "Include secrets", Value: "no", Options: []string{"no", "yes"}, Help: "private keys, password hashes and passwords of networks. Without them DAST leaves out every file in which it recognises a secret, and names it. It cannot recognise every one"},
	})
	if ok {
		p.Reason, p.Secrets = v[0], v[1] == "yes"
		a.change(archive.CreateID, "Back up", p)
	}
}

// areaBackups shows the backups of areas.
func (a *App) areaBackups() {
	for {
		l, ok := query[[]archive.Info](a, archive.ListID, struct{}{})
		if !ok {
			return
		}
		var m menuItems
		for _, i := range l {
			if i.Damaged != "" {
				m.add(i.ID, "DAMAGED", func() { a.damagedBackup(i) })
				continue
			}
			d := fmt.Sprintf("%d areas, %d files, %s  %s", len(i.Areas), i.Files, ui.Bytes(uint64(i.Size)), i.Reason)
			if i.Other {
				d = "of " + i.Host + ", " + d
			}
			m.add(i.Created.Local().Format("2006-01-02 15:04:05"), d, func() { a.areaBackup(i) })
		}
		m.add("Add a backup from a file", "for example of another computer", a.importBackup)
		intro := areasIntro
		if len(l) > 0 {
			m.add("Delete old backups", "keep only the newest ones", a.thinBackups)
		} else {
			intro += " There are none yet."
		}
		if !a.choose("Backups of areas", intro, m) {
			return
		}
	}
}

func (a *App) damagedBackup(i archive.Info) {
	var m menuItems
	m.add("Delete", "", func() { a.change(archive.DeleteID, "Delete", archive.DeleteParams{IDs: []string{i.ID}}) })
	a.choose("Damaged backup", capital(i.Damaged)+".", m)
}

func (a *App) thinBackups() {
	v, ok := a.UI.Form("Delete old backups", "Backups of other computers and damaged ones are not touched.", []ui.Field{{Label: "How many to keep", Value: "10", Check: func(s string) error {
		if n, err := strconv.Atoi(s); err != nil || n < 1 || n > 1000 {
			return errors.New("enter a number from 1 to 1000")
		}
		return nil
	}}})
	if ok {
		n, _ := strconv.Atoi(v[0])
		a.change(archive.DeleteID, "Delete", archive.DeleteParams{Keep: n})
	}
}

// areaBackup is the screen of one backup.
func (a *App) areaBackup(i archive.Info) {
	gone := false
	for !gone {
		var m menuItems
		m.add("What is in it", "", func() {
			if x, ok := query[archive.Manifest](a, archive.CheckID, archive.NameParams{ID: i.ID}); ok {
				a.UI.Show(areaDocument(x))
			}
		})
		for _, x := range archive.All() {
			if slices.Contains(i.Areas, x.ID) && x.Restorable() {
				m.add("Restore: "+x.Label, "compare first", func() { a.restoreArea(i, x) })
			}
		}
		m.add("Copy to a file", "on another disk, for keeping or moving", func() { a.exportBackup(i) })
		m.add("Delete", "", func() {
			o, ok := a.change(archive.DeleteID, "Delete", archive.DeleteParams{IDs: []string{i.ID}})
			gone = ok && o != nil && o.Error == ""
		})
		if !a.choose("Backup "+i.ID, areaLabels(i.Areas), m) {
			return
		}
	}
}

func checkPassphrase(s string) error {
	if len([]rune(s)) < 12 {
		return errors.New("enter at least 12 characters. Several words that do not belong together are good")
	}
	return nil
}

func (a *App) exportBackup(i archive.Info) {
	intro, options := "The copy is encrypted with a passphrase, in the format of the program age.", []string{"yes"}
	if !i.Secrets {
		intro, options = "DAST left out what it recognised as secret, but it cannot recognise everything. A passphrase is recommended.", []string{"yes", "no"}
	}
	v, ok := a.UI.Form("Copy to a file", intro, []ui.Field{
		{Label: "Directory", Help: "for example of a USB stick", Check: validation.AbsPath},
		{Label: "Encrypt it", Value: "yes", Options: options},
	})
	if !ok {
		return
	}
	p := archive.ExportParams{ID: i.ID, To: path.Join(v[0], "dast-"+safeName(i.Host)+"-"+i.ID+".tar.gz")}
	if v[1] == "yes" {
		p.To += ".age"
		for {
			w, ok := a.UI.Form("Copy to a file", "Without the passphrase nobody can open the copy.", []ui.Field{{Label: "Passphrase", Secret: true, Check: checkPassphrase}, {Label: "Repeat passphrase", Secret: true}})
			if !ok {
				return
			}
			if w[0] == w[1] {
				p.Passphrase = archive.Passphrase(w[0])
				break
			}
			a.message("Copy to a file", "The two passphrases are different.")
		}
	}
	a.change(archive.ExportID, "Copy", p)
}

// safeName keeps what is good in the name of a file.
func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, s)
	if s == "" {
		return "computer"
	}
	return s
}

func (a *App) importBackup() {
	v, ok := a.UI.Form("Add a backup from a file", "The file is checked and copied. Nothing is restored yet.", []ui.Field{{Label: "File", Check: validation.AbsPath}})
	if !ok {
		return
	}
	p := archive.ImportParams{Path: v[0]}
	if strings.HasSuffix(v[0], ".age") {
		w, ok := a.UI.Form("Add a backup from a file", "", []ui.Field{{Label: "Passphrase", Secret: true}})
		if !ok {
			return
		}
		p.Passphrase = archive.Passphrase(w[0])
	}
	a.change(archive.ImportID, "Add", p)
}

// restoreArea shows what is different, and restores one area.
func (a *App) restoreArea(i archive.Info, x archive.Area) {
	p := archive.RestoreParams{ID: i.ID, Area: x.ID}
	for {
		c, ok := query[archive.Comparison](a, archive.CompareID, p)
		if !ok {
			return
		}
		gone := 0
		for _, o := range c.Only {
			if o.What == "stays" {
				gone++
			}
		}
		var m menuItems
		m.add("Show the differences", fmt.Sprintf("%d different, %d the same, %d only here", len(c.Changes), c.Same, len(c.Only)), func() { a.UI.Show(comparison(x, c)) })
		if len(c.Changes) > 0 {
			m.add("Restore what is in the backup", "other files stay", func() { a.change(archive.RestoreID, "Restore", p) })
		}
		if gone > 0 {
			m.add("Restore and remove the rest", fmt.Sprintf("also removes %d files that are not in the backup", gone), func() {
				q := p
				q.Exact = true
				a.change(archive.RestoreID, "Restore", q)
			})
		}
		if !a.choose(x.Label, "The backup of "+i.Created.Local().Format("2006-01-02 15:04")+" beside this computer.", m) {
			return
		}
	}
}

func comparison(x archive.Area, c archive.Comparison) ui.Document {
	d := ui.Document{Title: x.Label + ": differences"}
	first := ui.Block{Notes: c.Notes}
	first.Add("The same", "%d", c.Same)
	first.Add("Different or missing", "%d", len(c.Changes))
	first.Add("Only on this computer", "%d", len(c.Only))
	d.Blocks = append(d.Blocks, first)
	for _, l := range c.Changes {
		b := ui.Block{Heading: l.Path, Notes: append([]string{l.What}, l.Lines...)}
		if len(l.Lines) > 0 {
			b.Notes[0] += " (- is removed by a restore, + is added)"
		}
		d.Blocks = append(d.Blocks, b)
	}
	if len(c.Only) > 0 {
		b := ui.Block{Heading: "Only on this computer"}
		for _, o := range c.Only {
			b.Notes = append(b.Notes, o.Path+": "+o.What)
		}
		d.Blocks = append(d.Blocks, b)
	}
	return d
}

func areaDocument(m archive.Manifest) ui.Document {
	var b ui.Block
	b.Add("Created", "%s", m.Created.Local().Format("2006-01-02 15:04:05 MST"))
	b.Add("Description", "%s", orDash(m.Reason))
	b.Add("Computer", "%s, %s", orUnknown(m.Host), orUnknown(m.System))
	b.Add("Version of DAST", "%s", orUnknown(m.DAST))
	b.Add("Secrets", "%s", map[bool]string{true: "included, unencrypted", false: "left out, as far as DAST recognised them"}[m.Secrets])
	b.Add("Size", "%d files, %s", len(m.Entries), ui.Bytes(uint64(m.Size())))
	b.Notes = []string{"every file was compared with its checksum just now"}
	d := ui.Document{Title: "Backup " + m.ID, Blocks: []ui.Block{b}}
	for _, p := range m.Parts {
		x := ui.Block{Heading: areaLabels([]string{p.Area})}
		for _, e := range m.Entries {
			if e.Area == p.Area {
				x.Add(strings.TrimPrefix(e.Path, "/"), "%s", savedText(e))
			}
		}
		for _, f := range p.Left {
			x.Notes = append(x.Notes, "left out because of secrets: "+f)
		}
		x.Notes = append(x.Notes, p.Notes...)
		if len(x.Facts) == 0 {
			x.Notes = append(x.Notes, "nothing was there to save")
		}
		d.Blocks = append(d.Blocks, x)
	}
	return d
}

func savedText(e archive.Entry) string {
	switch {
	case e.Kind == archive.Symlink:
		return "link to " + e.Target
	case e.Secret:
		return ui.Bytes(uint64(e.Size)) + ", secret"
	}
	return ui.Bytes(uint64(e.Size))
}

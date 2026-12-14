package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/patterns"
	"github.com/germanloera/dast/internal/ui"
)

func (a *App) patterns() {
	warned := false
	for {
		defs, err := patterns.Load(a.Host.FS)
		if err != nil && !warned {
			a.message("Please note", "Some pattern files are ignored:\n"+err.Error())
			warned = true
		}
		all, ok := load(a, "Reading", func(ctx context.Context) ([]patterns.Status, error) {
			return patterns.Resolve(ctx, a.apt(), defs...)
		})
		if !ok {
			return
		}
		var items []ui.Item
		for _, s := range all {
			state := "    "
			if s.Installed() {
				state = "[x] "
			} else if len(s.Missing()) > 0 {
				state = "[-] "
			}
			items = append(items, ui.Item{Label: state + s.Name, Detail: s.Description})
		}
		items = append(items, ui.Item{Label: "Create a pattern"}, ui.Item{Label: "Import a pattern", Detail: "from a file"})
		n, ok := a.UI.Menu("Software Patterns", "[x] installed   [-] not available from the configured repositories", items, "Back")
		switch {
		case !ok:
			return
		case n < len(all):
			a.onePattern(all, n)
		case n == len(all):
			a.editPattern(patterns.Definition{})
		default:
			a.importPattern()
		}
	}
}

func (a *App) onePattern(all []patterns.Status, i int) {
	s := all[i]
	items := []ui.Item{{Label: "Show details"}}
	act := []func(){func() { a.showPattern(s) }}
	add := func(label, detail string, f func()) {
		items = append(items, ui.Item{Label: label, Detail: detail})
		act = append(act, f)
	}
	if len(s.Missing()) == 0 {
		label := "Install"
		if s.Installed() {
			label = "Add optional packages"
		}
		add(label, "", func() { a.installPattern(s, label) })
	}
	if remove, keep := patterns.Removable(all, s.ID); len(remove) > 0 {
		add("Remove", fmt.Sprintf("%d packages, %d are used by other patterns", len(remove), len(keep)), func() { a.removePattern(s, remove, keep) })
	}
	add("Export", "to a file", func() { a.exportPattern(s.Definition) })
	if s.Custom {
		add("Edit", "", func() { a.editPattern(s.Definition) })
		add("Delete", "installed packages stay", func() { a.change(patterns.DeleteID, "Delete", patterns.DeleteParams{ID: s.ID}) })
	}
	if n, ok := a.UI.Menu(s.Name, s.Description, items, "Back"); ok {
		act[n]()
	}
}

func (a *App) showPattern(s patterns.Status) {
	var b, notes ui.Block
	b.Headers = []string{"Package", "Kind", "State"}
	for _, c := range s.Choices {
		name, kind, state := c.Package, "required", "available"
		if c.Optional {
			kind = "optional"
		}
		if c.Installed {
			state = "installed"
		}
		if name == "" {
			name, state = strings.Join(c.Entry.Any, " or "), "not available here"
		}
		b.Rows = append(b.Rows, []string{name, kind, state})
	}
	if len(s.Conflicts) > 0 {
		notes.Add("Conflicts with", "%s", strings.Join(s.Conflicts, ", "))
	}
	if r := s.Requirements; r.MemoryMiB > 0 {
		notes.Add("Memory", "%d MiB recommended", r.MemoryMiB)
	}
	if s.Requirements.Virtualization {
		notes.Add("Processor", "hardware virtualization recommended")
	}
	for _, w := range s.Warnings {
		notes.Add("!", "%s", w)
	}
	blocks := []ui.Block{b}
	if len(notes.Rows) > 0 {
		notes.Heading = "Notes"
		blocks = append(blocks, notes)
	}
	a.UI.Show(ui.Document{Title: s.Name, Blocks: blocks})
}

func (a *App) installPattern(s patterns.Status, label string) {
	p := patterns.Params{ID: s.ID}
	var items []ui.Item
	var names, missing []string
	for _, c := range s.Choices {
		switch {
		case !c.Optional || c.Installed:
		case c.Package == "":
			missing = append(missing, strings.Join(c.Entry.Any, " or "))
		default:
			items = append(items, ui.Item{Label: c.Package})
			names = append(names, c.Package)
		}
	}
	if len(items) > 0 {
		intro := "Choose what to install in addition to the required packages."
		if len(missing) > 0 {
			intro += " Not available here: " + strings.Join(missing, ", ") + "."
		}
		on, ok := a.UI.Checklist(s.Name+": optional packages", intro, items, make([]bool, len(items)))
		if !ok {
			return
		}
		for i, n := range names {
			if on[i] {
				p.Packages = append(p.Packages, n)
			}
		}
	}
	v, ok := a.UI.Form(label, "", []ui.Field{recommendsField})
	if !ok {
		return
	}
	p.Recommends = v[0] == "yes"
	a.change(patterns.InstallID, label, p)
}

func (a *App) removePattern(s patterns.Status, remove, keep []string) {
	items, on := make([]ui.Item, len(remove)), make([]bool, len(remove))
	for i, n := range remove {
		items[i], on[i] = ui.Item{Label: n}, true
	}
	intro := "Choose the packages to remove. The next screen shows everything that goes with them."
	if len(keep) > 0 {
		intro += " Used by other patterns: " + strings.Join(keep, ", ") + "."
	}
	on, ok := a.UI.Checklist("Remove "+s.Name, intro, items, on)
	if !ok {
		return
	}
	p := patterns.Params{ID: s.ID}
	for i, n := range remove {
		if on[i] {
			p.Packages = append(p.Packages, n)
		}
	}
	a.change(patterns.RemoveID, "Remove", p)
}

// Entries are written as words; "|" separates alternative names.
func entryText(es []patterns.Entry) string {
	var out []string
	for _, e := range es {
		out = append(out, strings.Join(e.Any, "|"))
	}
	return strings.Join(out, " ")
}

func parseEntries(s string) []patterns.Entry {
	var out []patterns.Entry
	for _, w := range strings.Fields(s) {
		out = append(out, patterns.Entry{Any: strings.Split(w, "|")})
	}
	return out
}

func (a *App) editPattern(d patterns.Definition) {
	var fields []ui.Field
	isNew := d.ID == ""
	if isNew {
		fields = append(fields, ui.Field{Label: "ID", Help: "small letters, digits and dashes", Check: required})
	}
	first := len(fields)
	fields = append(fields,
		ui.Field{Label: "Name", Value: d.Name, Check: required},
		ui.Field{Label: "Description", Value: d.Description},
		ui.Field{Label: "Required packages", Value: entryText(d.Required), Help: "separated by spaces; write a|b if the name differs between distributions", Check: required},
		ui.Field{Label: "Optional packages", Value: entryText(d.Optional)},
		ui.Field{Label: "Conflicting packages", Value: strings.Join(d.Conflicts, " ")})
	v, ok := a.UI.Form("Software pattern", "", fields)
	if !ok {
		return
	}
	if isNew {
		d.ID = v[0]
	}
	v = v[first:]
	d.Name, d.Description, d.Required, d.Optional, d.Conflicts = v[0], v[1], parseEntries(v[2]), parseEntries(v[3]), strings.Fields(v[4])
	if defs, _ := patterns.Load(a.Host.FS); isNew && slices.ContainsFunc(defs, func(o patterns.Definition) bool { return o.ID == d.ID }) {
		a.message("Not accepted", "A pattern with the ID "+d.ID+" exists already.")
		return
	}
	a.change(patterns.SaveID, "Save", d)
}

func (a *App) importPattern() {
	v, ok := a.UI.Form("Import a pattern", "The file is checked and shown. It can name packages but cannot run anything.", []ui.Field{{Label: "File", Check: required}})
	if !ok {
		return
	}
	d, err := readPattern(v[0])
	if err != nil {
		a.message("Not accepted", err.Error())
		return
	}
	var c ui.Block
	c.Add("ID", "%s", d.ID)
	c.Add("Description", "%s", orDash(d.Description))
	c.Add("Required", "%s", entryText(d.Required))
	c.Add("Optional", "%s", orDash(entryText(d.Optional)))
	c.Add("Conflicts", "%s", orDash(strings.Join(d.Conflicts, " ")))
	for _, w := range d.Warnings {
		c.Add("!", "%s", w)
	}
	a.UI.Show(ui.Document{Title: d.Name, Blocks: []ui.Block{c}})
	a.change(patterns.SaveID, "Import", d)
}

func readPattern(p string) (patterns.Definition, error) {
	b, err := readSome(p, patterns.MaxFile+1)
	if err != nil {
		return patterns.Definition{}, err
	}
	return patterns.Parse(b)
}

// readSome reads a file of the user up to a limit.
func readSome(p string, limit int64) ([]byte, error) {
	h, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	return io.ReadAll(io.LimitReader(h, limit))
}

func (a *App) exportPattern(d patterns.Definition) {
	v, ok := a.UI.Form("Export "+d.Name, "", []ui.Field{{Label: "File", Value: d.ID + "-pattern.json", Check: required}})
	if !ok {
		return
	}
	if a.DryRun {
		a.message("Dry run", "The pattern would be written to "+v[0]+".")
		return
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err == nil {
		err = writeNew(v[0], append(b, '\n'))
	}
	if err != nil {
		a.message("Not exported", err.Error())
		return
	}
	a.message("Exported", "The pattern was written to "+v[0]+".")
}

// writeNew creates a file with the rights of the user and never replaces one.
func writeNew(p string, b []byte) error { return writeNewMode(p, b, 0o644) }

func writeNewMode(p string, b []byte, mode os.FileMode) error {
	h, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return errors.New("the file exists already; choose another name")
	}
	if err != nil {
		return err
	}
	_, err = h.Write(b)
	return errors.Join(err, h.Close())
}

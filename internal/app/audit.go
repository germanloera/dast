package app

import (
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/germanloera/dast/internal/audit"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

// securityAudit shows what is wrong, the worst first.
func (a *App) securityAudit() {
	for {
		r, ok := query[audit.Report](a, audit.ViewID, struct{}{})
		if !ok {
			return
		}
		again := false
		for !again {
			var m menuItems
			m.add("Look again", "", func() { again = true })
			m.add("What was checked", auditUnchecked(r), func() { a.UI.Show(ui.Document{Title: "What was checked", Blocks: []ui.Block{auditAreas(r)}}) })
			m.add("Save the report", "", func() { a.saveAudit(r) })
			for _, f := range r.Findings {
				m.add(strings.ToUpper(f.Class.String())+"  "+f.Area, f.What, func() { again = a.finding(f) })
			}
			if !a.choose("Security Audit", auditSummary(r)+" Choose a line to see why it matters and what to do. Nothing is changed by itself.", m) {
				return
			}
		}
	}
}

// finding explains a result. It returns true if its screen was opened.
func (a *App) finding(f audit.Finding) (went bool) {
	var run func(*App)
	for _, m := range append(append([]Module(nil), Modules...), Security...) {
		if m.Label == f.Screen {
			run = m.Run
		}
	}
	var s []string
	for _, t := range []string{f.What, f.Why, f.How} {
		if t != "" {
			s = append(s, capital(t)+".")
		}
	}
	if run == nil {
		a.message(f.Area+" ("+f.Class.String()+")", s...)
		return false
	}
	var m menuItems
	m.add("Open "+f.Screen, "", func() { run(a); went = true })
	a.choose(f.Area+" ("+f.Class.String()+")", strings.Join(s, " "), m)
	return went
}

func auditSummary(r audit.Report) string {
	var s []string
	for _, c := range []audit.Class{audit.Critical, audit.High, audit.Warning, audit.Information} {
		if n := r.Count(c); n > 0 {
			s = append(s, fmt.Sprintf("%d %s", n, c))
		}
	}
	out := "Nothing was found."
	if len(s) > 0 {
		out = "Found: " + strings.Join(s, ", ") + "."
	}
	if t := auditUnchecked(r); t != "" {
		out += " " + capital(t) + "."
	}
	return out
}

func auditUnchecked(r audit.Report) string {
	var l []string
	for _, x := range r.Areas {
		if x.State == audit.Unchecked || x.State == audit.Partly {
			l = append(l, x.Name)
		}
	}
	if len(l) == 0 {
		return ""
	}
	return fmt.Sprintf("not or only partly checked: %s", strings.Join(l, ", "))
}

func auditAreas(r audit.Report) ui.Block {
	b := ui.Block{Heading: "What was checked"}
	for _, x := range r.Areas {
		s := x.State
		if len(x.Notes) > 0 {
			s += ": " + strings.Join(x.Notes, "; ")
		}
		b.Add(x.Name, "%s", s)
	}
	return b
}

func auditDocument(r audit.Report) ui.Document {
	d := ui.Document{Title: "Security audit of " + orUnknown(r.Host)}
	var head ui.Block
	head.Add("Time", "%s", r.Time.Local().Format("2006-01-02 15:04"))
	head.Add("Result", "%s", auditSummary(r))
	if !r.Root {
		head.Notes = append(head.Notes, "without the rights of root a lot cannot be checked. Use: sudo dast --audit")
	}
	d.Blocks = append(d.Blocks, head)
	for _, c := range []audit.Class{audit.Critical, audit.High, audit.Warning, audit.Information} {
		b := ui.Block{Heading: capital(c.String())}
		for _, f := range r.Findings {
			if f.Class != c {
				continue
			}
			s := capital(f.What) + "."
			if f.Why != "" {
				s += " " + capital(f.Why) + "."
			}
			if f.How != "" {
				s += " What to do: " + f.How + "."
			}
			b.Add(f.Area, "%s", s)
		}
		if len(b.Facts) > 0 {
			d.Blocks = append(d.Blocks, b)
		}
	}
	d.Blocks = append(d.Blocks, auditAreas(r))
	return d
}

// WriteAudit prints a report as text.
func WriteAudit(w io.Writer, r audit.Report) { auditDocument(r).Plain(w) }

func (a *App) saveAudit(r audit.Report) {
	dir := a.Home
	if dir == "" {
		dir = "/root"
	}
	v, ok := a.UI.Form("Save the report", "It names weak points of this computer, so only you can read the file.", []ui.Field{
		{Label: "File", Value: path.Join(dir, "dast-audit-"+r.Time.Local().Format("20060102-1504")+".txt"), Check: validation.AbsPath}})
	if !ok {
		return
	}
	var b strings.Builder
	WriteAudit(&b, r)
	if a.DryRun {
		a.message("Dry run", "The report would be saved as "+v[0]+".")
		return
	}
	if err := writeNewMode(a.Host.FS.Host(v[0]), []byte(b.String()), 0o600); err != nil {
		a.message("The report was not saved", err.Error())
		return
	}
	a.message("Saved", v[0])
}

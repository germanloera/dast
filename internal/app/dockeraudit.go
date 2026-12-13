package app

import (
	"fmt"
	"time"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/ui"
)

func auditState(v docker.View) string {
	n := 0
	l := docker.Audit(v, time.Now())
	for _, f := range l {
		if f.Severity == docker.Grave {
			n++
		}
	}
	if n > 0 {
		return fmt.Sprintf("%d findings, %d of them serious", len(l), n)
	}
	return fmt.Sprintf("%d findings", len(l))
}

func (a *App) audit() {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		l := docker.Audit(v, time.Now())
		var m menuItems
		for _, f := range l {
			m.add(f.Severity.String()+"  "+f.Object, f.What, func() {
				var b ui.Block
				b.Add("What", "%s", capital(f.What)+".")
				b.Add("Why it matters", "%s", f.Why+".")
				b.Add("What to do", "%s", f.How+".")
				a.UI.Show(ui.Document{Title: capital(f.Object), Blocks: []ui.Block{b}})
				if f.ID != "" {
					a.container(f.ID)
				}
			})
		}
		intro := "The worst comes first. Choose a line to see why it matters and what to do."
		if len(l) == 0 {
			intro = "Nothing was found."
		}
		if v.Engine == nil {
			intro += " Docker does not run, so containers and images were not checked."
		}
		if !a.choose("Security check", intro, m) {
			return
		}
	}
}

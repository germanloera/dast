package app

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/ui"
)

func (a *App) manager() services.Manager { return services.New(a.Host.Run, a.Host.FS) }

// rank sorts services that need attention first.
func rank(s services.Service) int {
	switch {
	case s.Active == "failed":
		return 0
	case s.Running():
		return 1
	case s.Enabled():
		return 2
	}
	return 3
}

func (a *App) services() {
	for {
		all, ok := load(a, "Reading", a.manager().List)
		if !ok {
			return
		}
		slices.SortStableFunc(all, func(x, y services.Service) int { return rank(x) - rank(y) })
		failed, running := 0, 0
		items := make([]ui.Item, len(all))
		for i, s := range all {
			state := s.Active
			if s.Active == "failed" {
				state = "FAILED"
				failed++
			} else if s.Running() {
				state = s.Sub
				if state == "" {
					state = "running"
				}
				running++
			}
			items[i] = ui.Item{Label: s.Name, Detail: fmt.Sprintf("%-9s %-9s %s", state, s.Startup, s.Description)}
		}
		n, ok := a.UI.Menu("Services", fmt.Sprintf("%d failed, %d active, %d in all.", failed, running, len(all)), items, "Back")
		if !ok {
			return
		}
		a.oneService(all[n].Name)
	}
}

func (a *App) oneService(name string) {
	for {
		l, ok := load(a, "Reading", func(ctx context.Context) ([]services.Service, error) { return a.manager().Get(ctx, name) })
		if !ok {
			return
		}
		s := l[0]
		items := []ui.Item{{Label: "Details"}, {Label: "Recent log"}}
		act := []func(){func() { a.serviceDetails(s) }, func() { a.serviceLog(name) }}
		add := func(label, detail, action string, now bool) {
			items = append(items, ui.Item{Label: label, Detail: detail})
			act = append(act, func() {
				a.change(services.ChangeID, label, services.Params{Name: name, Action: action, Now: now})
			})
		}
		if s.Running() {
			add("Stop", "until it is started again", services.Stop, false)
		} else {
			add("Start", "", services.Start, false)
		}
		add("Restart", "", services.Restart, false)
		switch {
		case s.Enabled():
			add("Disable", "do not start it with the system", services.Disable, false)
			add("Disable and stop", "", services.Disable, true)
		case s.Startup == "disabled" || s.Startup == "indirect":
			add("Enable", "start it with the system", services.Enable, false)
			add("Enable and start", "", services.Enable, true)
		}
		n, ok := a.UI.Menu(name, fmt.Sprintf("%s. Now %s, at system start: %s.", strings.TrimSuffix(s.Description, "."), s.Active, orDash(s.Startup)), items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

func (a *App) serviceDetails(s services.Service) {
	var b, d ui.Block
	b.Add("Description", "%s", orDash(s.Description))
	b.Add("State", "%s %s", s.Active, s.Sub)
	if s.Result != "" && s.Result != "success" {
		b.Add("Last result", "%s", s.Result)
	}
	b.Add("At system start", "%s", orDash(s.Startup))
	if s.Running() {
		b.Add("Active since", "%s", orDash(s.Since))
		if s.PID != "" && s.PID != "0" {
			b.Add("Process", "%s", s.PID)
		}
		if n, err := strconv.ParseUint(s.Memory, 10, 63); err == nil && n > 0 {
			b.Add("Memory", "%s", ui.Bytes(n))
		}
	}
	b.Add("Defined in", "%s", orDash(s.File))
	d.Heading = "Dependencies"
	d.Add("Needs", "%s", orDash(strings.Join(s.Requires, ", ")))
	d.Add("Needed by", "%s", orDash(strings.Join(s.Dependents, ", ")))
	d.Add("Started by", "%s", orDash(strings.Join(s.TriggeredBy, ", ")))
	a.UI.Show(ui.Document{Title: s.Name, Blocks: []ui.Block{b, d}})
}

func (a *App) serviceLog(name string) {
	type result struct {
		lines   []string
		partial bool
	}
	r, ok := load(a, "Reading", func(ctx context.Context) (r result, err error) {
		r.lines, r.partial, err = a.manager().Log(ctx, name)
		return
	})
	if !ok {
		return
	}
	if r.partial && !a.Root {
		// Without this group membership the journal hides system messages.
		if r.lines, ok = query[[]string](a, services.LogID, services.LogParams{Name: name}); !ok {
			return
		}
	}
	var b ui.Block
	for _, l := range r.lines {
		b.Add("", "%s", l)
	}
	if len(r.lines) == 0 {
		b.Add("", "There are no messages.")
	}
	a.UI.Show(ui.Document{Title: "Log of " + name, Blocks: []ui.Block{b}})
}

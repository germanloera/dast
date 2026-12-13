package app

import (
	"fmt"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/ui"
)

func (a *App) firewall() {
	for {
		v, ok := query[firewall.View](a, firewall.ViewID, struct{}{})
		if !ok {
			return
		}
		var items []ui.Item
		var act []func()
		add := func(label, detail string, f func()) {
			items, act = append(items, ui.Item{Label: label, Detail: detail}), append(act, f)
		}
		add("Ports and who can reach them", "what listens on this computer", func() { a.reachable(v) })
		if v.Tool != "" {
			add("Rules", fmt.Sprint(len(v.Rules)), func() { a.rules(v) })
			add("Open a port", "", func() { a.openPort(v) })
			add("Block an address", "for all ports", func() { a.denyFrom(v) })
			add("Allow an address", "for all ports", func() { a.allowFrom(v) })
			if v.Active {
				add("Refused connections", "", func() { a.refused(v) })
				add("Switch off", v.Tool, func() { a.change(firewall.PowerID, "Switch off", firewall.Power{Tool: v.Tool}) })
			} else {
				for _, t := range v.Installed {
					add("Switch on", t, func() { a.change(firewall.PowerID, "Switch on", firewall.Power{Tool: t, On: true}) })
				}
			}
		} else if len(v.Foreign) == 0 {
			add("Install UFW", "a simple firewall; it is not switched on by that", func() {
				a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: []string{"ufw"}})
			})
		}
		if len(v.Foreign) > 0 {
			add("Rules written by hand", fmt.Sprint(len(v.Foreign)), func() {
				b := ui.Block{Notes: []string{"DAST shows these rules, but does not change them."}}
				for _, l := range v.Foreign {
					b.Add("-", "%s", l)
				}
				a.UI.Show(ui.Document{Title: "Rules written by hand", Blocks: []ui.Block{b}})
			})
		}
		n, ok := a.UI.Menu("Firewall", firewallState(v), items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

func firewallState(v firewall.View) string {
	s := "No firewall is installed. Every service that listens can be reached."
	switch {
	case v.Active && v.Incoming == firewall.Allow:
		s = v.Tool + " is active, but it lets in everything that no rule forbids."
	case v.Active:
		s = v.Tool + " is active. What no rule allows is refused."
	case v.Tool != "":
		s = v.Tool + " is installed, but switched off."
	}
	if len(v.Foreign) > 0 {
		s += " There are rules written by hand."
		if v.Tool == "" {
			s = "The firewall consists of rules written by hand."
		}
	}
	if len(v.Beside) > 0 {
		s += " Others with rules of their own: " + strings.Join(v.Beside, ", ") + "."
	}
	if v.Docker {
		s += " Ports published by Docker are not affected by these rules."
	}
	return strings.Join(append([]string{s}, v.Notes...), " ")
}

// reachable compares what listens with the rules.
func (a *App) reachable(v firewall.View) {
	a.detect() // services come and go
	b := ui.Block{Headers: []string{"Port", "Program", "Can be reached by"}}
	seen := map[string]bool{}
	for _, p := range a.report.Ports {
		proto := strings.TrimSuffix(strings.ToLower(p.Protocol), "6")
		id := fmt.Sprintf("%d/%s", p.Port, proto)
		if local(a.report.Ports, p) || seen[id] {
			continue
		}
		seen[id] = true
		who := v.Public(int(p.Port), proto)
		if len(v.Foreign) > 0 {
			who += " (apart from the rules written by hand)"
		}
		b.Rows = append(b.Rows, []string{id, orDash(p.Process), who})
	}
	b.Notes = []string{"programs that listen only for this computer itself are left out"}
	if !a.Root {
		b.Notes = append(b.Notes, "the names of other users' programs are visible only to root")
	}
	if v.Docker {
		b.Notes = append(b.Notes, "ports of containers can be reached whatever the rules say")
	}
	a.UI.Show(ui.Document{Title: "Ports and who can reach them", Blocks: []ui.Block{b}})
}

// local tells whether a port is offered only to this computer itself.
func local(all []detection.Port, p detection.Port) bool {
	return !slices.ContainsFunc(all, func(x detection.Port) bool { return x.Port == p.Port && x.Protocol == p.Protocol && !x.Local() })
}

var ruleWords = map[string]string{firewall.Allow: "allowed", firewall.Deny: "blocked", firewall.Limit: "allowed, attempts limited"}

func (a *App) rules(v firewall.View) {
	if len(v.Rules) == 0 {
		a.message("Rules", "There are no rules.")
		return
	}
	items := make([]ui.Item, len(v.Rules))
	for i, r := range v.Rules {
		d := ruleWords[r.Action]
		if len(v.Zones) > 1 {
			d += ", zone " + r.Zone
		}
		if r.Comment != "" {
			d += " (" + r.Comment + ")"
		}
		if s := r.Fixed(); s != "" {
			d += " - " + s
		}
		items[i] = ui.Item{Label: r.String(), Detail: strings.TrimPrefix(d, " - ")}
	}
	n, ok := a.UI.Menu("Rules", "Choose a rule to remove it.", items, "Back")
	if !ok {
		return
	}
	r := v.Rules[n]
	if s := r.Fixed(); s != "" {
		a.message("Not possible", "DAST shows this rule but cannot change it: "+s+". Change it with the tools of "+v.Tool+".")
		return
	}
	a.change(firewall.ChangeID, "Remove", firewall.Params{Edits: []firewall.Edit{{Rule: r, Remove: true}}})
}

// zone asks where a rule belongs, if there is a choice.
func (v zoned) field() []ui.Field {
	if len(v.Zones) < 2 {
		return nil
	}
	return []ui.Field{{Label: "Zone", Value: v.Zones[0], Options: v.Zones, Help: "the first one is for links without a zone of their own"}}
}

type zoned struct{ firewall.View }

func (v zoned) of(values []string, n int) string {
	if n < len(values) {
		return values[n]
	}
	if len(v.Zones) > 0 {
		return v.Zones[0]
	}
	return ""
}

func (a *App) openPort(v firewall.View) {
	fields := []ui.Field{
		{Label: "Port", Help: "a number, or a range such as 8000-8010", Check: func(s string) error { return firewall.ValidPort(strings.ReplaceAll(s, "-", ":")) }},
		{Label: "Protocol", Value: "TCP", Options: []string{"TCP", "UDP"}},
		{Label: "From", Help: "an address or a network; empty for everybody", Check: optional(firewall.ValidFrom)},
	}
	f, ok := a.UI.Form("Open a port", "", append(fields, zoned{v}.field()...))
	if !ok {
		return
	}
	a.edit(v, "Open", firewall.Rule{Action: firewall.Allow, Ports: []string{strings.ReplaceAll(f[0], "-", ":")}, Proto: strings.ToLower(f[1]), From: f[2], Zone: zoned{v}.of(f, 3)})
}

func (a *App) address(v firewall.View, title, action string) {
	fields := []ui.Field{{Label: "Address", Help: "such as 192.0.2.7 or 192.0.2.0/24", Check: func(s string) error { return firewall.ValidFrom(s) }}}
	f, ok := a.UI.Form(title, "", append(fields, zoned{v}.field()...))
	if ok {
		a.edit(v, title, firewall.Rule{Action: action, From: f[0], Zone: zoned{v}.of(f, 1)})
	}
}

func (a *App) denyFrom(v firewall.View)  { a.address(v, "Block an address", firewall.Deny) }
func (a *App) allowFrom(v firewall.View) { a.address(v, "Allow an address", firewall.Allow) }

func (a *App) edit(v firewall.View, action string, r firewall.Rule) {
	if v.Tool == firewall.UFW {
		r.Zone = ""
	}
	a.change(firewall.ChangeID, action, firewall.Params{Edits: []firewall.Edit{{Rule: r}}})
}

func (a *App) refused(v firewall.View) {
	if !v.Logs {
		a.message("Refused connections", v.Tool+" does not write down refused connections at the moment.")
		return
	}
	l, ok := query[[]firewall.Refused](a, firewall.LogID, struct{}{})
	if !ok {
		return
	}
	if len(l) == 0 {
		a.message("Refused connections", "None since the computer started.")
		return
	}
	b := ui.Block{Headers: []string{"Last", "From", "Port", "In a row"}, Notes: []string{"the firewall notes only some of them when there are many"}}
	for _, r := range l {
		b.Rows = append(b.Rows, []string{r.Time, r.From, orDash(strings.Trim(r.Port+"/"+r.Proto, "/")), fmt.Sprint(r.Count)})
	}
	a.UI.Show(ui.Document{Title: "Refused connections", Blocks: []ui.Block{b}})
}

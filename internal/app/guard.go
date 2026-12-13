package app

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/ui"
)

const shownEvents = 500

func (a *App) guard() {
	for {
		v, ok := query[guard.View](a, guard.ViewID, guard.ViewParams{Events: shownEvents})
		if !ok {
			return
		}
		state := "Protection is not installed."
		switch {
		case v.Status != nil && v.Status.Active:
			state = fmt.Sprintf("Protection is active on port %s. It reads the %s.", joinInts(v.Status.Ports), v.Status.Source)
			if v.Status.Problem != "" {
				state += " Problem: " + v.Status.Problem + "."
			}
		case v.Status != nil:
			state = "Protection does NOT work: " + orUnknown(v.Status.Problem) + "."
		case v.Installed:
			state = "Protection is NOT active: " + orUnknown(v.Problem) + "."
		}
		if v.Fail2ban {
			state += " Fail2ban is running too."
		}
		var items []ui.Item
		var act []func()
		add := func(label, detail string, f func()) {
			items, act = append(items, ui.Item{Label: label, Detail: detail}), append(act, f)
		}
		p := v.Policy
		rules := fmt.Sprintf("%d failed logins in %s, then blocked for %s", p.MaxFailures, guard.Minutes(p.Window), guard.Minutes(p.Ban))
		if !v.Installed {
			add("Switch on", "blocks an address after "+rules, func() { a.enableGuard(v) })
		} else {
			add("Status", "what works at the moment", func() { a.UI.Show(guardDocument(v)) })
			if v.Status == nil || !v.Status.Active {
				add("Repair and start", "", func() { a.setGuard(v, v.Policy, "Repair") })
			} else {
				if v.Outdated {
					add("Update the service", "it is another version of DAST", func() { a.setGuard(v, v.Policy, "Update") })
				}
				add("Blocked addresses", strconv.Itoa(len(v.Bans)), a.bans)
				add("Block an address", "by hand", a.blockAddress)
			}
			add("Rules", rules, func() { a.guardRules(v) })
			add("Never blocked", orDash(strings.Join(p.Allow, ", ")), func() { a.guardAllow(v) })
			add("History", fmt.Sprintf("the last %d entries", len(v.Events)), func() { a.UI.Show(eventDocument(v.Events)) })
			add("Export the history", "JSON or CSV", a.exportEvents)
			add("Remove the protection", "with its service, rules and history", func() { a.change(guard.RemoveID, "Remove", struct{}{}) })
		}
		n, ok := a.UI.Menu("Brute Force Protection", state, items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

func joinInts(l []int) string {
	var s []string
	for _, n := range l {
		s = append(s, strconv.Itoa(n))
	}
	return strings.Join(s, ", ")
}

// enableGuard prepares everything that the service needs and starts it.
func (a *App) enableGuard(v guard.View) {
	if v.NoSSH {
		a.message("Not needed", "The SSH server is not installed, so there is nothing to protect.")
		return
	}
	if v.NoNft {
		a.message("nftables is needed", "Addresses are blocked with nftables, which is not installed. DAST can install it now; this does not switch on any firewall rules.")
		if _, ok := a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: []string{"nftables"}}); !ok {
			return
		}
	}
	p, ok := a.askAllow(v, v.Policy)
	if ok {
		a.setGuard(v, p, "Switch on")
	}
}

func (a *App) setGuard(v guard.View, p guard.Policy, action string) {
	beside := false
	if v.Fail2ban {
		var b ui.Block
		b.Add("Found", "Fail2ban is running and may already protect SSH.")
		b.Add("Effect", "An address can then be blocked by both and must be unblocked in both.")
		b.Add("Advice", "Use only one of them.")
		if _, ok := a.UI.Confirm(ui.Document{Title: "Two protections at once?", Blocks: []ui.Block{b}}, "Use both", ""); !ok {
			return
		}
		beside = true
	}
	a.change(guard.SetID, action, guard.SetParams{Policy: p, Beside: beside})
}

// askAllow offers the networks and addresses that the user probably wants to
// keep free. None is chosen beforehand.
func (a *App) askAllow(v guard.View, p guard.Policy) (guard.Policy, bool) {
	var items []ui.Item
	var names []string
	var on []bool
	add := func(n, d string, checked bool) {
		if !slices.Contains(names, n) {
			items, names, on = append(items, ui.Item{Label: n, Detail: d}), append(names, n), append(on, checked)
		}
	}
	for _, n := range p.Allow {
		add(n, "exception now", true)
	}
	var admins []string
	for n := range v.Admins {
		admins = append(admins, n)
	}
	slices.Sort(admins)
	for _, n := range admins {
		add(n, v.Admins[n]+" is logged in from there", false)
	}
	for _, n := range v.Networks {
		add(n, "private network of this computer; nobody in it would ever be blocked", false)
	}
	if len(items) > 0 {
		var ok bool
		on, ok = a.UI.Checklist("Never blocked", "Addresses from which an administrator is logged in are never blocked while they are. Choose what is never blocked at all.", items, on)
		if !ok {
			return p, false
		}
	}
	p.Allow = nil
	for i, n := range names {
		if on[i] {
			p.Allow = append(p.Allow, n)
		}
	}
	return p, true
}

func (a *App) guardAllow(v guard.View) {
	n, ok := a.UI.Menu("Never blocked", "Now: "+orDash(strings.Join(v.Policy.Allow, ", ")), []ui.Item{{Label: "Add an address or network"}, {Label: "Choose from a list", Detail: "also to remove exceptions"}}, "Back")
	if !ok {
		return
	}
	p := v.Policy
	if n == 0 {
		f, ok := a.UI.Form("Never blocked", "Anybody there can guess passwords without a limit.", []ui.Field{{Label: "Address or network", Help: "for example 192.168.1.5 or 192.168.1.0/24",
			Check: func(s string) error { _, err := guard.ParseNetwork(s); return err }}})
		if !ok {
			return
		}
		p.Allow = append(slices.Clone(p.Allow), f[0])
	} else if p, ok = a.askAllow(v, p); !ok {
		return
	}
	a.setGuard(v, p, "Change")
}

func number(s string) error {
	if n, err := strconv.Atoi(s); err != nil || n < 1 {
		return errors.New("enter a number from 1")
	}
	return nil
}

func (a *App) guardRules(v guard.View) {
	p := v.Policy
	field := func(label string, n int, help string) ui.Field {
		return ui.Field{Label: label, Value: strconv.Itoa(n), Help: help, Check: number}
	}
	longer := "no"
	if p.Progressive {
		longer = "yes"
	}
	f, ok := a.UI.Form("Rules", "All times are in minutes. Addresses that are blocked now keep their time.", []ui.Field{
		field("Failed attempts", p.MaxFailures, "this many block an address"),
		field("Time window", p.Window, "in which they are counted"),
		field("Blocked for", p.Ban, "the first time"),
		{Label: "Double each time", Value: longer, Options: []string{"yes", "no"}},
		field("At most", p.MaxBan, "longest time when doubling"),
		field("Starts anew after", p.Forget, "quiet time after which an address counts as new"),
	})
	if !ok {
		return
	}
	for i, to := range map[int]*int{0: &p.MaxFailures, 1: &p.Window, 2: &p.Ban, 4: &p.MaxBan, 5: &p.Forget} {
		*to, _ = strconv.Atoi(f[i]) // checked by the form
	}
	p.Progressive = f[3] == "yes"
	a.setGuard(v, p, "Change")
}

func timeLeft(b guard.Ban, now time.Time) string {
	if b.Until.IsZero() {
		return "until unblocked"
	}
	return b.Left(now).Round(time.Second).String() + " left"
}

func bannedName(b guard.Ban) string {
	if b.Net.IsSingleIP() {
		return b.Net.Addr().String()
	}
	return b.Net.String()
}

func (a *App) bans() {
	for {
		v, ok := query[guard.View](a, guard.ViewID, guard.ViewParams{})
		if !ok {
			return
		}
		if len(v.Bans) == 0 {
			a.message("Blocked addresses", "No address is blocked.")
			return
		}
		now := time.Now()
		items := make([]ui.Item, len(v.Bans))
		for i, b := range v.Bans {
			items[i] = ui.Item{Label: bannedName(b), Detail: timeLeft(b, now) + "  " + b.Reason}
		}
		n, ok := a.UI.Menu("Blocked addresses", "Choose one to see more or to unblock it.", items, "Back")
		if !ok {
			return
		}
		a.oneBan(v.Bans[n])
	}
}

func (a *App) oneBan(b guard.Ban) {
	n, ok := a.UI.Menu(bannedName(b), b.Reason+", "+timeLeft(b, time.Now()), []ui.Item{{Label: "Details"}, {Label: "Unblock"}}, "Back")
	if !ok {
		return
	}
	if n == 1 {
		a.change(guard.FreeID, "Unblock", guard.BlockParams{Addr: b.Net.Addr().String()})
		return
	}
	how := "automatic"
	if b.Manual {
		how = "by hand"
	}
	var d ui.Block
	d.Add("Address", "%s", bannedName(b))
	d.Add("Blocked", "%s, %s", b.Since.Local().Format("2006-01-02 15:04:05"), how)
	d.Add("Reason", "%s", b.Reason)
	d.Add("Ends", "%s", timeLeft(b, time.Now()))
	if !b.Manual {
		d.Add("Service", "%s", b.Service)
		d.Add("Last name tried", "%s", orDash(b.User))
		d.Add("Times blocked lately", "%d", b.Count)
	}
	if w := guard.Local(b.Net.Addr()); w != "" {
		d.Add("Place", "%s", w)
	}
	a.UI.Show(ui.Document{Title: "Blocked address", Blocks: []ui.Block{d}})
}

func (a *App) blockAddress() {
	times := []string{"1 hour", "1 day", "7 days", "30 days", "without end"}
	length := []int{60, 24 * 60, 7 * 24 * 60, 30 * 24 * 60, 0}
	f, ok := a.UI.Form("Block an address", "It can no longer reach the SSH server. Open connections from there stop working as well.", []ui.Field{
		{Label: "Address", Check: func(s string) error {
			if n, err := guard.ParseNetwork(s); err != nil || !n.IsSingleIP() {
				return errors.New("enter one address, for example 203.0.113.7")
			}
			return nil
		}},
		{Label: "For", Value: times[0], Options: times},
		{Label: "Reason", Help: "may stay empty"},
	})
	if ok {
		a.change(guard.BlockID, "Block", guard.BlockParams{Addr: strings.TrimSpace(f[0]), Minutes: length[slices.Index(times, f[1])], Reason: f[2]})
	}
}

func guardDocument(v guard.View) ui.Document {
	var b ui.Block
	if s := v.Status; s == nil {
		b.Add("Service", "not active: %s", orUnknown(v.Problem))
	} else {
		state := "active, rules are loaded"
		if !s.Active {
			state = "NOT working"
		}
		b.Add("Service", "%s", state)
		b.Add("Problem", "%s", orDash(s.Problem))
		b.Add("Running since", "%s", s.Started.Local().Format("2006-01-02 15:04:05"))
		b.Add("Reads", "%s", s.Source)
		b.Add("Protected ports", "%s", joinInts(s.Ports))
		b.Add("Blocked now", "%d", s.Blocked)
		b.Add("Being counted", "%d addresses with failed logins", s.Watched)
		last := "none since the start of the service"
		if !s.LastBlock.IsZero() {
			last = s.LastBlock.Local().Format("2006-01-02 15:04:05")
		}
		b.Add("Last attack stopped", "%s", last)
		b.Add("Version", "%s", s.Version)
		if s.WeakLog {
			b.Notes = append(b.Notes, "this log also accepts messages from other programs: a local user could get an address blocked")
		}
	}
	b.Notes = append(b.Notes, "attacks from very many addresses at once are only slowed down; keys instead of passwords stop them",
		"others who share an address, for example behind one router, are blocked together")
	r := ui.Block{Heading: "Rules"}
	f := v.Policy.Facts()
	for i := 0; i < len(f); i += 2 {
		r.Add(f[i], "%s", f[i+1])
	}
	return ui.Document{Title: "Brute Force Protection", Blocks: []ui.Block{b, r}}
}

func eventDocument(l []guard.Event) ui.Document {
	b := ui.Block{Headers: []string{"Time", "Event", "Address", "User", "Count", "Details"}}
	for _, e := range l {
		n := "-"
		if e.Count > 0 {
			n = strconv.Itoa(e.Count)
		}
		b.Rows = append(b.Rows, []string{e.Time.Local().Format("2006-01-02 15:04:05"), e.Kind, orDash(e.Net), orDash(e.User), n, orDash(e.Text)})
	}
	b.Notes = []string{"newest first; the export contains everything that is still saved"}
	return ui.Document{Title: "History", Blocks: []ui.Block{b}}
}

func (a *App) exportEvents() {
	f, ok := a.UI.Form("Export the history", "The file contains addresses and user names.", []ui.Field{{Label: "Format", Value: "CSV", Options: []string{"CSV", "JSON"}},
		{Label: "File", Help: "empty for dast-guard with the date in the present directory"}})
	if !ok {
		return
	}
	name := strings.TrimSpace(f[1])
	if name == "" {
		name = "dast-guard-" + time.Now().Format("2006-01-02") + "." + strings.ToLower(f[0])
	}
	if a.DryRun {
		a.message("Dry run", "The history would be written to "+name+".")
		return
	}
	v, ok := query[guard.View](a, guard.ViewID, guard.ViewParams{Events: 20000})
	if !ok {
		return
	}
	out, err := encodeEvents(v.Events, f[0] == "CSV")
	if err == nil {
		err = writeNew(name, out)
	}
	if err != nil {
		a.message("Not exported", err.Error())
		return
	}
	a.message("Exported", fmt.Sprintf("%d entries were written to %s.", len(v.Events), name))
}

func encodeEvents(l []guard.Event, asCSV bool) ([]byte, error) {
	if !asCSV {
		b, err := json.MarshalIndent(l, "", "  ")
		return append(b, '\n'), err
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"time", "event", "address", "user", "service", "count", "until", "details"})
	for _, e := range l {
		until := ""
		if !e.Until.IsZero() {
			until = e.Until.Format(time.RFC3339)
		}
		r := []string{e.Time.Format(time.RFC3339), e.Kind, e.Net, e.User, e.Service, strconv.Itoa(e.Count), until, e.Text}
		for i, s := range r {
			// Attackers choose the names. Spreadsheets would run these as formulas.
			if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
				r[i] = "'" + s
			}
		}
		_ = w.Write(r)
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

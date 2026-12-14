package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/users"
	"github.com/germanloera/dast/internal/validation"
)

func (a *App) sshServer() {
	for {
		s, ok := query[sshd.Status](a, sshd.StatusID, struct{}{})
		if !ok {
			return
		}
		state := "not running"
		if s.Running {
			state = "running"
		} else if s.OnDemand {
			state = "starts when somebody connects"
		}
		intro := fmt.Sprintf("The SSH server is %s and listens on %s.", state, orDash(strings.Join(s.Addresses, ", ")))
		if s.Conflict != "" {
			intro += " Rules cannot be changed: " + s.Conflict + "."
		}
		var open []string
		for _, x := range s.Access {
			if x.Any() {
				open = append(open, x.User)
			}
		}
		items := []ui.Item{{Label: "Who can log in", Detail: orDash(strings.Join(open, ", "))}}
		act := []func(){func() { a.UI.Show(accessDocument(s)) }}
		for _, o := range sshd.Options {
			v, known := s.Values[o.Key]
			if !known {
				continue // not offered by this version of the server
			}
			d := sshValue(o.Key, v)
			if _, mine := s.Managed[o.Key]; mine {
				d += "  (set by DAST)"
			}
			items = append(items, ui.Item{Label: o.Label, Detail: d})
			act = append(act, func() { a.sshOption(o, v) })
		}
		if len(s.Managed) > 0 {
			items = append(items, ui.Item{Label: "Remove the rules set by DAST", Detail: "back to the other configuration files"})
			act = append(act, func() { a.change(sshd.ChangeID, "Remove", sshd.Params{Reset: true}) })
		}
		items = append(items, ui.Item{Label: "Ports", Detail: joinInts(s.Ports)})
		act = append(act, func() { a.sshPorts(s.Ports) })
		n, ok := a.UI.Menu("SSH Server", intro, items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

// sshPorts changes the port in two steps, so that the old one stays until the
// new one was used.
func (a *App) sshPorts(now []int) {
	var m menuItems
	m.add("Open another port", "the present one stays open", func() {
		v, ok := a.UI.Form("Open another port", "The firewall is opened for it in the same way as for the present port. Everything returns by itself if you do not confirm it.", []ui.Field{
			{Label: "Port", Value: "", Help: "from 1 to 65535. Another port keeps simple attacks away, but does not replace good passwords or keys", Check: func(s string) error {
				if err := validation.Port(s); err != nil {
					return err
				}
				if n, _ := strconv.Atoi(s); slices.Contains(now, n) {
					return errors.New("the server listens there already")
				}
				return nil
			}}})
		if ok {
			n, _ := strconv.Atoi(v[0])
			a.change(sshd.PortID, "Open", sshd.PortParams{Port: n})
		}
	})
	if len(now) > 1 {
		for _, n := range now {
			m.add(fmt.Sprintf("Close port %d", n), "only while you are logged in over another one", func() {
				a.change(sshd.PortID, "Close", sshd.PortParams{Port: n, Close: true})
			})
		}
	}
	a.choose("Ports of the SSH server", "To move to another port: open it, log in there in a second terminal, then close the old one.", m)
}

func sshValue(key, v string) string {
	switch {
	case (key == sshd.AllowUsers || key == sshd.AllowGroups) && v == "":
		return "everyone"
	case (key == sshd.AliveEvery || key == sshd.IdleTimeout) && v == "0":
		return "off"
	case key == sshd.IdleTimeout:
		return v + " minutes"
	case key == sshd.AliveEvery || key == sshd.LoginGrace:
		return v + " seconds"
	}
	return v
}

func (a *App) sshOption(o sshd.Option, now string) {
	f := ui.Field{Label: o.Label, Value: now, Help: o.Help, Options: o.Values, Check: o.Check}
	v, ok := a.UI.Form("SSH Server", "The change is checked first and returns by itself if you do not confirm it.", []ui.Field{f})
	if ok {
		a.change(sshd.ChangeID, "Change", sshd.Params{Set: map[string]string{o.Key: v[0]}})
	}
}

func accessDocument(s sshd.Status) ui.Document {
	yn := map[bool]string{true: "yes", false: "no"}
	b := ui.Block{Headers: []string{"User", "Administrator", "With password", "With key", "Last key login", "Reason"}}
	for _, x := range s.Access {
		last := "-"
		if !x.Proof.IsZero() {
			last = x.Proof.Local().Format("2006-01-02 15:04")
		}
		b.Rows = append(b.Rows, []string{x.User, yn[x.Admin], yn[x.Password], yn[x.Key], last, orDash(x.Why)})
	}
	b.Notes = []string{"the last key login covers 90 days and only keys that are still accepted",
		"rules for certain networks are not considered"}
	if s.Methods != "" {
		b.Notes = append(b.Notes, "every login must pass these steps: "+s.Methods)
	}
	return ui.Document{Title: "Who can log in through SSH", Blocks: []ui.Block{b}}
}

// answer ends a trial without another question.
func (a *App) answer(id string, t *operation.Trial) bool {
	b, _ := json.Marshal(operation.TrialParams{ID: t.ID})
	req := permissions.Request{Action: permissions.ActionPlan, Operation: id, Params: b}
	resp, err := a.call(req)
	if err == nil {
		req.Action, req.Confirm = permissions.ActionExecute, operation.Confirmation{Digest: resp.Plan.Digest()}
		resp, err = a.call(req)
	}
	a.stale = true
	switch {
	case err != nil:
		a.message("Not completed", err.Error())
	case resp.Outcome.Status != operation.Done:
		a.UI.Show(outcomeDocument(*resp.Outcome))
	case id == operation.TrialKeep:
		a.message("Kept", "The change stays in place.")
		return true
	default:
		a.message("Taken back", "The previous state was restored and checked.")
	}
	return false
}

// trial asks whether a change that could lock the user out may stay. It
// returns true if it was kept.
func (a *App) trial(t *operation.Trial) bool {
	if t.Once {
		a.onceWaiting(t)
		return true
	}
	seen := "not checked yet"
	title, ask := "Can you still log in?", "Open a second terminal and log in through SSH now. Keep this one open."
	first := ui.Item{Label: "Look for new logins", Detail: seen}
	if t.Operation == sshd.PortID {
		var p sshd.PortParams
		if json.Unmarshal(t.Params, &p) == nil && !p.Close {
			title, ask = "Does the new port work?", fmt.Sprintf("Open a second terminal on another computer and log in with: ssh -p %d. Keep this one open.", p.Port)
		} else {
			ask = fmt.Sprintf("Open a second terminal and log in through SSH over another port than %d. Keep this one open.", p.Port)
		}
	}
	onNetwork := !strings.HasPrefix(t.Operation, "sshd.")
	if onNetwork {
		first.Detail = ""
		title, ask = "Does everything still work?", "Check what you need. If you are connected over the network, open a second terminal and log in through SSH now. Keep this one open."
		first.Label = "Connection Test"
	}
	for {
		p, err := operation.PendingTrial(a.Host.FS)
		if err != nil {
			a.message("Not available", err.Error())
			return false
		}
		if p == nil || p.ID != t.ID {
			a.message("No longer waiting", "The change was already confirmed or taken back: "+t.Summary)
			return false
		}
		left := p.Left().Round(time.Second)
		n, ok := a.UI.Menu(title,
			fmt.Sprintf("%s. %s Without an answer the old state returns in %s.", t.Summary, ask, left),
			[]ui.Item{first, {Label: "Keep the change", Detail: "it works"}, {Label: "Take it back now"}}, "Decide later")
		if !ok {
			return false
		}
		switch n {
		case 0:
			if onNetwork {
				if o, ok := a.lookNetwork(); ok {
					a.diagnose(o)
				}
				continue
			}
			l, ok := query[[]sshd.LoginSeen](a, sshd.LoginsID, sshd.LoginsParams{Since: t.Started})
			if !ok {
				continue
			}
			if seen = "none since the change"; len(l) > 0 {
				x := l[max(0, slices.IndexFunc(l, func(x sshd.LoginSeen) bool { return x.Open > 0 }))]
				seen = fmt.Sprintf("%s from %s at %s", x.User, x.Addr, x.Time.Local().Format("15:04:05"))
				if x.Open > 0 {
					seen += fmt.Sprintf(" over port %d", x.Open)
				}
			}
			first.Detail = seen
		case 1:
			return a.answer(operation.TrialKeep, t)
		case 2:
			a.answer(operation.TrialUndo, t)
			return false
		}
	}
}

// waiting reminds administrators of a change that waits for an answer, for
// example after they had to log in again.
func (a *App) waiting() {
	t, err := operation.PendingTrial(a.Host.FS)
	if err != nil || t == nil || a.DryRun {
		return
	}
	if !a.Root {
		db, ok := load(a, "Reading", func(context.Context) (*users.DB, error) { return users.Load(a.Host.FS) })
		if !ok || !db.IsAdmin(a.User) {
			return
		}
	}
	a.trial(t)
}

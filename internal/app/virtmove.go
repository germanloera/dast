package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/remote"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/virt"
)

// moveMachine copies a machine that is switched off to another computer. The
// one here stays until the person deletes it.
func (a *App) moveMachine(x virt.Machine) {
	if x.Active() {
		a.message("The machine runs", "Shut the machine down first. DAST moves only machines that are switched off.")
		return
	}
	parcel, ok := query[virt.Parcel](a, virt.ParcelID, virt.IDParams{UUID: x.UUID})
	if !ok {
		return
	}
	s, saved, ok := a.pickServer()
	if !ok {
		return
	}
	c, ok := a.connect(&s, saved)
	if !ok {
		return
	}
	defer c.Close()
	place, ok := a.reach(c, s)
	if !ok {
		return
	}
	facts, ok := online(a, "Examining "+s.Host, func(ctx context.Context) (virt.Facts, error) { return place.Look(ctx, parcel) })
	if !ok {
		return
	}
	r, ok := a.route(parcel, facts, s.Host)
	if !ok {
		return
	}
	bad, notes := facts.Check(parcel, r)
	if len(bad) > 0 {
		a.message("The machine cannot move to "+s.Host, append(sentences(bad), "Nothing was sent.")...)
		return
	}
	var b, w ui.Block
	b.Add("Action", "Copy the machine %s to %s (%s) as %s", parcel.Name, facts.Host, s.Host, r.Name)
	for _, d := range parcel.Disks {
		b.Add("Disk "+d.Target, "%s, into %s", size(d.Size), r.Pool.Path)
	}
	b.Add("Here", "the machine stays, switched off. Delete it yourself when the other one works")
	w.Heading = "Warnings"
	w.Add("!", "never start both: they have the same identity and the same network addresses")
	for _, n := range notes {
		w.Add("!", "%s", n)
	}
	if _, ok := a.UI.Confirm(ui.Document{Title: "Please confirm", Blocks: []ui.Block{b, w}}, "Move", ""); !ok {
		return
	}
	var err error
	a.Log.Info("sending a machine", "category", logging.Operation, "machine", x.UUID, "server", s.Host)
	a.UI.Suspend(func() { err = a.carry(place, parcel, r) })
	if err != nil {
		a.Log.Error("sending a machine failed", "category", logging.Operation, "machine", x.UUID, "server", s.Host, "error", err)
		a.message("Not moved", err.Error(), "The machine here is unchanged.")
		return
	}
	a.Log.Info("machine sent", "category", logging.Operation, "machine", x.UUID, "server", s.Host)
	a.message("The machine is on "+facts.Host, "All checksums are right. It is switched off there, with the name "+r.Name+".",
		"Start it there and test it. After that delete the one here. Never start both.")
	if parcel.Autostart {
		a.message("Start with the computer", "The machine here still starts with this computer. DAST offers to end that, so that the two never run at once.")
		a.change(virt.ActionID, "Do not start with the computer", virt.ActionParams{UUID: x.UUID, Action: virt.Manual})
	}
}

func sentences(l []string) (out []string) {
	for _, s := range l {
		out = append(out, "- "+s)
	}
	return
}

// pickServer chooses one of the known servers or asks for another.
func (a *App) pickServer() (s remote.Server, saved, ok bool) {
	l, ok := load(a, "Reading", func(context.Context) ([]remote.Server, error) { return a.book().Load() })
	if !ok {
		return s, false, false
	}
	var items []ui.Item
	for _, x := range l {
		items = append(items, ui.Item{Label: x.Alias, Detail: x.String()})
	}
	items = append(items, ui.Item{Label: "Another server"})
	n, ok := a.UI.Menu("To which computer?", "Virtualization must be installed there. DAST uses SSH and checks the identity of the server.", items, "Back")
	if !ok {
		return s, false, false
	}
	if n < len(l) {
		return l[n], true, true
	}
	s, ok = a.askServer(remote.Server{Port: 22}, false)
	return s, false, ok
}

// reach gets the rights of root on the other computer.
func (a *App) reach(c *remote.Client, s remote.Server) (*virt.Place, bool) {
	password := ""
	for {
		needs := false
		p, ok := online(a, "Asking for the rights of root on "+s.Host, func(ctx context.Context) (*virt.Place, error) {
			p, err := virt.Reach(ctx, c, password)
			if needs = errors.Is(err, virt.ErrPassword); needs {
				err = nil
			}
			return p, err
		})
		if !ok {
			return nil, false
		}
		if !needs {
			return p, true
		}
		f, ok := a.UI.Form("sudo on "+s.Host, "The password goes only through the SSH connection to sudo there. It is not stored.", []ui.Field{{Label: "Password of " + s.User, Secret: true}})
		if !ok || f[0] == "" {
			return nil, false
		}
		password = f[0]
	}
}

// route asks where the machine goes on the other computer.
func (a *App) route(x virt.Parcel, f virt.Facts, host string) (r virt.Route, ok bool) {
	if len(f.Pools) == 0 {
		a.message("No storage pool", host+" has no storage pool that is a directory and is active. Make one there first, for example with DAST.")
		return r, false
	}
	var pools []string
	help := ""
	for _, p := range f.Pools {
		pools = append(pools, p.Name)
		help += p.Name + ": " + size(p.Available) + " free. "
	}
	fields := []ui.Field{{Label: "Name there", Value: x.Name, Check: virt.ValidName}, {Label: "Pool there", Value: pools[0], Options: pools, Help: help}}
	nets, _ := x.Wanted()
	if len(nets) > 0 && len(f.Networks) == 0 {
		a.message("No network", host+" has no virtual network, but the machine uses "+orNone(nets)+". Make one there first.")
		return r, false
	}
	for _, n := range nets {
		v := n
		help := ""
		if !slices.Contains(f.Networks, n) {
			v, help = f.Networks[0], "there is no network "+n+" there"
		}
		fields = append(fields, ui.Field{Label: "Instead of " + n, Value: v, Options: f.Networks, Help: help})
	}
	w, ok := a.UI.Form("Where to on "+host, fmt.Sprintf("%s, %s, libvirt %s.", orElse(f.Host, host), f.Arch, f.Version), fields)
	if !ok {
		return r, false
	}
	r = virt.Route{Name: w[0], Pool: f.Pools[slices.Index(pools, w[1])], Networks: map[string]string{}}
	for i, n := range nets {
		r.Networks[n] = w[2+i]
	}
	if !f.Machine {
		r.Board = virt.Board(x.Next.Model)
	}
	return r, true
}

// carry sends everything. The terminal is free, because sudo may ask for a
// password here and the helper tells how far it is.
func (a *App) carry(place *virt.Place, x virt.Parcel, r virt.Route) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(os.Stderr, "Ctrl-C ends the copy and removes what was sent.")
	c := *a.Client
	c.Suspend = func(f func()) { f() } // it is suspended already
	ask := func(id string, p any, out io.Writer, into any) error {
		b, err := json.Marshal(p)
		if err != nil {
			return err
		}
		req := permissions.Request{Action: permissions.ActionExecute, Operation: id, Params: b, Follow: out != nil, Output: out}
		resp, err := c.Call(ctx, req)
		if err != nil {
			return err
		}
		if resp.Outcome.Status != operation.Done {
			return errors.New(resp.Outcome.Error)
		}
		return json.Unmarshal(resp.Outcome.Data, into)
	}
	return place.Carry(ctx, x, r, func(p virt.SendParams, w io.Writer) (s virt.Sent, err error) {
		err = ask(virt.SendID, p, w, &s)
		return s, err
	}, func(s string) { fmt.Fprintln(os.Stderr, s) }, func() error {
		var now virt.Parcel
		if err := ask(virt.ParcelID, virt.IDParams{UUID: x.UUID}, nil, &now); err != nil {
			return err
		}
		return x.Ended(now)
	})
}

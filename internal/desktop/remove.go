package desktop

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// RemoveParams names one desktop or one login manager. Packages limits the
// removal to some of those Removable offers; empty means its default.
type RemoveParams struct {
	ID       string   `json:"id,omitempty"`
	Manager  string   `json:"manager,omitempty"`
	Packages []string `json:"packages,omitempty"`
	// Purge also deletes system-wide configuration.
	Purge bool `json:"purge,omitempty"`
	// NextManager and NextSession replace defaults that go away.
	NextManager string `json:"next_manager,omitempty"`
	NextSession string `json:"next_session,omitempty"`
	NextType    string `json:"next_type,omitempty"`
}

// Part is a package that can be removed.
type Part struct {
	Package string
	Kind    string
	// Marked is the suggestion: false for packages that were there before.
	Marked bool
	Why    string
}

// Parts lists the packages that belong to a desktop or login manager and that
// no other one uses. Kept maps the rest to its users.
type Parts struct {
	Remove []Part
	Kept   map[string][]string
}

func (v View) parts(key string, rec record) (Parts, []Choice, error) {
	var choices []Choice
	if n, ok := strings.CutPrefix(key, "manager:"); ok {
		m, err := v.Manager(n)
		if err != nil || !m.Installed {
			return Parts{}, nil, errors.Join(err, fmt.Errorf("the login manager %q is not installed", n))
		}
		choices = m.Choices
	} else {
		s, err := v.Get(key)
		if err != nil {
			return Parts{}, nil, err
		}
		if s.State != Installed && s.State != Incomplete {
			return Parts{}, nil, fmt.Errorf("%s is not installed", s.Name)
		}
		choices = s.Choices
	}
	p := Parts{Kept: map[string][]string{}}
	mine, recorded := rec[key]
	for _, c := range choices {
		if !c.Installed || slices.ContainsFunc(p.Remove, func(x Part) bool { return x.Package == c.Package }) {
			continue
		}
		if by := usedBy(v, c.Package, key); len(by) > 0 {
			p.Kept[c.Package] = by
			continue
		}
		if packages.Vital(v.installed[c.Package]) {
			p.Kept[c.Package] = []string{"this computer"}
			continue
		}
		x := Part{Package: c.Package, Kind: c.Kind, Marked: true}
		switch {
		case recorded && !slices.Contains(mine, c.Package):
			x.Marked, x.Why = false, "was there before"
		case !recorded && slices.Contains(common, c.Kind):
			x.Marked, x.Why = false, "other programs may use it"
		case !recorded && c.Level == Optional:
			x.Marked, x.Why = false, "may have been installed for itself"
		}
		p.Remove = append(p.Remove, x)
	}
	return p, choices, nil
}

// PartsParams names an installed desktop.
type PartsParams struct {
	ID string `json:"id"`
}

// listParts reads what can be removed with a desktop. It is an operation,
// because only root can read the record.
type listParts struct {
	p   PartsParams
	out Parts
}

func (*listParts) ID() string                                     { return PartsID }
func (*listParts) Level() operation.Level                         { return operation.ReadOnly }
func (*listParts) Validate(context.Context, *operation.Env) error { return nil }
func (*listParts) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{}, nil
}
func (*listParts) Verify(context.Context, *operation.Env) error           { return nil }
func (*listParts) Rollback(context.Context, *operation.Env, string) error { return nil }
func (l *listParts) Result() any                                          { return l.out }
func (l *listParts) Apply(ctx context.Context, env *operation.Env) error {
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	rec, err := readRecord(env.FS)
	if err == nil {
		l.out, _, err = v.parts(l.p.ID, rec)
	}
	return err
}

type remove struct {
	packages.Transaction
	p       RemoveParams
	level   operation.Level
	view    View
	key     string
	name    string
	rec     record
	keep    []string
	ours    []string // settings of DAST for that login manager
	lostDM  bool     // the default login manager goes
	lostDef bool     // the default session goes
}

func newRemove(p RemoveParams) operation.Operation {
	return &remove{Transaction: packages.NewChange(packages.ChangeParams{}), p: p, level: operation.Reversible}
}

func (*remove) ID() string               { return RemoveID }
func (o *remove) Level() operation.Level { return max(o.level, o.Transaction.Level()) }

func (o *remove) Validate(ctx context.Context, env *operation.Env) (err error) {
	if (o.p.ID == "") == (o.p.Manager == "") {
		return errors.New("choose one desktop or one login manager")
	}
	if o.view, err = Read(ctx, env.Run, env.FS); err != nil {
		return err
	}
	if o.rec, err = readRecord(env.FS); err != nil {
		return err
	}
	if o.key = o.p.ID; o.key == "" {
		o.key = managerKey(o.p.Manager)
	}
	parts, _, err := o.view.parts(o.key, o.rec)
	if err != nil {
		return err
	}
	if o.p.ID != "" {
		s, _ := o.view.Get(o.p.ID)
		if o.name = s.Name; len(s.Users) > 0 {
			return fmt.Errorf("%s is in use by %s. Log out of it first, then remove it from a text console, through SSH or from another desktop", s.Name, strings.Join(s.Users, ", "))
		}
	} else {
		m, _ := managerByName(o.p.Manager)
		o.name = m.Label
	}
	names := o.p.Packages
	if len(names) == 0 {
		for _, x := range parts.Remove {
			if x.Marked {
				names = append(names, x.Package)
			}
		}
	}
	if len(names) == 0 {
		return errors.New("there is no package that belongs only to it")
	}
	for _, n := range names {
		if !slices.ContainsFunc(parts.Remove, func(x Part) bool { return x.Package == n }) {
			return fmt.Errorf("%s does not belong to %s or is used by something else", n, o.name)
		}
	}
	c := packages.ChangeParams{Action: packages.Remove, Names: names, Unused: true}
	if o.p.Purge {
		c.Action = packages.Purge
	}
	if c.Keep, err = o.protected(ctx, env, names); err != nil {
		return err
	}
	if c, err = o.thorough(ctx, env, c); err != nil {
		return err
	}
	o.keep = c.Keep
	o.Transaction = packages.NewChange(c)
	return o.Transaction.Validate(ctx, env)
}

// protected lists packages that stay although nothing needs them any more:
// those that were already unused, those other desktops and login managers
// list, and those that keep the computer reachable.
func (o *remove) protected(ctx context.Context, env *operation.Env, names []string) ([]string, error) {
	a := packages.APT{Run: env.Run, FS: env.FS}
	unused, err := a.Unused(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range unused {
		out = append(out, s.Name)
	}
	for _, s := range o.view.All {
		if s.ID != o.key && s.State == Installed {
			out = append(out, installedPackages(s.Choices)...)
		}
	}
	for _, m := range o.view.Managers {
		if managerKey(m.Name) != o.key && m.Installed {
			out = append(out, installedPackages(m.Choices)...)
		}
	}
	for n, i := range o.view.installed {
		if i.Ready() && packages.Vital(i) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(n string) bool { return slices.Contains(names, n) }), nil
}

// thorough also removes packages that came with this desktop and that APT alone
// would leave behind: those that something else only recommends, and those that
// are one of several ways to satisfy something else.
func (o *remove) thorough(ctx context.Context, env *operation.Env, c packages.ChangeParams) (packages.ChangeParams, error) {
	mine := slices.Clone(o.rec[o.key])
	a := packages.APT{Run: env.Run, FS: env.FS}
	usual, err := a.WouldRemove(ctx, c)
	if err != nil {
		return c, err
	}
	// A login manager that goes too no longer holds its own parts.
	for _, m := range o.view.Managers {
		if !slices.Contains(usual, m.Name) || managerKey(m.Name) == o.key {
			continue
		}
		mine = append(mine, o.rec[managerKey(m.Name)]...)
		for _, n := range installedPackages(m.Choices) {
			if slices.Contains(mine, n) && len(usedBy(o.view, n, o.key, managerKey(m.Name))) == 0 && !packages.Vital(o.view.installed[n]) {
				c.Keep = slices.DeleteFunc(c.Keep, func(k string) bool { return k == n })
			}
		}
	}
	if len(mine) == 0 {
		return c, nil
	}
	c.Recommended = true
	all, err := a.WouldRemove(ctx, c)
	if err != nil {
		return c, err
	}
	for _, n := range all {
		if !slices.Contains(usual, n) && !slices.Contains(mine, n) {
			c.Keep = append(c.Keep, n)
		}
	}
	// What stays can hold some of the others, so ask again.
	if all, err = a.WouldRemove(ctx, c); err != nil {
		return c, err
	}
	var rest []string
	for _, n := range mine {
		if i, ok := o.view.installed[n]; ok && i.Ready() && !slices.Contains(all, n) && !slices.Contains(c.Keep, n) && !slices.Contains(c.Names, n) && !packages.Vital(i) {
			rest = append(rest, n)
		}
	}
	if len(rest) == 0 {
		return c, nil
	}
	more := c
	more.Names = append(slices.Clone(c.Names), rest...)
	got, err := a.WouldRemove(ctx, more)
	if err != nil || slices.ContainsFunc(got, func(n string) bool { return !slices.Contains(all, n) && !slices.Contains(rest, n) }) {
		return c, nil // somebody still needs one of them; they go with the last user
	}
	return more, nil
}

func installedPackages(l []Choice) []string {
	var out []string
	for _, c := range l {
		if c.Installed {
			out = append(out, c.Package)
		}
	}
	return out
}

func (o *remove) gone(name string) bool {
	return slices.ContainsFunc(o.Steps(), func(s packages.Step) bool {
		return s.Name == name && (s.Action == "remove" || s.Action == "purge")
	})
}

func (o *remove) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := o.Transaction.Plan(ctx, env)
	if err != nil || p.Nothing {
		return p, err
	}
	for _, s := range o.Steps() {
		if s.Action != "remove" && s.Action != "purge" {
			continue
		}
		if by := usedBy(o.view, s.Name, o.key); len(by) > 0 {
			// A login manager can depend on the desktop, as GDM does on GNOME.
			// It goes too, which is checked below; a desktop must not.
			for _, d := range o.view.All {
				if slices.Contains(by, d.Name) {
					return p, fmt.Errorf("this would also remove %s, which %s needs; nothing was changed", s.Name, d.Name)
				}
			}
		}
	}
	p.Summary = "Remove " + o.name + ". " + p.Summary

	dm, has := o.view.Default()
	var left []string
	for _, m := range o.view.Managers {
		if !m.Installed {
			continue
		}
		if !o.gone(m.Name) {
			left = append(left, m.Name)
			continue
		}
		if m.Running && len(o.view.Graphics()) > 0 {
			return p, fmt.Errorf("this would also remove %s, which runs the graphical session of %s. Log out first", m.Label, strings.Join(o.view.Graphics(), ", "))
		}
		if o.p.ID != "" {
			p.Warnings = append(p.Warnings, "the login manager "+m.Label+" needs this desktop and is removed with it")
		}
	}
	if o.lostDM = has && o.gone(dm.Name); o.lostDM {
		p.Files = append(p.Files, managerFiles(env, "change or remove")...)
		if dm.Name == "gdm3" {
			p.Files = append(p.Files, defaultFiles(env, dm.Name)...)
		}
		for _, f := range []string{lightdmConf, sddmConf} {
			if env.FS.Exists(f) && strings.HasPrefix(f, "/etc/"+dm.Name) {
				p.Files = append(p.Files, operation.FileChange{Path: f, Action: "remove"})
				o.ours = append(o.ours, f)
			}
		}
		switch {
		case len(left) > 0 && !slices.Contains(left, o.p.NextManager):
			return p, fmt.Errorf("the default login manager %s goes; choose the one to use instead: %s", dm.Label, strings.Join(left, ", "))
		case len(left) > 0:
			p.Changes = append(p.Changes, operation.Change{Subject: "default login manager", Action: "change", Detail: o.p.NextManager})
		default:
			o.level = operation.Destructive
			if p.Phrase == "" {
				p.Phrase = "REMOVE GRAPHICAL LOGIN"
			}
			p.Warnings = append(p.Warnings, "this is the last graphical login. The computer then starts with a text console, where everybody logs in with name and password; SSH works as before. \"Launch Desktop for This Session\" starts a remaining desktop from there")
		}
	}

	if o.p.ID != "" {
		s, _ := o.view.Get(o.p.ID)
		others := 0
		for _, d := range o.view.All {
			if d.ID != o.p.ID && d.State == Installed {
				others++
			}
		}
		if others == 0 {
			p.Warnings = append(p.Warnings, "no other desktop of the catalog is installed; the computer can then only be used as text")
		}
		if o.lostDef = slices.Contains(s.Definition.Sessions, o.view.DefaultSession) && !o.lostDM; o.lostDef {
			p.Files = append(p.Files, defaultFiles(env, dm.Name)...)
			if others > 0 && o.p.NextSession == "" {
				return p, fmt.Errorf("%s is the default desktop; choose the session to start instead", s.Name)
			}
		}
		if o.p.NextSession != "" {
			if own, ok := o.view.OwnerOf(o.p.NextSession); ok && own.ID == o.p.ID {
				return p, errors.New("the new default belongs to the desktop that is removed")
			}
			if x, err := o.view.Session(o.p.NextSession, o.p.NextType); err != nil || !x.Usable {
				return p, errors.Join(err, fmt.Errorf("the session %s cannot be started: %s", o.p.NextSession, x.Problem))
			}
		}
	}
	kept, _, err := o.view.parts(o.key, o.rec)
	if err != nil {
		return p, err
	}
	var names []string
	for n := range kept.Kept {
		names = append(names, n+" ("+strings.Join(kept.Kept[n], ", ")+")")
	}
	if slices.Sort(names); len(names) > 0 {
		p.Warnings = append(p.Warnings, "kept because something else uses it: "+strings.Join(names, ", "))
	}
	if o.view.installed["network-manager"].Ready() && slices.Contains(o.keep, "network-manager") {
		p.Warnings = append(p.Warnings, "NetworkManager stays, because it may be what connects this computer")
	}
	p.Warnings = append(p.Warnings, "files and settings in home directories stay as they are")
	p.Artifacts = append(p.Artifacts, RecordPath+" (updated)")
	p.State = operation.Fingerprint(p.State, env.FS.ReadString(defaultFile), o.view.DefaultSession)
	return p, nil
}

func (o *remove) Apply(ctx context.Context, env *operation.Env) error {
	// First, while the original templates are still there to compare with.
	if dm, ok := o.view.Default(); ok && o.lostDM && dm.Name == "gdm3" {
		if err := clearDefault(ctx, env, dm.Name); err != nil {
			return err
		}
	}
	if err := o.Transaction.Apply(ctx, env); err != nil {
		return err
	}
	if err := o.hand(env); err != nil {
		return err
	}
	for _, f := range o.ours {
		if err := env.FS.Remove(f); err != nil {
			return err
		}
	}
	if o.lostDM {
		if o.p.NextManager != "" {
			if err := setManager(ctx, env, o.p.NextManager); err != nil {
				return err
			}
		} else if err := clearManager(ctx, env); err != nil {
			return err
		}
	}
	dm, ok := o.view.Default()
	if o.lostDef && ok {
		if o.p.NextSession == "" {
			return clearDefault(ctx, env, dm.Name)
		}
		return setDefault(ctx, env, dm.Name, o.p.NextSession, o.p.NextType)
	}
	return nil
}

// hand updates the record: what stays installed belongs from now on to the
// other desktops and login managers that use it.
func (o *remove) hand(env *operation.Env) error {
	rest := slices.DeleteFunc(slices.Clone(o.rec[o.key]), o.gone)
	delete(o.rec, o.key)
	for _, m := range o.view.Managers {
		if o.gone(m.Name) {
			rest = append(rest, slices.DeleteFunc(slices.Clone(o.rec[managerKey(m.Name)]), o.gone)...)
			delete(o.rec, managerKey(m.Name))
		}
	}
	for _, s := range o.view.All {
		if s.ID != o.key && s.State == Installed {
			for _, n := range rest {
				if slices.Contains(installedPackages(s.Choices), n) {
					o.rec.add(s.ID, n)
				}
			}
		}
	}
	for _, m := range o.view.Managers {
		if m.Installed && !o.gone(m.Name) && managerKey(m.Name) != o.key {
			for _, n := range rest {
				if slices.Contains(installedPackages(m.Choices), n) {
					o.rec.add(managerKey(m.Name), n)
				}
			}
		}
	}
	// Libraries are on nobody's list. Whoever is left may still use them, so
	// the last one of them takes them along.
	listed := func(n string) bool {
		for _, l := range o.rec {
			if slices.Contains(l, n) {
				return true
			}
		}
		return false
	}
	rest = slices.DeleteFunc(rest, listed)
	for k := range o.rec {
		o.rec.add(k, rest...)
	}
	return o.rec.write(env.FS)
}

func (o *remove) Verify(ctx context.Context, env *operation.Env) error {
	if err := o.Transaction.Verify(ctx, env); err != nil {
		return err
	}
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	for _, s := range o.view.All {
		if now, err := v.Get(s.ID); s.ID != o.p.ID && s.State == Installed && (err != nil || now.State != Installed) {
			return errors.Join(err, fmt.Errorf("%s is no longer complete: %s", s.Name, strings.Join(now.Problems, "; ")))
		}
	}
	if o.lostDM && o.p.NextManager != "" {
		return checkManager(ctx, env, o.p.NextManager)
	}
	if o.lostDM && env.FS.Exists(defaultFile) {
		return errors.New("a login manager is still configured")
	}
	if dm, ok := o.view.Default(); ok && !o.lostDM {
		return checkManager(ctx, env, dm.Name)
	}
	return nil
}

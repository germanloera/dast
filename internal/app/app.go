// Package app connects the screens with detection and operations.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/compatibility"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

// App holds what the screens share.
type App struct {
	UI       ui.Frontend
	Host     *detection.Host
	Config   config.Config
	UserPath string // the user's own settings file
	Client   *permissions.Client
	Log      *slog.Logger
	UserLog  string // host path of this user's log
	User     string // login name
	Home     string // home directory, "" if unknown
	Root     bool
	DryRun   bool
	Warnings []string

	// Probe replaces connections to other computers in tests.
	Probe *network.Probe

	report *detection.Report
	stale  bool // something was changed since the last examination
}

// Module is an entry of the main menu. Only working modules are listed.
type Module struct {
	// Number stays the same for ever, so that nobody has to learn new keys
	// when a module is added.
	Number int
	Label  string
	Run    func(*App)
}

// Modules is the main menu in order. It is filled in by init, because the
// dashboard leads to the other modules.
var Modules []Module

func init() {
	Modules = []Module{
		{1, "Dashboard", (*App).dashboard},
		{2, "System Overview", (*App).overview},
		{3, "Software & Packages", (*App).software},
		{4, "Software Patterns", (*App).patterns},
		{5, "Users & Groups", (*App).users},
		{6, "Services", (*App).services},
		{7, "Hardware & Drivers", (*App).hardware},
		{8, "Storage Management", (*App).storage},
		{9, "Docker Management", (*App).docker},
		{10, "Virtualization", (*App).virtualization},
		{21, "Cockpit", (*App).cockpit},
		{11, "Network Management", (*App).network},
		{12, "Wi-Fi Management", (*App).wifi},
		{13, "Firewall", (*App).firewall},
		{14, "Security & SSH", (*App).security},
		{15, "SCP - Secure Copy", (*App).transfers},
		{16, "Desktop Environment Manager", (*App).desktops},
		{22, "Security Audit", (*App).securityAudit},
		{17, "Backup & Restore", (*App).backups},
		{18, "Logs & Diagnostics", (*App).diagnostics},
		{19, "Settings", (*App).settings},
		{20, "About", (*App).about},
	}
}

// Main shows the main menu until the user leaves.
func (a *App) Main() {
	for _, w := range a.Warnings {
		a.Log.Warn(w, "category", logging.Settings)
	}
	if len(a.Warnings) > 0 {
		a.message("Please note", a.Warnings...)
	}
	a.detect()
	a.waiting()
	for {
		if a.stale {
			a.detect()
		}
		items := make([]ui.Item, len(Modules))
		for i, m := range Modules {
			items[i].Label, items[i].Number = m.Label, m.Number
		}
		items[0].Detail = a.report.OS.Name
		intro := ""
		if a.DryRun {
			intro = "Dry run: plans are shown, nothing is changed."
		}
		n, ok := a.UI.Menu("DAST - Debian Another Setup Tool", intro, items, "Exit")
		if !ok {
			return
		}
		Modules[n].Run(a)
	}
}

func (a *App) detect() {
	a.stale = false
	a.UI.Busy("Examining the system", func() {
		a.report = detection.Detect(context.Background(), a.Host, time.Duration(a.Config.ProbeTimeout)*time.Second)
	})
}

func (a *App) message(title string, lines ...string) {
	var b ui.Block
	for _, l := range lines {
		b.Add("", "%s", l)
	}
	a.UI.Show(ui.Document{Title: title, Blocks: []ui.Block{b}})
}

func (a *App) overview() {
	for {
		items := []ui.Item{}
		docs := []ui.Document{}
		sum, doc := compatScreen(compatibility.Resolve(a.report))
		items, docs = append(items, ui.Item{Label: "Compatibility", Detail: sum}), append(docs, doc)
		for _, s := range sections {
			sum, doc := s.screen(a.report)
			items, docs = append(items, ui.Item{Label: s.title, Detail: sum}), append(docs, doc)
		}
		items = append(items, ui.Item{Label: "Refresh"})
		n, ok := a.UI.Menu("System Overview", "As of "+a.report.Time.Format("15:04:05")+". These screens only read; they change nothing.", items, "Back")
		switch {
		case !ok:
			return
		case n == len(docs):
			a.detect()
		default:
			a.UI.Show(docs[n])
		}
	}
}

func (a *App) call(r permissions.Request) (permissions.Response, error) {
	r.DryRun = a.DryRun
	var resp permissions.Response
	var err error
	a.UI.Busy("Working", func() { resp, err = a.Client.Call(context.Background(), r) })
	if err != nil {
		a.Log.Warn("request failed", "category", logging.Operation, "operation", r.Operation, "error", err)
	}
	return resp, err
}

// query runs a read-only operation and decodes its data.
func query[T any](a *App, id string, params any) (v T, ok bool) {
	b, err := json.Marshal(params)
	if err == nil {
		var r permissions.Response
		if r, err = a.call(permissions.Request{Action: permissions.ActionExecute, Operation: id, Params: b}); err == nil {
			if r.Outcome.Status != operation.Done {
				err = fmt.Errorf("%s", r.Outcome.Error)
			} else {
				err = json.Unmarshal(r.Outcome.Data, &v)
			}
		}
	}
	if err != nil {
		a.message("Not available", err.Error())
	}
	return v, err == nil
}

// change plans an operation, asks for confirmation, runs it and reports the
// result. It returns the outcome only if the system now has the wanted state.
func (a *App) change(id, action string, params any) (*operation.Outcome, bool) {
	b, err := json.Marshal(params)
	if err != nil {
		a.message("Internal error", err.Error())
		return nil, false
	}
	req := permissions.Request{Action: permissions.ActionPlan, Operation: id, Params: b}
	resp, err := a.call(req)
	if err != nil {
		a.message("Cannot continue", err.Error(), "Nothing was changed.")
		return nil, false
	}
	p := resp.Plan
	if p.Nothing {
		a.message("Nothing to do", "The system already has the requested state.")
		return nil, false
	}
	doc := planDocument(resp.Level, *p)
	if a.DryRun {
		doc.Title = "Dry run - this would happen"
		a.UI.Show(doc)
		return nil, false
	}
	typed, ok := a.UI.Confirm(doc, action, p.Phrase)
	if !ok {
		return nil, false
	}
	a.stale = true
	req.Action, req.Live = permissions.ActionExecute, true
	req.Confirm = operation.Confirmation{Digest: p.Digest(), Typed: typed}
	if resp, err = a.call(req); err != nil {
		a.message("Not completed", err.Error())
		return nil, false
	}
	a.UI.Show(outcomeDocument(*resp.Outcome))
	if t := resp.Outcome.Trial; t != nil {
		return resp.Outcome, a.trial(t)
	}
	return resp.Outcome, resp.Outcome.Status == operation.Done
}

func planDocument(l operation.Level, p operation.Plan) ui.Document {
	var b ui.Block
	b.Add("Action", "%s", p.Summary)
	b.Add("Kind", "%s", l)
	blocks := []ui.Block{b}
	if len(p.Warnings) > 0 || p.NoUndo != "" {
		w := ui.Block{Heading: "Warnings"}
		if p.NoUndo != "" {
			w.Add("!", "this cannot be undone: %s", p.NoUndo)
		}
		for _, s := range p.Warnings {
			w.Add("!", "%s", s)
		}
		blocks = append(blocks, w)
	}
	if len(p.Changes) > 0 {
		c := ui.Block{Heading: "Changes", Headers: []string{"What", "Change", "Details"}}
		for _, x := range p.Changes {
			c.Rows = append(c.Rows, []string{x.Subject, x.Action, orDash(x.Detail)})
		}
		blocks = append(blocks, c)
	}
	if len(p.Files) > 0 {
		f := ui.Block{Heading: "Files that change (the current versions are backed up first)", Headers: []string{"File", "Change"}}
		for _, c := range p.Files {
			if c.Secret {
				c.Action += " (holds a password, so there is no backup)"
			}
			f.Rows = append(f.Rows, []string{c.Path, c.Action})
		}
		blocks = append(blocks, f)
	}
	list := func(heading string, s []string) {
		if len(s) == 0 {
			return
		}
		x := ui.Block{Heading: heading}
		for _, v := range s {
			x.Add("-", "%s", v)
		}
		blocks = append(blocks, x)
	}
	list("Will be created", p.Artifacts)
	list("Commands that run", p.Commands)
	if p.Undo != "" {
		list("If it fails", []string{p.Undo})
	}
	return ui.Document{Title: "Please confirm", Blocks: blocks}
}

func outcomeDocument(o operation.Outcome) ui.Document {
	title, text := "Done", "The change was made and checked."
	switch o.Status {
	case operation.Done:
		if o.Trial != nil && o.Trial.Once {
			text = "The change was made and checked. It returns by itself after it was used once."
		} else if o.Trial != nil {
			title, text = "Done - please confirm", "The change was made and checked, but it returns by itself unless you confirm it on the next screen."
		}
	case operation.Nothing:
		title, text = "Nothing to do", "The system already has the requested state."
	case operation.Refused, operation.Failed:
		title, text = "Not done", "Nothing was changed."
	case operation.RolledBack:
		title, text = "Failed and undone", "The change failed. The previous state was restored and checked."
	case operation.RollbackFailed:
		title, text = "Failed - action needed", "The change failed and could not be undone completely. Restore the backup below or see the recovery guide."
	case operation.PartlyDone:
		title, text = "Failed - partly done", "The change failed and cannot be undone. Below is what was completed and what is missing."
	default:
		title, text = string(o.Status), ""
	}
	var b ui.Block
	b.Add("Result", "%s", text)
	if o.Error != "" {
		b.Add("Reason", "%s", o.Error)
	}
	if o.BackupID != "" {
		b.Add("Previous state", "saved as backup %s", o.BackupID)
	}
	s := ui.Block{Heading: "Steps"}
	for _, x := range o.Steps {
		r := "ok"
		if x.Error != "" {
			r = "failed: " + x.Error
		}
		s.Add(x.Name, "%s", r)
	}
	done, missing := ui.Block{Heading: "Completed"}, ui.Block{Heading: "Not completed"}
	for _, x := range o.Completed {
		done.Add("-", "%s", x)
	}
	for _, x := range o.Missing {
		missing.Add("-", "%s", x)
	}
	return ui.Document{Title: title, Blocks: nonEmpty(b, missing, done, s)}
}

// --- Backup & Restore

type preset struct {
	label string
	paths []string
}

var presets = []preset{
	{"Package sources", []string{"/etc/apt"}},
	{"Network", []string{"/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/etc/network", "/etc/netplan", "/etc/NetworkManager", "/etc/systemd/network"}},
	{"SSH", []string{"/etc/ssh"}},
	{"Firewall", []string{"/etc/nftables.conf", "/etc/ufw", "/etc/default/ufw", "/etc/firewalld", "/etc/iptables"}},
	{"Mounts", []string{"/etc/fstab", "/etc/crypttab"}},
	{"Users, groups and sudo", []string{"/etc/passwd", "/etc/group", "/etc/subuid", "/etc/subgid", "/etc/sudoers", "/etc/sudoers.d"}},
	{"Graphical login", []string{"/etc/X11", "/etc/gdm3", "/etc/sddm.conf", "/etc/sddm.conf.d", "/etc/lightdm", "/etc/accountsservice", "/etc/systemd/system/display-manager.service", "/etc/systemd/system/default.target"}},
	{"DAST settings", []string{"/etc/dast"}},
}

func (a *App) backups() {
	for {
		n, ok := a.UI.Menu("Backup & Restore", "Backups are kept in /var/lib/dast/backups and only root can read them.",
			[]ui.Item{{Label: "Create a backup", Detail: "single files"}, {Label: "Show and restore backups", Detail: "also those that DAST makes before a change"},
				{Label: "Back up areas of this computer", Detail: "in one file, for moving or a fresh start"}, {Label: "Backups of areas", Detail: "look at them, delete them"}}, "Back")
		if !ok {
			return
		}
		[]func(){a.createBackup, a.listBackups, a.backupAreas, a.areaBackups}[n]()
	}
}

func (a *App) createBackup() {
	var items []ui.Item
	var avail []preset
	for _, p := range presets {
		var have []string
		for _, f := range p.paths {
			if _, err := a.Host.FS.Lstat(f); err == nil {
				have = append(have, f)
			}
		}
		if len(have) > 0 {
			avail = append(avail, preset{p.label, have})
			items = append(items, ui.Item{Label: p.label, Detail: strings.Join(have, " ")})
		}
	}
	items = append(items, ui.Item{Label: "Other files", Detail: "enter paths below /etc"})
	n, ok := a.UI.Menu("Create a backup", "", items, "Back")
	if !ok {
		return
	}
	sel := preset{}
	if n < len(avail) {
		sel = avail[n]
	}
	v, ok := a.UI.Form("Create a backup", "", []ui.Field{
		{Label: "Paths", Value: strings.Join(sel.paths, " "), Help: "files or directories below /etc, separated by spaces", Check: func(s string) error {
			if s == "" {
				return fmt.Errorf("enter at least one path")
			}
			for _, p := range strings.Fields(s) {
				if err := validation.AbsPath(p); err != nil {
					return err
				}
			}
			return nil
		}},
		{Label: "Description", Value: sel.label},
		{Label: "Include secrets", Value: "no", Options: []string{"no", "yes"}, Help: "private keys, password hashes and network passwords. They are stored unencrypted, readable only by root"},
	})
	if ok {
		a.change(builtin.BackupCreate, "Back up", builtin.CreateParams{Roots: strings.Fields(v[0]), Reason: v[1], Secrets: v[2] == "yes"})
	}
}

func (a *App) listBackups() {
	for {
		all, ok := query[[]builtin.BackupInfo](a, builtin.BackupList, builtin.ListParams{})
		if !ok {
			return
		}
		if len(all) == 0 {
			a.message("Backups", "There are no backups yet.")
			return
		}
		items := make([]ui.Item, len(all))
		for i, b := range all {
			items[i] = ui.Item{Label: b.Created.Local().Format("2006-01-02 15:04:05"), Detail: fmt.Sprintf("%d files, %s  %s", b.Files, ui.Bytes(b.Size), b.Reason)}
			if b.Error != "" {
				items[i] = ui.Item{Label: b.ID, Detail: "DAMAGED"}
			}
		}
		n, ok := a.UI.Menu("Backups", "Choose a backup to see or restore it.", items, "Back")
		if !ok {
			return
		}
		b := all[n]
		var d ui.Block
		d.Add("ID", "%s", b.ID)
		if b.Error != "" {
			d.Add("Error", "%s", b.Error)
			a.UI.Show(ui.Document{Title: "Damaged backup", Blocks: []ui.Block{d}})
			continue
		}
		d.Add("Created", "%s", b.Created.Local().Format("2006-01-02 15:04:05 MST"))
		d.Add("Description", "%s", b.Reason)
		d.Add("Contents", "%s", strings.Join(b.Roots, ", "))
		d.Add("Size", "%d files, %s", b.Files, ui.Bytes(b.Size))
		for _, s := range b.Skipped {
			d.Add("Not included", "%s", s)
		}
		k, ok := a.UI.Menu("Backup "+b.ID, "", []ui.Item{{Label: "Show details"}, {Label: "Restore", Detail: "shows every change first"}}, "Back")
		if ok && k == 0 {
			a.UI.Show(ui.Document{Title: "Backup", Blocks: []ui.Block{d}})
		} else if ok {
			a.change(builtin.BackupRestore, "Restore", builtin.RestoreParams{ID: b.ID})
		}
	}
}

// --- changes made with DAST

func (a *App) logs() {
	for {
		items := []ui.Item{{Label: "My log", Detail: "what this user's DAST recorded"}}
		if !a.Root {
			items = append(items, ui.Item{Label: "System-wide changes", Detail: "every change made with administrator rights"})
		}
		n := 0
		ok := true
		if len(items) > 1 {
			if n, ok = a.UI.Menu("Changes made with DAST", "", items, "Back"); !ok {
				return
			}
		}
		v, ok := a.UI.Form("Filter the log", "Leave everything as it is to see all entries.", []ui.Field{
			{Label: "Lowest level", Value: "debug", Options: config.LogLevels},
			{Label: "Category", Value: "all", Options: []string{"all", logging.Operation, logging.Backup, logging.Settings, logging.Security, logging.Transfer, logging.System}},
			{Label: "Contains", Value: ""},
		})
		if !ok {
			return
		}
		if v[1] == "all" {
			v[1] = ""
		}
		var r builtin.LogResult
		if n == 0 {
			var err error
			r.Entries, r.Damaged, err = logging.Read(a.UserLog, logging.Filter{Category: v[1], Level: v[0], Text: v[2], Max: builtin.MaxLogEntries})
			if err != nil {
				a.message("Log", "The log cannot be read: "+err.Error())
				return
			}
		} else if r, ok = query[builtin.LogResult](a, builtin.LogRead, builtin.LogParams{Category: v[1], Level: v[0], Text: v[2]}); !ok {
			return
		}
		b := ui.Block{Headers: []string{"Time", "Level", "Category", "Message", "Details"}}
		for i := len(r.Entries) - 1; i >= 0; i-- { // newest first
			e := r.Entries[i]
			b.Rows = append(b.Rows, []string{e.Time.Local().Format("2006-01-02 15:04:05"), e.Level, e.Category, e.Message, e.Detail()})
		}
		if len(b.Rows) == 0 {
			b.Notes = append(b.Notes, "no entries match")
		}
		if len(b.Rows) == builtin.MaxLogEntries {
			b.Notes = append(b.Notes, fmt.Sprintf("only the newest %d entries are shown", builtin.MaxLogEntries))
		}
		if r.Damaged > 0 {
			b.Notes = append(b.Notes, fmt.Sprintf("%d damaged lines were skipped", r.Damaged))
		}
		a.UI.Show(ui.Document{Title: "Log", Blocks: []ui.Block{b}})
		if len(items) == 1 {
			return
		}
	}
}

// --- Settings

func (a *App) settings() {
	// Start from the system-wide values, not those overridden for this user.
	c, warnings := config.Load(a.Host.FS, "")
	if len(warnings) > 0 {
		a.message("Please note", append(warnings, "Saving replaces the damaged file.")...)
	}
	yn := map[bool]string{true: "yes", false: "no"}
	v, ok := a.UI.Form("Settings for all users", "", []ui.Field{
		{Label: "Interface", Value: c.Interface, Options: config.Interfaces, Help: "auto picks full-screen (tui) where the terminal supports it"},
		{Label: "Colors", Value: yn[c.Color], Options: []string{"yes", "no"}},
		{Label: "Time limit", Value: strconv.Itoa(c.ProbeTimeout), Help: "seconds each system check may take, from 1 to 60", Check: validation.IntRange(1, 60)},
		{Label: "Log level", Value: c.LogLevel, Options: config.LogLevels},
		{Label: "Parallel files", Value: strconv.Itoa(c.Parallel), Help: "how many files are copied at the same time, from 1 to 8", Check: validation.IntRange(1, 8)},
	})
	if !ok {
		return
	}
	c.Interface, c.Color, c.LogLevel = v[0], v[1] == "yes", v[3]
	c.ProbeTimeout, _ = strconv.Atoi(v[2]) // checked by the form
	c.Parallel, _ = strconv.Atoi(v[4])
	if _, ok := a.change(builtin.SettingsSave, "Save", c); ok {
		a.Config, _ = config.Load(a.Host.FS, a.UserPath)
		if a.Host.FS.Exists(a.UserPath) {
			a.message("Please note", "Your own settings file "+a.UserPath+" overrides the system-wide values.")
		}
		a.message("Settings", "Interface, color and log level take effect the next time DAST starts.")
	}
}

func (a *App) about() {
	var b ui.Block
	b.Add("Version", "%s", buildinfo.String())
	b.Add("License", "GPL-3.0-or-later. There is no warranty.")
	b.Add("Source", "https://github.com/germanloera/dast")
	b.Add("Rights", "%s", map[bool]string{true: "running as root", false: "running as a normal user; sudo is used for single operations"}[a.Root])
	b.Add("Settings", "%s, then %s", config.SystemPath, a.UserPath)
	b.Add("Log", "%s", a.UserLog)
	b.Notes = []string{"modules that are planned but not finished are listed in the README, not in the menu"}
	a.UI.Show(ui.Document{Title: "About DAST", Blocks: []ui.Block{b}})
}

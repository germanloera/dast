package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/packages/sources"
	"github.com/germanloera/dast/internal/ui"
)

// load runs a slow read with a notice and shows its error.
func load[T any](a *App, text string, f func(context.Context) (T, error)) (v T, ok bool) {
	var err error
	a.UI.Busy(text, func() { v, err = f(context.Background()) })
	if err != nil {
		a.message("Not available", err.Error())
	}
	return v, err == nil
}

func (a *App) apt() packages.APT { return packages.APT{Run: a.Host.Run, FS: a.Host.FS} }

func age(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	switch d := time.Since(t); {
	case d < time.Hour:
		return "less than an hour ago"
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours())/24)
	}
}

func (a *App) software() {
	for {
		n, ok := a.UI.Menu("Software & Packages", "Package lists were refreshed "+age(a.apt().ListsUpdated())+".", []ui.Item{
			{Label: "Search and install", Detail: "by name or description"},
			{Label: "Install by name", Detail: "several packages at once"},
			{Label: "Installed packages", Detail: "details, remove"},
			{Label: "Updates", Detail: "see and install"},
			{Label: "Refresh package lists", Detail: "download from the repositories"},
			{Label: "Unused packages", Detail: "remove what nothing needs any more"},
			{Label: "Repair", Detail: "finish interrupted installations"},
			{Label: "Repositories", Detail: "where software comes from"},
			{Label: "Version rules", Detail: "prefer or block versions (pinning)"},
		}, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			a.search()
		case 1:
			a.installNames()
		case 2:
			a.installed()
		case 3:
			a.updates()
		case 4:
			a.change(packages.RefreshID, "Refresh", struct{}{})
		case 5:
			a.change(packages.ChangeID, "Remove", packages.ChangeParams{Action: packages.Autoremove})
		case 6:
			a.change(packages.ChangeID, "Repair", packages.ChangeParams{Action: packages.Repair})
		case 7:
			a.repositories()
		case 8:
			a.pins()
		}
	}
}

func (a *App) search() {
	v, ok := a.UI.Form("Search", "", []ui.Field{{Label: "Words", Help: "all words must occur in the name or the description", Check: required}})
	if !ok {
		return
	}
	found, ok := load(a, "Searching", func(ctx context.Context) ([]packages.Found, error) { return a.apt().Search(ctx, v[0]) })
	if !ok {
		return
	}
	if len(found) == 0 {
		a.message("Search", "Nothing was found. Package lists that were never refreshed are empty.")
		return
	}
	have, _ := a.apt().Installed(context.Background())
	items := make([]ui.Item, len(found))
	for i, f := range found {
		items[i] = ui.Item{Label: f.Name, Detail: f.Summary}
		if have[f.Name].Ready() {
			items[i].Detail = "[installed] " + f.Summary
		}
	}
	for {
		n, ok := a.UI.Menu(fmt.Sprintf("%d packages found", len(found)), "", items, "Back")
		if !ok {
			return
		}
		a.onePackage(found[n].Name)
	}
}

func required(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("this must not be empty")
	}
	return nil
}

func (a *App) installNames() {
	v, ok := a.UI.Form("Install by name", "", []ui.Field{
		{Label: "Packages", Help: "names separated by spaces", Check: func(s string) error {
			for _, n := range strings.Fields(s) {
				if err := packages.ValidName(n); err != nil {
					return err
				}
			}
			return required(s)
		}}, recommendsField,
	})
	if ok {
		a.change(packages.ChangeID, "Install", packages.ChangeParams{Action: packages.Install, Names: strings.Fields(v[0]), Recommends: v[1] == "yes"})
	}
}

var recommendsField = ui.Field{Label: "Recommended packages", Value: "no", Options: []string{"no", "yes"},
	Help: "also install what the maintainers suggest for normal use"}

// onePackage shows a package and what can be done with it.
func (a *App) onePackage(name string) {
	for {
		pol, ok := load(a, "Reading", func(ctx context.Context) (map[string]packages.Policy, error) { return a.apt().Policies(ctx, name) })
		if !ok {
			return
		}
		p := pol[name]
		items := []ui.Item{{Label: "Details"}}
		act := []func(){func() { a.packageDetails(name, p) }}
		do := func(label, detail, action string) {
			items = append(items, ui.Item{Label: label, Detail: detail})
			act = append(act, func() {
				c := packages.ChangeParams{Action: action, Names: []string{name}}
				if action == packages.Install {
					v, ok := a.UI.Form("Install "+name, "", []ui.Field{recommendsField})
					if !ok {
						return
					}
					c.Recommends = v[0] == "yes"
				}
				a.change(packages.ChangeID, label, c)
			})
		}
		switch {
		case p.Installed == "" && p.Candidate != "":
			do("Install", "version "+p.Candidate, packages.Install)
		case p.Installed != "":
			if p.Candidate != p.Installed && p.Candidate != "" {
				do("Update", p.Installed+" -> "+p.Candidate, packages.UpgradeOnly)
			}
			do("Remove", "keeps system-wide configuration", packages.Remove)
			do("Purge", "also deletes system-wide configuration", packages.Purge)
		}
		items = append(items, ui.Item{Label: "Version rule", Detail: "prefer or block versions"})
		act = append(act, func() { a.editPin(name) })
		state := "not installed"
		if p.Installed != "" {
			state = "installed, version " + p.Installed
		}
		n, ok := a.UI.Menu(name, "This package is "+state+".", items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

func (a *App) packageDetails(name string, p packages.Policy) {
	f, ok := load(a, "Reading", func(ctx context.Context) ([][2]string, error) { return a.apt().Show(ctx, name) })
	if !ok {
		return
	}
	var b, text ui.Block
	b.Add("Installed", "%s", orDash(p.Installed))
	b.Add("Available", "%s", orDash(p.Candidate))
	text.Heading = "Description"
	for _, x := range f {
		switch x[0] {
		case "Installed-Size":
			kib, _ := strconv.ParseUint(x[1], 10, 64)
			b.Add("Size installed", "%s", ui.Bytes(kib<<10))
		case "Size":
			n, _ := strconv.ParseUint(x[1], 10, 64)
			b.Add("Download", "%s", ui.Bytes(n))
		case "Section", "Maintainer", "Homepage", "Depends", "Recommends", "Suggests", "Conflicts":
			b.Add(x[0], "%s", x[1])
		}
		if strings.HasPrefix(x[0], "Description") && x[0] != "Description-md5" {
			for _, l := range strings.Split(x[1], "\n") {
				text.Add("", "%s", strings.TrimPrefix(l, "."))
			}
		}
	}
	src := ui.Block{Heading: "Versions and where they come from"}
	for _, l := range strings.Split(strings.TrimRight(p.Table, "\n"), "\n") {
		src.Add("", "%s", l)
	}
	a.UI.Show(ui.Document{Title: name, Blocks: []ui.Block{b, text, src}})
}

func (a *App) installed() {
	for {
		have, ok := load(a, "Reading", a.apt().Installed)
		if !ok {
			return
		}
		var names []string
		var items []ui.Item
		for n, p := range have {
			if p.State != "c" && p.State != "n" {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		for _, n := range names {
			items = append(items, ui.Item{Label: n, Detail: have[n].Version + "  " + have[n].Summary})
		}
		n, ok := a.UI.Menu(fmt.Sprintf("%d installed packages", len(names)), "", items, "Back")
		if !ok {
			return
		}
		a.onePackage(names[n])
	}
}

func (a *App) updates() {
	for {
		steps, ok := load(a, "Looking for updates", a.apt().Upgradable)
		if !ok {
			return
		}
		sec, gone := 0, 0
		b := ui.Block{Headers: []string{"Package", "Change", "Old", "New", "Security"}}
		for _, s := range steps {
			if s.Action == "upgrade" && s.Security() {
				sec++
			}
			if s.Action == "remove" {
				gone++
			}
			b.Rows = append(b.Rows, []string{s.Name, s.Action, orDash(s.Old), orDash(s.New), yesNo(s.Security())})
		}
		intro := fmt.Sprintf("%d changes are available, %d of them security updates. The lists were refreshed %s.", len(steps), sec, age(a.apt().ListsUpdated()))
		n, ok := a.UI.Menu("Updates", intro, []ui.Item{
			{Label: "Show the list"},
			{Label: "Install updates", Detail: "never removes a package"},
			{Label: "Install all updates", Detail: fmt.Sprintf("may remove packages, currently %d", gone)},
			{Label: "Refresh package lists"},
		}, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			a.UI.Show(ui.Document{Title: "Updates", Blocks: []ui.Block{b}})
		case 1:
			a.change(packages.ChangeID, "Install updates", packages.ChangeParams{Action: packages.Upgrade})
		case 2:
			a.change(packages.ChangeID, "Install updates", packages.ChangeParams{Action: packages.FullUpgrade})
		case 3:
			a.change(packages.RefreshID, "Refresh", struct{}{})
		}
	}
}

// --- Repositories

func (a *App) repositories() {
	for {
		files, err := sources.Load(a.Host.FS)
		if err != nil {
			a.message("Please note", "Some source files cannot be read: "+err.Error())
		}
		items := []ui.Item{{Label: "Add a repository"}}
		type ref struct {
			file  *sources.File
			index int
		}
		refs := []ref{{}}
		for _, f := range files {
			for i, e := range f.Entries {
				state := "on "
				if !e.Enabled {
					state = "off"
				}
				if e.Trusted {
					state += " UNSAFE"
				}
				items = append(items, ui.Item{Label: state + " " + strings.Join(e.Types, "+") + " " + strings.Join(e.URIs, " "),
					Detail: strings.Join(e.Suites, " ") + " " + strings.Join(e.Components, " ")})
				refs = append(refs, ref{f, i})
			}
		}
		n, ok := a.UI.Menu("Repositories", "UNSAFE marks repositories whose signatures are not checked.", items, "Back")
		if !ok {
			return
		}
		if n == 0 {
			a.editRepository(nil, 0)
			continue
		}
		f, i := refs[n].file, refs[n].index
		e := f.Entries[i]
		p := packages.RepositoryParams{File: f.Path, Index: i}
		toggle := ui.Item{Label: "Disable", Detail: "keeps the entry"}
		if !e.Enabled {
			toggle = ui.Item{Label: "Enable", Detail: "after checking that it works"}
		}
		k, ok := a.UI.Menu("Repository", f.Path+", key: "+orNoKey(e.SignedBy), []ui.Item{{Label: "Change"}, toggle, {Label: "Remove"}}, "Back")
		if !ok {
			continue
		}
		switch k {
		case 0:
			a.editRepository(f, i)
		case 1:
			p.Action = packages.Enable
			if e.Enabled {
				p.Action = packages.Disable
			}
			a.change(packages.RepositoryID, toggle.Label, p)
		case 2:
			p.Action = packages.Delete
			a.change(packages.RepositoryID, "Remove", p)
		}
	}
}

func orNoKey(s string) string {
	if s == "" {
		return "any key in APT's general key ring"
	}
	return s
}

func (a *App) editRepository(f *sources.File, i int) {
	p := packages.RepositoryParams{Action: packages.Add}
	e := sources.Entry{Types: []string{"deb"}, Suites: []string{a.report.OS.Codename}, Components: []string{"main"}}
	title := "Add a repository"
	var fields []ui.Field
	if f != nil {
		title, e = "Change a repository", f.Entries[i]
		p = packages.RepositoryParams{Action: packages.Edit, File: f.Path, Index: i}
	} else {
		fields = append(fields, ui.Field{Label: "Name", Help: "a short name for the file, for example docker", Check: required})
	}
	first := len(fields)
	fields = append(fields,
		ui.Field{Label: "Address", Value: strings.Join(e.URIs, " "), Check: required},
		ui.Field{Label: "Suites", Value: strings.Join(e.Suites, " "), Check: required},
		ui.Field{Label: "Components", Value: strings.Join(e.Components, " ")},
		ui.Field{Label: "Source code too", Value: yesNo(slices.Contains(e.Types, "deb-src")), Options: []string{"no", "yes"}},
		ui.Field{Label: "Key", Help: "file or https address of the public key. Leave empty to keep the key or if the distribution's own key applies"})
	if f != nil && !f.Deb822 {
		fields[first+3] = ui.Field{Label: "Type", Value: e.Types[0], Options: []string{"deb", "deb-src"}}
	}
	v, ok := a.UI.Form(title, "", fields)
	if !ok {
		return
	}
	if f == nil {
		p.Name = v[0]
	}
	v = v[first:]
	p.Entry = sources.Entry{URIs: strings.Fields(v[0]), Suites: strings.Fields(v[1]), Components: strings.Fields(v[2])}
	switch v[3] {
	case "yes":
		p.Entry.Types = []string{"deb", "deb-src"}
	case "no":
		p.Entry.Types = []string{"deb"}
	default:
		p.Entry.Types = []string{v[3]}
	}
	if v[4] != "" {
		b, ok := load(a, "Reading the key", func(ctx context.Context) ([]byte, error) { return fetchKey(ctx, v[4]) })
		if !ok {
			return
		}
		p.Key = base64.StdEncoding.EncodeToString(b)
	}
	a.change(packages.RepositoryID, "Save", p)
}

const maxKeyFile = 1 << 20

// fetchKey reads a key with the rights of the user. It is checked again, and
// shown with its fingerprint, before anything is written.
func fetchKey(ctx context.Context, where string) ([]byte, error) {
	if !strings.Contains(where, "://") {
		h, err := os.Open(where)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		return limited(h)
	}
	if !strings.HasPrefix(where, "https://") {
		return nil, errors.New("keys are downloaded only from https addresses")
	}
	c := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("the address leads to an unencrypted one or redirects too often")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, err
	}
	r, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", r.Status)
	}
	return limited(r.Body)
}

func limited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxKeyFile+1))
	if err == nil && len(b) > maxKeyFile {
		err = errors.New("the file is too large for a key")
	}
	return b, err
}

// --- Version rules

func (a *App) pins() {
	for {
		items := []ui.Item{{Label: "Add a rule"}}
		pkgs := []string{""}
		for _, p := range a.Host.FS.Glob("/etc/apt/preferences.d/dast-*.pref") {
			r := readPin(a.Host.FS.ReadString(p))
			pkgs = append(pkgs, r.Package)
			items = append(items, ui.Item{Label: r.Package, Detail: r.Pin + ", priority " + strconv.Itoa(r.Priority)})
		}
		n, ok := a.UI.Menu("Version rules", "Only rules made with DAST are listed. Others may exist in /etc/apt/preferences.d.", items, "Back")
		if !ok {
			return
		}
		a.editPin(pkgs[n])
	}
}

func readPin(s string) (r packages.PinParams) {
	for _, l := range strings.Split(s, "\n") {
		k, v, _ := strings.Cut(l, ": ")
		switch k {
		case "Package":
			r.Package = v
		case "Pin":
			r.Pin = v
		case "Pin-Priority":
			r.Priority, _ = strconv.Atoi(v)
		}
	}
	return
}

func (a *App) editPin(pkg string) {
	r := packages.PinParams{Package: pkg, Priority: 990}
	if s := a.Host.FS.ReadString(packages.PinFile(pkg)); pkg != "" && s != "" {
		r = readPin(s)
		n, ok := a.UI.Menu("Rule for "+pkg, r.Pin+", priority "+strconv.Itoa(r.Priority), []ui.Item{{Label: "Change"}, {Label: "Remove"}}, "Back")
		if !ok {
			return
		}
		if n == 1 {
			a.change(packages.PinID, "Remove", packages.PinParams{Package: pkg})
			return
		}
	}
	v, ok := a.UI.Form("Version rule", "", []ui.Field{
		{Label: "Package", Value: r.Package, Check: packages.ValidName},
		{Label: "Rule", Value: r.Pin, Help: "for example \"version 1.2*\", \"release a=stable-backports\" or \"origin example.org\"", Check: required},
		{Label: "Priority", Value: strconv.Itoa(r.Priority), Help: "-1 blocks, 500 is normal, 990 prefers, above 1000 allows going back"},
	})
	if !ok {
		return
	}
	prio, err := strconv.Atoi(v[2])
	if err != nil {
		a.message("Not accepted", "The priority must be a whole number.")
		return
	}
	a.change(packages.PinID, "Save", packages.PinParams{Package: v[0], Pin: v[1], Priority: prio})
}

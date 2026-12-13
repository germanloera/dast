package app

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/remote"
	"github.com/germanloera/dast/internal/transfer"
	"github.com/germanloera/dast/internal/ui"
)

// listed limits long lists in plans and results.
const listed = 12

func (a *App) history() transfer.History {
	return transfer.History{Dir: path.Join(path.Dir(a.UserLog), "transfers")}
}

func (a *App) transfers() {
	if a.Home == "" || a.UserPath == "" || a.UserLog == "" {
		a.message("Not available", "Your home directory is not known.")
		return
	}
	for {
		records, ok := load(a, "Reading", func(context.Context) ([]transfer.Record, error) {
			l, damaged, err := a.history().Load()
			if damaged > 0 {
				a.Log.Warn("damaged transfer records", "category", logging.Transfer, "count", damaged)
			}
			return l, err
		})
		if !ok {
			return
		}
		open := unfinished(records)
		n, ok := a.UI.Menu("SCP - Secure Copy", "Copies files over encrypted connections to servers whose identity is checked. Uses SFTP, or SCP where necessary.",
			[]ui.Item{{Label: "Upload", Detail: "from this computer to one or several servers"}, {Label: "Download", Detail: "from one or several servers to this computer"},
				{Label: "Continue or retry", Detail: fmt.Sprintf("%d unfinished", len(open))}, {Label: "History", Detail: fmt.Sprintf("%d transfers", len(records))}}, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			a.upload()
		case 1:
			a.download()
		case 2:
			a.resume(open)
		case 3:
			a.past(records)
		}
	}
}

// unfinished returns the records with something left to do, except those that
// a later transfer went on with.
func unfinished(l []transfer.Record) []transfer.Record {
	later := map[string]bool{}
	for _, r := range l {
		later[r.Continues] = true
	}
	return slices.DeleteFunc(slices.Clone(l), func(r transfer.Record) bool {
		if later[r.ID] || r.Running {
			return true
		}
		for n := range r.Places {
			if r.Open(n) {
				return false
			}
		}
		return true
	})
}

// link is a server that DAST is logged in to for a transfer.
type link struct {
	remote.Server
	client *remote.Client
	far    transfer.Far
	auth   *used // only in memory, for new attempts after a lost connection
	scp    bool
}

func (a *App) openFar(ctx context.Context, c *remote.Client, scp bool) (transfer.Far, error) {
	if scp {
		return transfer.OpenSCP(ctx, c)
	}
	return transfer.OpenSFTP(ctx, c)
}

func (a *App) dial(l *link) transfer.Dial {
	return func(ctx context.Context) (transfer.Far, error) {
		ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
		defer cancel()
		c, err := a.hosts().Connect(ctx, l.Server, l.auth.auth)
		if err != nil {
			return nil, err
		}
		f, err := a.openFar(ctx, c, l.scp)
		if err != nil {
			c.Close()
			return nil, err
		}
		return f, nil
	}
}

func hangUp(l []*link) {
	for _, x := range l {
		x.client.Close()
	}
}

// askServers lets the user choose servers.
func (a *App) askServers(title string) []remote.Server {
	book, ok := load(a, "Reading", func(context.Context) ([]remote.Server, error) { return a.book().Load() })
	if !ok {
		return nil
	}
	var chosen []remote.Server
	if len(book) > 0 {
		items := make([]ui.Item, len(book)+1)
		for i, s := range book {
			items[i] = ui.Item{Label: s.Alias, Detail: s.String()}
		}
		items[len(book)] = ui.Item{Label: "Another server", Detail: "not in the list"}
		on, ok := a.UI.Checklist(title, "Switch on one or several servers.", items, make([]bool, len(items)))
		if !ok {
			return nil
		}
		for i, s := range book {
			if on[i] {
				chosen = append(chosen, s)
			}
		}
		if len(chosen) == 0 && !on[len(book)] {
			a.message("No server", "Switch on at least one server.")
			return nil
		}
		if !on[len(book)] {
			return chosen
		}
	}
	s, ok := a.askServer(remote.Server{Port: 22}, false)
	if !ok {
		return nil
	}
	return append(chosen, s)
}

// connectAll logs in to all servers before anything starts. Servers that do
// not work can be left out.
func (a *App) connectAll(servers []remote.Server, scp bool) ([]*link, bool) {
	var out []*link
	done := false
	defer func() {
		if !done {
			hangUp(out)
		}
	}()
	book, _ := a.book().Load()
	var before *used
	for n, s := range servers {
		saved := slices.ContainsFunc(book, func(b remote.Server) bool { return b.Alias == s.Alias && b.String() == s.String() })
		if l, ok := a.connectOne(s, saved, scp, before); ok {
			out, before = append(out, l), l.auth
			continue
		}
		if n == len(servers)-1 && len(out) == 0 {
			return nil, false
		}
		if len(servers) > 1 {
			if k, ok := a.UI.Menu(s.Alias+" is not connected", "", []ui.Item{{Label: "Go on without " + s.Alias}}, "Cancel everything"); !ok || k != 0 {
				return nil, false
			}
		}
	}
	done = len(out) > 0
	return out, done
}

func (a *App) connectOne(s remote.Server, saved, scp bool, before *used) (*link, bool) {
	if !a.identify(&s) {
		return nil, false
	}
	c, how, ok := a.login(&s, saved, before)
	if !ok {
		return nil, false
	}
	l := &link{Server: s, client: c, auth: how, scp: scp}
	var err error
	a.UI.Busy("Starting the file transfer with "+s.Host, func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
		defer cancel()
		l.far, err = a.openFar(ctx, c, scp)
	})
	if errors.Is(err, transfer.ErrNoSFTP) {
		if _, ok := a.UI.Menu("No SFTP on "+s.Alias, "The server does not offer SFTP. The older SCP protocol can be used instead: the files are checked in the same way, but an interrupted file starts from the beginning.",
			[]ui.Item{{Label: "Use SCP"}}, "Cancel"); !ok {
			c.Close()
			return nil, false
		}
		l.scp = true
		l.far, ok = online(a, "Starting SCP", func(ctx context.Context) (transfer.Far, error) { return a.openFar(ctx, c, true) })
		if !ok {
			c.Close()
		}
		return l, ok
	}
	if err != nil {
		c.Close()
		a.message("Not possible", err.Error())
		return nil, false
	}
	return l, true
}

// The answers for existing files, in words.
var existing = []struct {
	label string
	value transfer.Exist
}{{"skip", transfer.Skip}, {"keep old", transfer.Keep}, {"replace", transfer.Replace}}

func existLabel(e transfer.Exist) string {
	for _, x := range existing {
		if x.value == e {
			return x.label
		}
	}
	return string(e)
}

// askOptions asks how to copy. A single source may get a new name.
func (a *App) askOptions(single bool) (o transfer.Options, name string, ok bool) {
	var labels []string
	for _, e := range existing {
		labels = append(labels, e.label)
	}
	yn := []string{"yes", "no"}
	f := []ui.Field{
		{Label: "Existing files", Value: labels[0], Options: labels, Help: "skip leaves them alone; keep old replaces them, but the old version stays next to the new one"},
		{Label: "Check with SHA-256", Value: "yes", Options: yn},
		{Label: "Keep permissions", Value: "no", Options: yn},
		{Label: "Keep dates", Value: "no", Options: yn},
		{Label: "Protocol", Value: "SFTP", Options: []string{"SFTP", "SCP"}, Help: "SFTP is better; SCP is for servers that have nothing else"},
	}
	if single {
		f = append(f, ui.Field{Label: "New name", Help: "empty keeps the name"})
	}
	v, ok := a.UI.Form("How to copy", "", f)
	if !ok {
		return o, "", false
	}
	for _, e := range existing {
		if e.label == v[0] {
			o.Exist = e.value
		}
	}
	o.Verify, o.Mode, o.Times, o.SCP = v[1] == "yes", v[2] == "yes", v[3] == "yes", v[4] == "SCP"
	if single {
		name = v[5]
	}
	return o, name, true
}

func (a *App) upload() {
	near := &transfer.Local{HomeDir: a.Home}
	sources, ok := a.browse("Upload: what?", near, true)
	if !ok {
		return
	}
	servers := a.askServers("Upload: where to?")
	if len(servers) == 0 {
		return
	}
	o, name, ok := a.askOptions(len(sources) == 1)
	if !ok {
		return
	}
	links, ok := a.connectAll(servers, o.SCP)
	if !ok {
		return
	}
	defer hangUp(links)
	var bases []string
	if len(links) == 1 {
		if bases, ok = a.browse("Upload: into which directory on "+links[0].Alias+"?", links[0].far, false); !ok {
			return
		}
	} else {
		v, ok := a.UI.Form("Upload: into which directory?", "The same path is used on all servers.", []ui.Field{{Label: "Directory", Value: "~", Help: "~ is your home directory there",
			Check: func(s string) error { _, err := transfer.Resolve("/", s); return err }}})
		if !ok {
			return
		}
		for _, l := range links {
			b, _ := transfer.Resolve(l.far.Home(), v[0]) // checked by the form
			bases = append(bases, b)
		}
	}
	jobs := make([]transfer.Job, len(links))
	for i := range links {
		jobs[i] = transfer.Job{Upload: true, Sources: sources, Base: bases[i], Rename: name, Options: o}
	}
	a.copyFiles(links, jobs, nil)
}

func (a *App) download() {
	servers := a.askServers("Download: where from?")
	if len(servers) == 0 {
		return
	}
	links, ok := a.connectAll(servers, false)
	if !ok {
		return
	}
	defer hangUp(links)
	title := "Download: what?"
	if len(links) > 1 {
		title = "Download: what? The same paths are used on all servers. Shown: " + links[0].Alias
	}
	sources, ok := a.browse(title, links[0].far, true)
	if !ok {
		return
	}
	dir, ok := a.browse("Download: into which directory here?", &transfer.Local{HomeDir: a.Home}, false)
	if !ok {
		return
	}
	o, name, ok := a.askOptions(len(sources) == 1)
	if !ok {
		return
	}
	jobs, taken := make([]transfer.Job, len(links)), map[string]bool{}
	for i, l := range links {
		if o.SCP && !l.scp {
			if l.far, ok = online(a, "Starting SCP", func(ctx context.Context) (transfer.Far, error) { return a.openFar(ctx, l.client, true) }); !ok {
				return
			}
			l.scp = true
		}
		base := dir[0]
		if len(links) > 1 {
			base = path.Join(base, transfer.FolderName(l.Alias, taken))
		}
		jobs[i] = transfer.Job{Sources: sources, Base: base, Rename: name, Options: o}
	}
	a.copyFiles(links, jobs, nil)
}

// resume goes on with an earlier transfer.
func (a *App) resume(open []transfer.Record) {
	if len(open) == 0 {
		a.message("Nothing to continue", "All transfers are complete.")
		return
	}
	items := make([]ui.Item, len(open))
	for i, r := range open {
		items[i] = a.recordItem(r)
	}
	n, ok := a.UI.Menu("Continue or retry", "Files that arrived are not copied again. Interrupted files go on where they stopped, unless they changed.", items, "Back")
	if !ok {
		return
	}
	r := open[n]
	book, _ := a.book().Load()
	var servers []remote.Server
	var places []int
	for k, p := range r.Places {
		if !r.Open(k) {
			continue
		}
		s := remote.Server{Alias: p.Label, Host: p.Host, Port: p.Port, User: p.User}
		for _, b := range book {
			if b.String() == s.String() {
				s = b
			}
		}
		if err := s.Validate(); err != nil {
			a.message("Not possible", "The record is damaged: "+err.Error())
			return
		}
		servers, places = append(servers, s), append(places, k)
	}
	links, ok := a.connectAll(servers, r.Options.SCP)
	if !ok {
		return
	}
	defer hangUp(links)
	var sources []string
	for _, s := range r.Sources {
		sources = append(sources, string(s))
	}
	jobs, old := make([]transfer.Job, len(links)), &earlier{id: r.ID}
	for i, l := range links {
		k := places[slices.IndexFunc(servers, func(s remote.Server) bool { return s.String() == l.String() })]
		jobs[i] = transfer.Job{Upload: r.Upload, Sources: sources, Base: string(r.Places[k].Base), Rename: string(r.Rename), Options: r.Options}
		old.files = append(old.files, r.Earlier(k))
	}
	a.copyFiles(links, jobs, old)
}

// earlier is the transfer that a new one goes on with.
type earlier struct {
	id    string
	files []map[string]transfer.Finished
}

// copyFiles examines, asks, copies and shows the result.
func (a *App) copyFiles(links []*link, jobs []transfer.Job, old *earlier) {
	plans := make([]*transfer.Plan, 0, len(jobs))
	var failed []string
	var used []*link
	cancelled := false
	status := ui.Status{Line: "Comparing both sides ...", Doc: ui.Document{Title: "Comparing both sides", Blocks: []ui.Block{{Notes: []string{"nothing is changed yet"}}}}}
	a.UI.Progress(func() ui.Status { return status }, func(ctx context.Context) {
		for i, j := range jobs {
			l := links[i]
			j.Options.SCP = l.scp
			near := &transfer.Local{HomeDir: a.Home}
			if !j.Upload {
				near.Base = j.Base
			}
			var done map[string]transfer.Finished
			if old != nil {
				done = old.files[i]
			}
			p, err := transfer.Make(ctx, j, l.String(), near, l.far, done)
			switch {
			case ctx.Err() != nil:
				cancelled = true
				return
			case err != nil:
				failed = append(failed, l.Alias+": "+err.Error())
			default:
				plans, used = append(plans, p), append(used, l)
			}
		}
	})
	if cancelled {
		a.message("Cancelled", "Nothing was changed.")
		return
	}
	if len(plans) == 0 {
		a.message("Not possible", failed...)
		return
	}
	doc, work := a.transferPlan(plans, used, failed)
	if a.DryRun || !work {
		if doc.Title = "Nothing to do"; work {
			doc.Title = "Dry run - this would happen"
		}
		a.UI.Show(doc)
		return
	}
	if _, ok := a.UI.Confirm(doc, "Copy", ""); !ok {
		return
	}
	a.carryOut(plans, used, old)
}

// sample shortens a list for the screen.
func sample(b *ui.Block, label string, l []string) {
	for i, s := range l {
		if i == listed {
			b.Add("", "and %d more", len(l)-i)
			return
		}
		if i > 0 {
			label = ""
		}
		b.Add(label, "%s", s)
	}
}

func notes(l []transfer.Note, between string) (out []string) {
	for _, n := range l {
		out = append(out, n.Path+between+n.Text)
	}
	return out
}

func (a *App) transferPlan(plans []*transfer.Plan, links []*link, failed []string) (doc ui.Document, work bool) {
	doc.Title = "Please confirm"
	for i, p := range plans {
		l := links[i]
		b := ui.Block{Heading: l.Alias}
		if p.Upload {
			b.Add("Upload to", "%s:%s", l.Server, p.Base)
		} else {
			b.Add("Download to", "%s", p.Base)
			b.Add("From", "%s", l.Server)
		}
		if p.NewBase {
			b.Add("", "this directory will be created")
		}
		sample(&b, "Source", p.Sources)
		if p.Rename != "" {
			b.Add("New name", "%s", p.Rename)
		}
		b.Add("To copy", "%d files, %s", p.Files, ui.Bytes(uint64(p.Bytes)))
		if p.FreeKnown {
			b.Add("Free there", "%s", ui.Bytes(p.Free))
		} else if p.Files > 0 {
			b.Add("Free there", "not known")
		}
		if p.Earlier > 0 {
			b.Add("Copied before", "%d files", p.Earlier)
		}
		if p.Existing > 0 {
			b.Add("Left alone", "%d files, because they exist there", p.Existing)
		}
		var l2 []string
		for _, r := range p.Replacing() {
			l2 = append(l2, path.Join(p.Base, r.Target))
		}
		label := "REPLACED"
		if p.Options.Exist == transfer.Keep {
			label = "Replaced, old version kept"
		}
		sample(&b, label, l2)
		sample(&b, "Changes owner", notes(p.Foreign, " "))
		sample(&b, "Link, copied is", notes(p.Links, " -> "))
		sample(&b, "Left out", notes(p.Skipped, ": "))
		check := "SHA-256 of every file"
		if !p.Options.Verify {
			check = "off, only sizes are compared"
		}
		b.Add("Check", "%s", check)
		keep := "new files get the usual permissions and the present date"
		switch {
		case p.Options.Mode && p.Options.Times:
			keep = "permissions and dates are kept"
		case p.Options.Mode:
			keep = "permissions are kept"
		case p.Options.Times:
			keep = "dates are kept"
		}
		b.Add("Attributes", "%s", keep)
		b.Add("Protocol", "%s", p.Protocol)
		b.Notes = append(b.Notes, p.Warnings...)
		if !p.Upload && a.Root {
			b.Notes = append(b.Notes, "DAST runs as root, so the files will belong to root")
		}
		doc.Blocks = append(doc.Blocks, b)
		work = work || !p.Empty()
	}
	if len(failed) > 0 {
		b := ui.Block{Heading: "Not possible"}
		sample(&b, "Server", failed)
		doc.Blocks = append(doc.Blocks, b)
	}
	return doc, work
}

func (a *App) carryOut(plans []*transfer.Plan, links []*link, old *earlier) {
	run := &transfer.Run{Plans: plans, Parallel: a.Config.Parallel}
	head := transfer.Header{Started: time.Now().UTC().Truncate(time.Second), Upload: plans[0].Upload, Rename: transfer.Name(plans[0].Rename), Options: plans[0].Options}
	for _, s := range plans[0].Sources {
		head.Sources = append(head.Sources, transfer.Name(s))
	}
	if old != nil {
		head.Continues = old.id
	}
	var files int
	var size int64
	for i, p := range plans {
		l := links[i]
		run.Dials = append(run.Dials, a.dial(l))
		head.Places = append(head.Places, transfer.Place{Label: l.Alias, User: l.User, Host: l.Host, Port: l.Port, Base: transfer.Name(p.Base), Planned: p.Files + p.Earlier, Bytes: p.Bytes})
		files, size = files+p.Files, size+p.Bytes
	}
	w, err := a.history().Begin(head)
	if err != nil {
		a.message("Not started", "The history cannot be written: "+err.Error())
		return
	}
	for i, p := range plans {
		for _, it := range p.Items {
			if !it.Dir && it.State == transfer.Done {
				w.File(i, it) // so that this record is complete by itself
			}
		}
	}
	run.Finished = func(p *transfer.Plan, it *transfer.Item) {
		if !it.Dir {
			w.File(slices.Index(plans, p), it)
		}
		if it.State == transfer.Failed {
			a.Log.Warn("file not copied", "category", logging.Transfer, "server", p.Label, "file", it.Source, "error", it.Error)
		}
	}
	a.Log.Info("transfer started", "category", logging.Transfer, "id", w.ID, "upload", head.Upload, "servers", len(plans), "files", files, "bytes", size)
	run.Prepare()
	start := time.Now()
	stopped := false
	func() {
		// Also when the user quits, the record is closed.
		defer func() {
			if err := w.End(); err != nil {
				a.Log.Error("history not written", "category", logging.Transfer, "error", err)
			}
			a.Log.Info("transfer ended", "category", logging.Transfer, "id", w.ID, "cancelled", stopped, "seconds", int(time.Since(start).Seconds()))
		}()
		a.UI.Progress(func() ui.Status { return progress(plans, links, run.Progress(), time.Since(start)) }, func(ctx context.Context) {
			run.Do(ctx)
			stopped = ctx.Err() != nil
		})
	}()
	defer run.Close()
	if n := run.Parts(); stopped && n > 0 {
		k, ok := a.UI.Menu("Cancelled", fmt.Sprintf("%d files are incomplete. They are stored under temporary names (.dast-*.part) and can be continued later.", n),
			[]ui.Item{{Label: "Keep them", Detail: "to continue later"}, {Label: "Delete them"}}, "Keep them")
		if ok && k == 1 {
			left, _ := online(a, "Deleting", func(ctx context.Context) ([]string, error) { return run.Discard(ctx), nil })
			if len(left) > 0 {
				a.message("Not deleted", left...)
			}
		}
	}
	a.UI.Show(transferResult(plans, links, time.Since(start)))
}

// progress describes a running transfer.
func progress(plans []*transfer.Plan, links []*link, now []transfer.Progress, since time.Duration) ui.Status {
	var files, done int
	var size, have, sent int64
	s := ui.Status{Doc: ui.Document{Title: "Copying"}}
	var blocks []ui.Block
	for i, p := range plans {
		t := now[i]
		files, done, size, have, sent = files+p.Files, done+t.Files, size+p.Bytes, have+t.Bytes, sent+t.Sent
		b := ui.Block{Heading: links[i].Alias}
		b.Add("Files", "%d of %d", t.Files, p.Files)
		b.Add("Size", "%s of %s  %s", ui.Bytes(uint64(max(0, t.Bytes))), ui.Bytes(uint64(p.Bytes)), bar(t.Bytes, p.Bytes))
		if t.Failed > 0 {
			b.Add("Not copied", "%d", t.Failed)
		}
		if t.State != "" {
			b.Add("State", "%s", t.State)
		}
		for k, f := range t.Now {
			label := "Now"
			if k > 0 {
				label = ""
			}
			b.Add(label, "%s", f)
		}
		blocks = append(blocks, b)
	}
	var all ui.Block
	speed := float64(sent) / max(since.Seconds(), 0.5)
	all.Add("Files", "%d of %d", done, files)
	all.Add("Size", "%s of %s", ui.Bytes(uint64(max(0, have))), ui.Bytes(uint64(size)))
	all.Add("Speed", "%s/s", ui.Bytes(uint64(speed)))
	left := "-"
	if speed > 0 && since > 2*time.Second {
		left = duration(time.Duration(float64(size-have) / speed * float64(time.Second)))
	}
	all.Add("Time left", "%s", left)
	s.Doc.Blocks = append([]ui.Block{all}, blocks...)
	s.Line = fmt.Sprintf("%d of %d files, %s of %s, %s/s, %s left", done, files, ui.Bytes(uint64(max(0, have))), ui.Bytes(uint64(size)), ui.Bytes(uint64(speed)), left)
	for i, t := range now {
		if t.State != "" {
			s.Line += "; " + links[i].Alias + ": " + t.State
		}
	}
	return s
}

func bar(n, all int64) string {
	const w = 20
	k := w
	if all > 0 {
		k = int(min(max(n, 0), all) * w / all)
	}
	return "[" + strings.Repeat("#", k) + strings.Repeat(".", w-k) + "]"
}

func transferResult(plans []*transfer.Plan, links []*link, took time.Duration) ui.Document {
	doc := ui.Document{Title: "Done"}
	for i, p := range plans {
		var ok, verified, bad int
		var size int64
		var why []string
		for _, it := range p.Items {
			switch {
			case it.State == transfer.Failed || it.State == transfer.Stopped:
				if !it.Dir {
					bad++
				}
				why = append(why, it.Source+": "+it.Error)
			case it.Dir || it.State != transfer.Done:
			default:
				ok++
				size += it.Size
				if it.Verified {
					verified++
				}
			}
		}
		b := ui.Block{Heading: links[i].Alias}
		b.Add("Target", "%s", p.Base)
		b.Add("Complete", "%d files, %s", ok, ui.Bytes(uint64(size)))
		switch {
		case ok == 0:
		case verified == ok:
			b.Add("Check", "all files are identical (SHA-256)")
		default:
			b.Add("Check", "%d files identical (SHA-256), %d not verified", verified, ok-verified)
		}
		if p.Existing > 0 {
			b.Add("Left alone", "%d files that exist there", p.Existing)
		}
		if len(p.Skipped) > 0 {
			sample(&b, "Left out", notes(p.Skipped, ": "))
		}
		if bad > 0 || len(why) > 0 {
			doc.Title = "NOT everything was copied"
			b.Add("NOT copied", "%d files", bad)
			sample(&b, "Reasons", why)
			b.Notes = append(b.Notes, "use \"Continue or retry\" to copy what is missing")
		}
		doc.Blocks = append(doc.Blocks, b)
	}
	doc.Blocks = append(doc.Blocks, ui.Block{Facts: []ui.Fact{{Label: "Time", Value: duration(took)}}})
	return doc
}

func (a *App) recordItem(r transfer.Record) ui.Item {
	var where []string
	for _, p := range r.Places {
		where = append(where, p.Label)
	}
	way := "from "
	if r.Upload {
		way = "to "
	}
	it := ui.Item{Label: r.Started.Local().Format("2006-01-02 15:04:05"), Detail: way + strings.Join(where, ", ") + ": " + path.Base(string(r.Sources[0]))}
	if len(r.Sources) > 1 {
		it.Detail += fmt.Sprintf(" and %d more", len(r.Sources)-1)
	}
	it.Detail += "  (" + recordState(r) + ")"
	return it
}

func recordState(r transfer.Record) string {
	done, planned := 0, 0
	for k, p := range r.Places {
		done, planned = done+r.Count(k, transfer.Done), planned+p.Planned
	}
	switch {
	case r.Running:
		return "running"
	case done >= planned:
		return "complete"
	}
	return fmt.Sprintf("%d of %d files", done, planned)
}

func (a *App) past(l []transfer.Record) {
	for {
		if len(l) == 0 {
			a.message("History", "There are no transfers yet.")
			return
		}
		items := make([]ui.Item, len(l))
		for i, r := range l {
			items[i] = a.recordItem(r)
		}
		n, ok := a.UI.Menu("History", "The last transfers. Passwords and the content of files are never stored.", items, "Back")
		if !ok {
			return
		}
		r := l[n]
		k, ok := a.UI.Menu(items[n].Label, items[n].Detail, []ui.Item{{Label: "Details"}, {Label: "Delete from the history", Detail: "the files stay"}}, "Back")
		switch {
		case !ok:
		case k == 0:
			a.UI.Show(recordDocument(r))
		case a.own("Delete the record of "+items[n].Label, "Delete", "", nil, func() error { return a.history().Delete(r.ID) }):
			l = slices.Delete(slices.Clone(l), n, n+1)
		}
	}
}

func recordDocument(r transfer.Record) ui.Document {
	var b ui.Block
	b.Add("Started", "%s", r.Started.Local().Format("2006-01-02 15:04:05"))
	end := "not known, DAST was ended"
	if r.Running {
		end = "still running"
	} else if !r.Ended.IsZero() {
		end = r.Ended.Local().Format("2006-01-02 15:04:05")
	}
	b.Add("Ended", "%s", end)
	b.Add("Result", "%s", recordState(r))
	var l []string
	for _, s := range r.Sources {
		l = append(l, string(s))
	}
	sample(&b, "Source", l)
	b.Add("Existing files", "%s", existLabel(r.Options.Exist))
	doc := ui.Document{Title: "Transfer", Blocks: []ui.Block{b}}
	for k, p := range r.Places {
		t := ui.Block{Heading: p.Label, Headers: []string{"State", "Size", "File", "SHA-256", "Remark"}}
		way := "Download from"
		if r.Upload {
			way = "Upload to"
		}
		t.Add(way, "%s@%s port %d", p.User, p.Host, p.Port)
		t.Add("Directory", "%s", p.Base)
		for _, f := range r.Files {
			if f.Place != k {
				continue
			}
			if len(t.Rows) == 1000 {
				t.Notes = append(t.Notes, "only the first 1000 files are shown")
				break
			}
			remark := f.Error
			if f.State == transfer.Done && !f.Verified {
				remark = "not verified"
			}
			t.Rows = append(t.Rows, []string{string(f.State), ui.Bytes(uint64(max(0, f.Size))), string(f.Target), orDash(f.Sum), remark})
		}
		doc.Blocks = append(doc.Blocks, t)
	}
	return doc
}

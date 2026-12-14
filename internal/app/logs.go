package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/journal"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

const notEverySecret = "DAST hides passwords, tokens and keys that have a known form. It cannot know every secret, so read a text before you give it away."

// diagnostics shows the messages of the whole computer.
func (a *App) diagnostics() {
	for {
		v := journal.Look(a.env())
		missing := map[string]string{}
		for _, s := range v.States {
			missing[s.ID] = s.Missing
		}
		var m menuItems
		m.add("Errors since the last start", "of the whole computer", func() {
			a.messages("Errors since the last start", journal.Params{Category: journal.System, Since: journal.SinceStart, Level: journal.Errors, Lines: 1000})
		})
		for _, c := range journal.Categories {
			if c.ID == journal.Cockpit {
				continue // has its own screen
			}
			detail := c.Help
			if s := missing[c.ID]; s != "" {
				detail = s
			}
			m.add(c.Label, detail, func() { a.category(c.Label, journal.Params{Category: c.ID}) })
		}
		if v.Journal {
			m.add("One service", "by its name", func() {
				f, ok := a.UI.Form("Messages of a service", "", []ui.Field{{Label: "Service", Value: "", Help: "for example cron or NetworkManager", Check: func(s string) error {
					if strings.TrimSpace(s) == "" {
						return errors.New("write the name of a service")
					}
					return nil
				}}})
				if ok {
					name := strings.TrimSpace(f[0])
					a.category("Service "+name, journal.Params{Name: name})
				}
			})
		}
		m.add("Changes made with DAST", "what was changed, when and by whom", a.logs)
		intro := "Messages of this computer, from the journal of systemd and from log files. These screens only read."
		if !v.Journal {
			intro = "Messages of this computer, from log files: there is no systemd journal here. These screens only read."
		}
		if !a.choose("Logs & Diagnostics", intro, m) {
			return
		}
	}
}

// category shows messages of one kind.
func (a *App) category(title string, p journal.Params) {
	for {
		var m menuItems
		q := p
		m.add("The last messages", "", func() {
			q.Lines = 300
			a.messages(title, q)
		})
		m.add("Errors since the last start", "", func() {
			q.Lines, q.Since, q.Level = 1000, journal.SinceStart, journal.Errors
			a.messages(title+": errors since the last start", q)
		})
		m.add("Filter", "by time, level or text", func() {
			if q, ok := a.askMessages(title, p); ok {
				a.messages(title, q)
			}
		})
		m.add("Follow", "shows new messages as they come", func() { a.follow(journal.FollowID, p) })
		if !a.choose(title, "", m) {
			return
		}
	}
}

var (
	sinceLabels = []string{"the last start", "the last hour", "the last day", "the last week", "before the last start", "the beginning"}
	sinceValues = []string{journal.SinceStart, journal.SinceHour, journal.SinceDay, journal.SinceWeek, journal.SincePrevious, ""}
	levelLabels = []string{"all", "warnings and errors", "only errors"}
	levelValues = []string{"", journal.Warnings, journal.Errors}
)

func (a *App) askMessages(title string, p journal.Params) (journal.Params, bool) {
	f, ok := a.UI.Form(title, "", []ui.Field{
		{Label: "Since", Value: sinceLabels[0], Options: sinceLabels, Help: "\"before the last start\" shows what happened before the computer was started last"},
		{Label: "Level", Value: levelLabels[0], Options: levelLabels},
		{Label: "Contains", Value: "", Help: "capital and small letters are the same", Check: func(s string) error {
			if len(s) > 200 {
				return errors.New("write at most 200 letters")
			}
			return nil
		}},
		{Label: "Messages", Value: "1000", Help: fmt.Sprintf("the newest ones, at most %d", journal.MaxLines), Check: validation.IntRange(1, journal.MaxLines)}})
	if !ok {
		return p, false
	}
	p.Since, p.Level, p.Text = sinceValues[slices.Index(sinceLabels, f[0])], levelValues[slices.Index(levelLabels, f[1])], f[2]
	p.Lines, _ = strconv.Atoi(f[3])
	return p, true
}

// messages shows what was found and offers to save it.
func (a *App) messages(title string, p journal.Params) {
	l, ok := query[journal.Log](a, journal.ReadID, p)
	if !ok {
		return
	}
	a.addOwn(&l, p)
	b := ui.Block{Headers: []string{"Time", "Level", "From", "Message"}}
	for _, x := range l.Lines {
		stamp := ""
		if !x.Time.IsZero() {
			stamp = x.Time.Local().Format("2006-01-02 15:04:05")
		}
		b.Rows = append(b.Rows, []string{stamp, journal.LevelName(x.Level), x.Source, x.Text})
	}
	n := ui.Block{Heading: "Notes", Notes: l.Notes}
	if len(l.Lines) == 0 {
		n.Notes = append(n.Notes, "there are no such messages")
	} else {
		n.Notes = append(n.Notes, fmt.Sprintf("%d messages, the newest first", len(l.Lines)))
	}
	if l.Hidden > 0 {
		n.Notes = append(n.Notes, fmt.Sprintf("something was hidden in %d messages", l.Hidden))
	}
	n.Notes = append(n.Notes, notEverySecret)
	blocks := []ui.Block{n}
	if len(b.Rows) > 0 {
		blocks = []ui.Block{b, n}
	}
	doc := ui.Document{Title: title, Blocks: blocks}
	a.UI.Show(doc)
	for len(l.Lines) > 0 {
		var m menuItems
		m.add("Show them again", "", func() { a.UI.Show(doc) })
		m.add("Save as a text file", "that only you can read", func() { a.saveMessages(l) })
		if !a.choose(title, fmt.Sprintf("%d messages were found.", len(l.Lines)), m) {
			return
		}
	}
}

// addOwn adds what only this person's files hold. It is read without
// administrator rights.
func (a *App) addOwn(l *journal.Log, p journal.Params) {
	switch p.Category {
	case journal.Sessions:
		o, err := journal.OwnSession(a.env(), a.Home, p)
		if err != nil {
			o.Notes = append(o.Notes, "your own session: "+err.Error())
		}
		l.Merge(o, p.Lines)
	case journal.SCP:
		level := map[string]string{journal.Errors: "error", journal.Warnings: "warn"}[p.Level]
		es, _, err := logging.Read(a.UserLog, logging.Filter{Category: logging.Transfer, Level: level, Text: p.Text, Max: p.Lines})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			l.Notes = append(l.Notes, "the log of your own transfers cannot be read: "+err.Error())
		}
		var o journal.Log
		from, to, _ := journal.Times(a.env(), p.Since)
		for _, e := range es {
			if e.Time.Before(from) || !to.IsZero() && !e.Time.Before(to) {
				continue
			}
			n := map[string]int{"error": 3, "warn": 4, "debug": 7}[strings.ToLower(e.Level)]
			if n == 0 {
				n = 6
			}
			o.Lines = append(o.Lines, journal.Line{Time: e.Time, Level: n, Source: "DAST", Text: ui.Clean(journal.Mask(e.Message + " " + e.Detail()))})
		}
		l.Merge(o, p.Lines)
	}
}

// env is for what needs no administrator rights.
func (a *App) env() *operation.Env {
	return &operation.Env{FS: a.Host.FS, Run: a.Host.Run, Now: time.Now}
}

func (a *App) saveMessages(l journal.Log) {
	dir := a.Home
	if dir == "" {
		dir = "/root"
	}
	f, ok := a.UI.Form("Save the messages", notEverySecret, []ui.Field{{Label: "File", Value: path.Join(dir, "messages-"+time.Now().Format("20060102-150405")+".txt"), Check: validation.AbsPath}})
	if !ok {
		return
	}
	var b strings.Builder
	for _, x := range slices.Backward(l.Lines) {
		b.WriteString(journal.Format(x, "2006-01-02 15:04:05") + "\n")
	}
	if err := writeNewMode(a.Host.FS.Host(f[0]), []byte(b.String()), 0o600); err != nil {
		a.message("Not saved", err.Error())
		return
	}
	a.message("Saved", fmt.Sprintf("%d messages are in %s, the oldest first. Only you can read the file.", len(l.Lines), f[0]))
}

// follow runs an operation that shows something until the person ends it.
func (a *App) follow(id string, params any) {
	b, err := json.Marshal(params)
	if err != nil {
		a.message("Internal error", err.Error())
		return
	}
	a.UI.Suspend(func() { fmt.Fprintln(os.Stderr, "New messages appear here as they come. Ctrl-C ends this.") })
	r, err := a.call(permissions.Request{Action: permissions.ActionExecute, Operation: id, Params: b, Follow: true})
	switch {
	case err != nil:
		a.message("Not available", err.Error())
	case r.Outcome.Error != "":
		a.message("Not available", r.Outcome.Error)
	}
}

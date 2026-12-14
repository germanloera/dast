package journal

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// Operation IDs.
const (
	ReadID   = "journal.read"
	FollowID = "journal.follow"
)

// Registry returns the operations of this package. All of them only read.
func Registry() operation.Registry {
	return operation.Registry{
		ReadID:   operation.Build(func(p Params) operation.Operation { return &read{p: p} }),
		FollowID: operation.Build(func(p Params) operation.Operation { return &follow{p: p} }),
	}
}

// Times and levels of Params.
const (
	SinceStart    = "start"
	SincePrevious = "previous" // between the last two starts
	SinceHour     = "hour"
	SinceDay      = "day"
	SinceWeek     = "week"

	Errors   = "errors"
	Warnings = "warnings"
)

// MaxLines limits how much is read at once.
const MaxLines = 5000

// Params selects messages.
type Params struct {
	Category string `json:"category,omitempty"`
	// Name is a service instead of a category.
	Name  string `json:"name,omitempty"`
	Since string `json:"since,omitempty"` // empty means everything
	Level string `json:"level,omitempty"` // this level and worse
	Text  string `json:"text,omitempty"`
	Lines int    `json:"lines,omitempty"` // the newest ones

	from, to time.Time
	order    []string
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,200}$`)

func (p *Params) check() error {
	_, ok := Find(p.Category)
	switch {
	case p.Name != "" && p.Category != "":
		return errors.New("choose a category or a service, not both")
	case p.Name != "" && !nameRE.MatchString(p.Name):
		return errors.New("this is not the name of a service")
	case p.Name == "" && !ok:
		return fmt.Errorf("there is no category %q", p.Category)
	case !slices.Contains([]string{"", SinceStart, SincePrevious, SinceHour, SinceDay, SinceWeek}, p.Since),
		!slices.Contains([]string{"", Errors, Warnings}, p.Level), p.Lines < 0, p.Lines > MaxLines, len(p.Text) > 200:
		return errors.New("the filter is out of range")
	}
	if p.Lines == 0 {
		p.Lines = MaxLines
	}
	return nil
}

// Times translates Since. A zero time is no limit.
func Times(env *operation.Env, since string) (from, to time.Time, err error) {
	now := env.Now()
	switch since {
	case SinceHour:
		from = now.Add(-time.Hour)
	case SinceDay:
		from = now.Add(-24 * time.Hour)
	case SinceWeek:
		from = now.Add(-7 * 24 * time.Hour)
	case SinceStart:
		from, err = started(env)
	case SincePrevious:
		to, err = started(env)
	}
	return
}

func (p *Params) times(env *operation.Env, out *Log) {
	var err error
	if p.from, p.to, err = Times(env, p.Since); err != nil {
		out.note("%v, so log files are shown from the beginning", err)
	}
}

// Log is the answer of journal.read, the newest message first.
type Log struct {
	Lines []Line   `json:"lines"`
	Notes []string `json:"notes,omitempty"`
	// Hidden counts messages in which something was masked.
	Hidden int `json:"hidden,omitempty"`
}

func (l *Log) note(f string, args ...any) {
	if s := ui.Clean(fmt.Sprintf(f, args...)); !slices.Contains(l.Notes, s) {
		l.Notes = append(l.Notes, s)
	}
}

func (l *Log) hid(yes bool) {
	if yes {
		l.Hidden++
	}
}

// Merge adds messages from elsewhere and keeps the newest ones.
func (l *Log) Merge(o Log, most int) {
	l.Lines = append(l.Lines, o.Lines...)
	for _, n := range o.Notes {
		l.note("%s", n)
	}
	l.Hidden += o.Hidden
	l.sort(most)
}

func (l *Log) sort(most int) {
	slices.SortStableFunc(l.Lines, func(a, b Line) int { return b.Time.Compare(a.Time) })
	if len(l.Lines) > most {
		l.Lines = l.Lines[:most]
		l.note("only the newest %d messages are shown", most)
	}
}

// Read collects the messages of a category or a service.
func Read(ctx context.Context, env *operation.Env, p Params) (out Log, err error) {
	if err := p.check(); err != nil {
		return out, err
	}
	p.times(env, &out)
	c, _ := Find(p.Category)
	journal := hasJournal(env)
	if p.Name != "" && !journal {
		return out, errors.New("messages of a single service need the journal of systemd, which is not here")
	}
	if journal {
		if err := fromJournal(ctx, env, p, c, &out); err != nil {
			return out, err
		}
	}
	if p.Name == "" {
		fromFiles(env, p, c, journal, &out)
	}
	if c.note != "" {
		out.note("%s", c.note)
	}
	out.sort(p.Lines)
	return out, nil
}

// OwnSession reads what the programs of the person's own desktop wrote. It
// runs with the rights of that person, never as a part of an operation.
func OwnSession(env *operation.Env, home string, p Params) (out Log, err error) {
	if err := p.check(); err != nil {
		return out, err
	}
	p.times(env, &out)
	if home != "" {
		fromFiles(env, p, Category{texts: []text{{glob: home + "/.xsession-errors", always: true}, {glob: home + "/.local/share/sddm/*.log", always: true}}}, true, &out)
	}
	out.sort(p.Lines)
	return out, nil
}

type query struct{}

func (query) Level() operation.Level                         { return operation.ReadOnly }
func (query) Validate(context.Context, *operation.Env) error { return nil }
func (query) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{}, nil
}
func (query) Verify(context.Context, *operation.Env) error           { return nil }
func (query) Rollback(context.Context, *operation.Env, string) error { return nil }

// State is a category on this computer.
type State struct {
	ID, Missing string // Missing is why there may be nothing
}

// View says what this computer has.
type View struct {
	Journal bool
	States  []State
}

// Look says what each category has on this computer.
func Look(env *operation.Env) (v View) {
	v.Journal = hasJournal(env)
	for _, c := range Categories {
		s := State{ID: c.ID, Missing: c.Missing(env.FS, env.Run)}
		if s.Missing == "" && !v.Journal && len(c.textFiles(env, false)) == 0 {
			s.Missing = "there is no systemd journal here, and no log file for this"
		}
		v.States = append(v.States, s)
	}
	return v
}

type read struct {
	query
	p   Params
	out Log
}

func (*read) ID() string                                       { return ReadID }
func (r *read) Validate(context.Context, *operation.Env) error { return r.p.check() }
func (r *read) Result() any                                    { return r.out }
func (r *read) Apply(ctx context.Context, env *operation.Env) (err error) {
	r.out, err = Read(ctx, env, r.p)
	return err
}

// follow shows messages as they come, until the person ends it.
type follow struct {
	query
	p     Params
	count int
}

func (*follow) ID() string                                       { return FollowID }
func (f *follow) Validate(context.Context, *operation.Env) error { return f.p.check() }
func (*follow) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Follow the messages"}, nil
}

// Endless implements operation.Endless.
func (*follow) Endless() {}

// Result implements operation.Resulter.
func (f *follow) Result() any { return f.count }

// Format writes a message as one line.
func Format(l Line, layout string) string {
	stamp := strings.Repeat(" ", len(layout))
	if !l.Time.IsZero() {
		stamp = l.Time.Local().Format(layout)
	}
	mark := "  "
	if l.Level <= maxLevelError {
		mark = "! "
	}
	return stamp + "  " + mark + l.Source + ": " + l.Text
}

func (f *follow) Apply(ctx context.Context, env *operation.Env) error {
	if env.Progress == nil {
		return errors.New("there is no terminal to show the messages")
	}
	c, _ := Find(f.p.Category)
	journal := hasJournal(env)
	if f.p.Name != "" && !journal {
		return errors.New("messages of a single service need the journal of systemd, which is not here")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	show := func(l Line) {
		mu.Lock()
		defer mu.Unlock()
		f.count++
		if _, err := fmt.Fprintln(env.Progress, Format(l, "15:04:05")); err != nil {
			cancel() // nobody reads any more
		}
	}
	var wg sync.WaitGroup
	var errs []error
	failed := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, err)
		cancel()
	}
	if journal {
		f.p.Since, f.p.order = "", []string{"-f", "-n", "10"}
		var seenMu sync.Mutex
		seen := map[string]bool{}
		for _, s := range f.p.sources(c) {
			wg.Go(func() {
				var m masker
				err := entries(ctx, env, f.p.args(s), func(b []byte) bool {
					e, ok := parseEntry(b)
					if !ok {
						return ctx.Err() == nil
					}
					raw := e.Text
					e.Text, e.Source = m.mask(e.who, e.Text), m.mask("", e.Source)
					if s.only != nil && !s.only.MatchString(raw) || !f.p.wants(e.Source+" "+e.Text) {
						return ctx.Err() == nil
					}
					seenMu.Lock()
					twice := seen[e.cursor]
					if len(seen) > 10000 {
						clear(seen)
					}
					seen[e.cursor] = true
					seenMu.Unlock()
					if !twice {
						show(e.Line)
					}
					return ctx.Err() == nil
				})
				if ctx.Err() == nil {
					failed(cmp.Or(err, errors.New("journalctl ended by itself")))
				}
			})
		}
	}
	files := []logFile{}
	if f.p.Name == "" {
		files = slices.DeleteFunc(c.textFiles(env, journal), func(x logFile) bool { return strings.HasSuffix(x.path, ".1") })
	}
	if !journal && len(files) == 0 {
		return errors.New("there is no systemd journal here, and none of the usual log files for this")
	}
	for _, x := range files {
		wg.Go(func() { f.watch(ctx, env, x, show) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// watch shows what is added to a log file, also after it was rotated.
func (f *follow) watch(ctx context.Context, env *operation.Env, x logFile, show func(Line)) {
	var h *os.File
	var part []byte
	var m masker
	open := func(whence int) {
		n, err := os.OpenFile(env.FS.Host(x.path), os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return
		}
		if st, err := n.Stat(); err != nil || !st.Mode().IsRegular() {
			n.Close()
			return
		}
		if h != nil {
			h.Close()
		}
		n.Seek(0, whence)
		h, part = n, nil
	}
	open(io.SeekEnd)
	defer func() {
		if h != nil {
			h.Close()
		}
	}()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if h != nil {
			b, _ := io.ReadAll(io.LimitReader(h, tail))
			part = append(part, b...)
			for {
				i := bytes.IndexByte(part, '\n')
				if i < 0 {
					break
				}
				raw := strings.ToValidUTF8(string(part[:i]), "?")
				part = part[i+1:]
				l, who, _ := parseLine(raw, env.Now())
				if l.Source == "" {
					l.Source = x.path[strings.LastIndexByte(x.path, '/')+1:]
				}
				l.Text, l.Source = m.mask(who, l.Text), m.mask("", l.Source)
				if strings.TrimSpace(raw) != "" && (x.only == nil || x.only.MatchString(raw)) && f.p.wants(l.Source+" "+l.Text) &&
					(f.p.Level == "" || l.Level <= maxLevelError || f.p.Level == Warnings && l.Level <= maxLevelWarning) {
					show(l)
				}
			}
			if len(part) > biggest {
				part = nil
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now, err := env.FS.Lstat(x.path)
		if err != nil {
			continue
		}
		if h == nil {
			open(io.SeekStart)
			continue
		}
		at, _ := h.Seek(0, io.SeekCurrent)
		if st, err := h.Stat(); err != nil || !os.SameFile(st, now) && at >= st.Size() || now.Size() < at && os.SameFile(st, now) {
			open(io.SeekStart)
		}
	}
}

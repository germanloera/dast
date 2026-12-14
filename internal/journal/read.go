package journal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/authlog"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
)

// Line is one message.
type Line struct {
	Time   time.Time `json:"time,omitzero"`
	Level  int       `json:"level"` // as in syslog: 0 is the worst, 7 the least
	Source string    `json:"source,omitempty"`
	Text   string    `json:"text"`
}

// LevelName is the word for a level.
func LevelName(n int) string {
	return [...]string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}[min(max(n, 0), 7)]
}

const (
	maxLevelError   = 3
	maxLevelWarning = 4
	// biggest entry of the journal that is read; the rest of it is dropped.
	biggest = 1 << 20
	// tail is how much of a text file is read, from its end.
	tail = 4 << 20
	// patience limits the search in a large journal.
	patience = 30 * time.Second
)

var fields = "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID"

// entries runs journalctl and gives each line to f until that returns false.
// Tests replace it.
var entries = func(ctx context.Context, env *operation.Env, args []string, f func([]byte) bool) error {
	p, err := env.Run.Look("journalctl")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var errText bytes.Buffer
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stderr = &errText
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	stopped := false
	err = lines(out, func(b []byte) bool {
		stopped = !f(b)
		return !stopped
	})
	cancel()
	werr := cmd.Wait()
	var ee *exec.ExitError
	switch {
	case stopped:
		return nil
	case err != nil:
		return err
	case errors.As(werr, &ee) && ee.ExitCode() > 0 && errText.Len() > 0:
		return &execx.ExitError{Name: "journalctl", Code: ee.ExitCode(), Stderr: errText.String()}
	}
	return nil
}

// lines splits r and cuts what is too long.
func lines(r io.Reader, f func([]byte) bool) error {
	b := bufio.NewReaderSize(r, 64<<10)
	var l []byte
	for {
		part, err := b.ReadSlice('\n')
		if len(l) < biggest {
			l = append(l, part...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if len(l) > 0 && !f(bytes.TrimRight(l, "\n")) {
			return nil
		}
		l = l[:0]
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// entry is a message of the journal.
type entry struct {
	Line
	cursor, who string
}

func parseEntry(b []byte) (e entry, ok bool) {
	var j struct {
		Cursor string          `json:"__CURSOR"`
		Time   string          `json:"__REALTIME_TIMESTAMP"`
		Text   json.RawMessage `json:"MESSAGE"`
		Level  json.RawMessage `json:"PRIORITY"`
		Ident  json.RawMessage `json:"SYSLOG_IDENTIFIER"`
		Comm   json.RawMessage `json:"_COMM"`
		PID    json.RawMessage `json:"_PID"`
	}
	if json.Unmarshal(b, &j) != nil {
		return e, false
	}
	us, err := strconv.ParseInt(j.Time, 10, 64)
	if err != nil {
		return e, false
	}
	e.cursor, e.Time, e.Text, e.Level = j.Cursor, time.UnixMicro(us), value(j.Text), 6
	if n, err := strconv.Atoi(value(j.Level)); err == nil && n >= 0 && n <= 7 {
		e.Level = n
	}
	if e.Source = value(j.Ident); e.Source == "" {
		e.Source = value(j.Comm)
	}
	e.who = e.Source + "/" + value(j.PID)
	return e, true
}

// value reads a field. One that is not text comes as a list of bytes, and one
// that occurs several times as a list of texts.
func value(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n []int
	if json.Unmarshal(raw, &n) == nil {
		b := make([]byte, len(n))
		for i, v := range n {
			b[i] = byte(v)
		}
		return strings.ToValidUTF8(string(b), "?")
	}
	var l []json.RawMessage
	if json.Unmarshal(raw, &l) == nil && len(l) > 0 && len(l) < 100 {
		return value(l[0])
	}
	return ""
}

// args are those of journalctl for a part of the journal.
func (p Params) args(s source) []string {
	out := []string{"--no-pager", "-q", "-o", "json", "--all", fields}
	switch p.Since {
	case SinceStart:
		out = append(out, "-b", "0")
	case SincePrevious:
		out = append(out, "-b", "-1")
	case "":
	default:
		out = append(out, "--since", "@"+strconv.FormatInt(p.from.Unix(), 10))
	}
	switch p.Level {
	case Errors:
		out = append(out, "-p", strconv.Itoa(maxLevelError))
	case Warnings:
		out = append(out, "-p", strconv.Itoa(maxLevelWarning))
	}
	return append(append(out, p.order...), s.match...)
}

func (p Params) wants(s string) bool {
	return p.Text == "" || strings.Contains(strings.ToLower(s), strings.ToLower(p.Text))
}

// sources are the parts of the journal that the parameters select.
func (p Params) sources(c Category) []source {
	if p.Name != "" {
		return []source{units(p.Name)}
	}
	return c.journal
}

func fromJournal(ctx context.Context, env *operation.Env, p Params, c Category, out *Log) error {
	p.order = []string{"-r"}
	seen := map[string]bool{}
	for _, s := range p.sources(c) {
		m := masker{backwards: true}
		n := 0
		ctx, cancel := context.WithTimeout(ctx, patience)
		err := entries(ctx, env, p.args(s), func(b []byte) bool {
			e, ok := parseEntry(b)
			if !ok {
				return true
			}
			// Masked first: a search must not tell whether a secret is there.
			raw, before := e.Text, m.count
			e.Text, e.Source = m.mask(e.who, e.Text), m.mask("", e.Source)
			if s.only != nil && !s.only.MatchString(raw) || !p.wants(e.Source+" "+e.Text) || seen[e.cursor] {
				return true
			}
			seen[e.cursor] = e.cursor != ""
			out.hid(m.count > before)
			out.Lines = append(out.Lines, e.Line)
			n++
			return n < p.Lines
		})
		late := ctx.Err() != nil
		cancel()
		switch {
		case late:
			out.note("The journal is large. The search was ended after %d seconds, so older messages may be missing", int(patience/time.Second))
		case err != nil && p.Since == SincePrevious && strings.Contains(err.Error(), "boot"):
			out.note("The journal holds nothing from before the last start")
			return nil
		case err != nil:
			return err
		}
	}
	return nil
}

// --- text files

var (
	stampRE = []*regexp.Regexp{
		regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)):? ?`),
		regexp.MustCompile(`^(?:(?:Start|End)-Date: |Log (?:started|ended): )?(\d{4}-\d\d-\d\d {1,2}\d\d:\d\d:\d\d)(?:[.,]\d+)?([+-]\d{4})?:? ?`),
		regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) `),
	}
	writerRE = regexp.MustCompile(`^(\S+) ([A-Za-z0-9_./()@-]+(?:\[[0-9]+\])?): (.*)$`)
	badRE    = expr(`\b(?:error|errors|fail(?:ed|ure)?|fatal|critical|panic|segfault|\(EE\)|E:)`)
	oddRE    = expr(`\b(?:warn(?:ing)?|deprecated|timeout|timed out|denied|refused|\(WW\)|W:)`)
)

// parseLine reads a line of a log file. Lines without a time belong to the
// one before.
func parseLine(s string, now time.Time) (l Line, who string, hasTime bool) {
	for i, re := range stampRE {
		m := re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		var t time.Time
		var ok bool
		if i == 1 {
			layout, v := "2006-01-02 15:04:05", strings.Join(strings.Fields(m[1]), " ")
			var err error
			if m[2] != "" {
				t, err = time.Parse(layout+"-0700", v+m[2])
			} else {
				t, err = time.ParseInLocation(layout, v, now.Location())
			}
			ok = err == nil
		} else {
			t, ok = authlog.Stamp(m[1], now)
		}
		if !ok {
			break
		}
		l.Time, hasTime = t, true
		if i != 1 || !strings.Contains(m[0], "-Date") {
			s = s[len(m[0]):]
		}
		if i != 1 {
			if w := writerRE.FindStringSubmatch(s); w != nil {
				who, s = w[2], w[3]
				l.Source, _, _ = strings.Cut(w[2], "[")
			}
		}
		break
	}
	l.Text, l.Level = s, 6
	switch {
	case badRE.MatchString(s):
		l.Level = maxLevelError
	case oddRE.MatchString(s):
		l.Level = maxLevelWarning
	}
	return l, who, hasTime
}

// readTail reads the end of a log file. Some directories in /var/log belong to
// the account of a service, so links are not followed.
func readTail(env *operation.Env, p string) (b []byte, cutOff bool, changed time.Time, err error) {
	h, err := os.OpenFile(env.FS.Host(p), os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, changed, err
	}
	defer h.Close()
	st, err := h.Stat()
	if err != nil {
		return nil, false, changed, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, changed, fmt.Errorf("%s is not a regular file", p)
	}
	if cutOff = st.Size() > tail; cutOff {
		if _, err := h.Seek(-tail, io.SeekEnd); err != nil {
			return nil, false, changed, err
		}
	}
	b, err = io.ReadAll(io.LimitReader(h, tail))
	if i := bytes.IndexByte(b, '\n'); cutOff && i >= 0 {
		b = b[i+1:]
	}
	return b, cutOff, st.ModTime(), err
}

type logFile struct {
	path string
	text
}

// textFiles are the log files of a category on this system, and those that
// were rotated last.
func (c Category) textFiles(env *operation.Env, journal bool) (out []logFile) {
	for _, t := range c.texts {
		if journal && !t.always {
			continue
		}
		for _, p := range env.FS.Glob(t.glob) {
			for _, q := range []string{p + ".1", p} {
				if _, err := env.FS.Lstat(q); err == nil && !slices.ContainsFunc(out, func(x logFile) bool { return x.path == q }) {
					out = append(out, logFile{q, t})
				}
			}
		}
	}
	return
}

func fromFiles(env *operation.Env, p Params, c Category, journal bool, out *Log) {
	now, seen := env.Now(), map[string]string{} // the file in which a line was found first
	files := c.textFiles(env, journal)
	for _, f := range files {
		b, cut, changed, err := readTail(env, f.path)
		if errors.Is(err, fs.ErrPermission) {
			out.note("%s cannot be read without administrator rights", f.path)
			continue
		}
		if err != nil {
			out.note("%s cannot be read: %v", f.path, err)
			continue
		}
		if cut {
			out.note("only the last %d MiB of %s were read", tail>>20, f.path)
		}
		m := masker{}
		var last time.Time
		for _, raw := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			l, who, ok := parseLine(strings.ToValidUTF8(raw, "?"), now)
			if ok {
				last = l.Time
			} else if l.Time = last; last.IsZero() && changed.Before(p.from) {
				continue
			}
			if l.Source == "" {
				l.Source = path.Base(strings.TrimSuffix(f.path, ".1"))
			}
			keep := strings.TrimSpace(raw) != "" && (f.only == nil || f.only.MatchString(raw))
			before := m.count
			l.Text, l.Source = m.mask(who, l.Text), m.mask("", l.Source)
			if !keep || seen[raw] != "" && seen[raw] != f.path || !p.wants(l.Source+" "+l.Text) || !l.Time.IsZero() && (l.Time.Before(p.from) || !p.to.IsZero() && !l.Time.Before(p.to)) ||
				p.Level == Errors && l.Level > maxLevelError || p.Level == Warnings && l.Level > maxLevelWarning {
				continue
			}
			seen[raw] = f.path
			out.hid(m.count > before)
			out.Lines = append(out.Lines, l)
		}
	}
	if len(files) > 0 && p.Level != "" {
		out.note("log files do not record how serious a message is. DAST guesses it from the words")
	}
	if !journal && len(files) == 0 {
		out.note("there is no systemd journal here, and none of the usual log files for this")
	}
}

// started is when the computer started.
func started(env *operation.Env) (time.Time, error) {
	b, err := env.FS.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return time.Unix(n, 0), err
		}
	}
	return time.Time{}, errors.New("the time of the last start is not known")
}

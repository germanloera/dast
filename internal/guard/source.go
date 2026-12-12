package guard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/germanloera/dast/internal/authlog"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// source delivers the messages of the SSH server until ctx ends.
type source interface {
	name() string
	// follow starts with messages after since.
	follow(ctx context.Context, since time.Time, out chan<- message) error
}

// journal reads systemd's journal. It knows by itself which program wrote an
// entry, so no other program can pretend to be the SSH server.
type journal struct{ run execx.Runner }

func (journal) name() string { return "systemd journal" }

func (j journal) follow(ctx context.Context, since time.Time, out chan<- message) error {
	p, err := j.run.Look("journalctl")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, p, append([]string{"--no-pager", "-q", "-f", "-n", "all", "-o", "json", "--output-fields=MESSAGE",
		"--since", "@" + strconv.FormatInt(since.Unix(), 10)}, authlog.Trusted...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	err = readJournal(ctx, r, since, out)
	return errors.Join(err, cmd.Wait(), errors.New("the journal reader ended"))
}

func readJournal(ctx context.Context, r io.Reader, since time.Time, out chan<- message) error {
	s := bufio.NewScanner(r)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		m, ok := parseJournal(s.Bytes())
		if !ok || !m.time.After(since) {
			continue
		}
		select {
		case out <- m:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.Err()
}

func parseJournal(b []byte) (m message, ok bool) {
	var e struct {
		Time    string          `json:"__REALTIME_TIMESTAMP"`
		Message json.RawMessage `json:"MESSAGE"`
	}
	if json.Unmarshal(b, &e) != nil {
		return m, false
	}
	us, err := strconv.ParseInt(e.Time, 10, 64)
	if err != nil {
		return m, false
	}
	m.time = time.UnixMicro(us)
	if json.Unmarshal(e.Message, &m.text) != nil {
		// Text that is not valid UTF-8 comes as a list of bytes.
		var raw []int
		if json.Unmarshal(e.Message, &raw) != nil {
			return m, false
		}
		t := make([]byte, len(raw))
		for i, v := range raw {
			t[i] = byte(v)
		}
		m.text = strings.ToValidUTF8(string(t), "?")
	}
	return m, true
}

// textLog follows /var/log/auth.log where there is no journal. Any local user
// can write lines there that look real, which Status reports.
type textLog struct {
	fs   fsx.FS
	path string
}

func (t textLog) name() string { return t.path }

var textRE = regexp.MustCompile(`^(\S+|[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}) \S+ sshd(?:-session)?\[[0-9]+\]: (.*)$`)

func (t textLog) follow(ctx context.Context, since time.Time, out chan<- message) error {
	var h *os.File
	defer func() {
		if h != nil {
			h.Close()
		}
	}()
	var rest string
	buf := make([]byte, 64<<10)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if h == nil {
			f, err := os.Open(t.fs.Host(t.path))
			if err != nil {
				return err
			}
			h, rest = f, ""
		}
		for {
			n, err := h.Read(buf)
			rest += string(buf[:n])
			for {
				l, more, ok := strings.Cut(rest, "\n")
				if !ok {
					break
				}
				rest = more
				x := textRE.FindStringSubmatch(l)
				if x == nil {
					continue
				}
				at, ok := authlog.Stamp(x[1], time.Now())
				if !ok || !at.After(since) && at.Before(time.Now().Add(-2*time.Second)) {
					continue
				}
				for _, t := range repeated(x[2]) {
					select {
					case out <- message{at, t}:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
			if len(rest) > 64<<10 {
				rest = "" // not a log line
			}
			if n == 0 || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		// The file is replaced or emptied when the log is rotated.
		now, err1 := os.Stat(t.fs.Host(t.path))
		old, err2 := h.Stat()
		pos, err3 := h.Seek(0, io.SeekCurrent)
		if err1 == nil && err2 == nil && err3 == nil && (!os.SameFile(now, old) || now.Size() < pos) {
			h.Close()
			h = nil
		}
	}
}

// pick chooses the source of this system.
func pick(f fsx.FS, run execx.Runner) (source, error) {
	if f.Exists("/run/systemd/journal/socket") {
		return journal{run}, nil
	}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/messages"} {
		if f.Exists(p) {
			return textLog{f, p}, nil
		}
	}
	return nil, errors.New("neither the systemd journal nor a login log such as /var/log/auth.log was found")
}

var repeatedRE = regexp.MustCompile(`^message repeated ([0-9]{1,3}) times: \[ (.*)\]$`)

// repeated undoes how rsyslog shortens equal lines that follow each other.
func repeated(s string) []string {
	m := repeatedRE.FindStringSubmatch(s)
	if m == nil {
		return []string{s}
	}
	n, _ := strconv.Atoi(m[1])
	return slices.Repeat([]string{m[2]}, n)
}

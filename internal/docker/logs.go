package docker

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// LogLine is one message of a container.
type LogLine struct {
	Time      time.Time `json:"time"`
	Container string    `json:"container"`
	Error     bool      `json:"error,omitempty"` // from the error output
	Text      string    `json:"text"`
}

// Log is the answer of docker.logs.
type Log struct {
	Lines []LogLine `json:"lines"`
	Notes []string  `json:"notes,omitempty"`
}

// maxLine is how much of a message is kept.
const maxLine = 2000

// frames turns the two outputs, which Docker sends in pieces one after the
// other, into lines. With a terminal there are no pieces.
type frames struct {
	tty  bool
	part [2][]byte
	line func(isErr bool, l []byte) error
}

func (f *frames) add(which int, b []byte) error {
	f.part[which] = append(f.part[which], b...)
	for {
		i := slices.Index(f.part[which], '\n')
		if i < 0 {
			if len(f.part[which]) > 1<<20 {
				f.part[which] = f.part[which][:1<<20]
			}
			return nil
		}
		l := f.part[which][:i]
		f.part[which] = f.part[which][i+1:]
		if err := f.line(which == 1, l); err != nil {
			return err
		}
	}
}

func (f *frames) read(r io.Reader) error {
	b := bufio.NewReaderSize(r, 64<<10)
	buf := make([]byte, 32<<10)
	for {
		if f.tty {
			n, err := b.Read(buf)
			if err2 := f.add(0, buf[:n]); err2 != nil {
				return err2
			}
			if err != nil {
				return ended(err)
			}
			continue
		}
		var head [8]byte
		if _, err := io.ReadFull(b, head[:]); err != nil {
			return ended(err)
		}
		if head[0] > 2 {
			return errors.New("the messages cannot be read")
		}
		which := 0
		if head[0] == 2 {
			which = 1
		}
		for left := int(binary.BigEndian.Uint32(head[4:])); left > 0; {
			n, err := b.Read(buf[:min(left, len(buf))])
			left -= n
			if err2 := f.add(which, buf[:n]); err2 != nil {
				return err2
			}
			if err != nil {
				return ended(err)
			}
		}
	}
}

func ended(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return err
}

// messages reads the log of one container line by line.
func (e *engine) messages(ctx context.Context, env *operation.Env, p LogParams, c Container, follow bool, each func(LogLine) error) error {
	a, err := e.open(ctx, "GET", "/containers/"+c.ID+"/logs", encodeQuery(p, env.Now(), follow), nil)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	want := strings.ToLower(p.Text)
	f := frames{tty: c.TTY, line: func(isErr bool, l []byte) error {
		stamp, text, _ := strings.Cut(string(l), " ")
		t, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			text = string(l)
		}
		if text = cut(Plain(text), maxLine); want != "" && !strings.Contains(strings.ToLower(text), want) {
			return nil
		}
		return each(LogLine{t, c.Name, isErr, text})
	}}
	return f.read(a.Body)
}

// chosen reads the containers whose messages are wanted.
func chosen(ctx context.Context, env *operation.Env, p LogParams) (*engine, []Container, error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	var out []Container
	for _, id := range p.IDs {
		c, err := e.inspect(ctx, id, nil, places{fs: env.FS})
		if err != nil {
			return nil, nil, err
		}
		if c.TTY && p.Errors {
			return nil, nil, fmt.Errorf("%s has a terminal, which does not separate errors from other messages", c.Name)
		}
		out = append(out, c)
	}
	return e, out, nil
}

func logs(ctx context.Context, env *operation.Env, p LogParams) (out Log, err error) {
	e, cs, err := chosen(ctx, env, p)
	if err != nil {
		return out, err
	}
	if p.Lines == 0 {
		p.Lines = MaxLogLines
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, c := range cs {
		var l []LogLine
		err := e.messages(ctx, env, p, c, false, func(x LogLine) error {
			if l = append(l, x); len(l) > 2*p.Lines {
				l = slices.Clone(l[len(l)-p.Lines:])
			}
			return nil
		})
		if err != nil {
			out.Notes = append(out.Notes, c.Name+": "+err.Error())
		}
		out.Lines = append(out.Lines, l[max(0, len(l)-p.Lines):]...)
	}
	slices.SortStableFunc(out.Lines, func(a, b LogLine) int { return a.Time.Compare(b.Time) })
	return out, nil
}

// follow shows messages as they come, until the person ends it.
type follow struct {
	p     LogParams
	count int
}

func (*follow) ID() string                                       { return FollowID }
func (*follow) Level() operation.Level                           { return operation.ReadOnly }
func (f *follow) Validate(context.Context, *operation.Env) error { return f.p.check() }
func (*follow) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Follow the messages"}, nil
}
func (*follow) Verify(context.Context, *operation.Env) error           { return nil }
func (*follow) Rollback(context.Context, *operation.Env, string) error { return nil }

// Endless implements operation.Endless.
func (*follow) Endless() {}

// Result implements operation.Resulter.
func (f *follow) Result() any { return f.count }

func (f *follow) Apply(ctx context.Context, env *operation.Env) error {
	e, cs, err := chosen(ctx, env, f.p)
	if err != nil {
		return err
	}
	if env.Progress == nil {
		return errors.New("there is no terminal to show the messages")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make([]error, len(cs))
	if f.p.Lines == 0 {
		f.p.Lines = 10
	}
	for i, c := range cs {
		wg.Go(func() {
			errs[i] = e.messages(ctx, env, f.p, c, true, func(l LogLine) error {
				mu.Lock()
				defer mu.Unlock()
				f.count++
				name := ""
				if len(cs) > 1 {
					name = l.Container + "  "
				}
				// Nobody reads any more if this fails, so it ends.
				_, err := fmt.Fprintf(env.Progress, "%s  %s%s%s\n", l.Time.Local().Format("15:04:05"), ui.Clean(name), map[bool]string{true: "! "}[l.Error], ui.Clean(l.Text))
				if err != nil {
					cancel()
				}
				return err
			})
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return errors.Join(errs...)
}

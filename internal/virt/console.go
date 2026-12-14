package virt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

// stream is an operation that only sends, and perhaps receives, until somebody
// ends it.
type stream struct {
	reading
}

func (*stream) Endless() {}

type talk struct{ stream }

func (*talk) Streams() {}

// Console connects the keys and the screen of a person with the serial console
// of a machine. Ctrl-] ends it.
func console(ctx context.Context, env *operation.Env, p IDParams) (any, error) {
	switch {
	case env.DryRun:
		return nil, errors.New("a dry run does not connect to a console")
	case env.Input == nil || env.Output == nil:
		return nil, errors.New("a console needs a terminal")
	}
	c, m, err := find(ctx, env, p.UUID)
	switch {
	case err != nil:
		return nil, err
	case !m.Active():
		return nil, fmt.Errorf("the machine is %s", m.State)
	case !m.Current().Serial:
		return nil, errors.New("the machine has no serial console")
	}
	virsh, err := c.env.Run.Look("virsh")
	if err != nil {
		return nil, err
	}
	pty, tty, err := terminal()
	if err != nil {
		return nil, err
	}
	defer pty.Close()
	cmd := exec.Command(virsh, "-q", "-c", system, "console", "--domain", m.UUID, "--safe")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "TERM=vt100"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	err = cmd.Start()
	tty.Close()
	if err != nil {
		return nil, err
	}
	env.Log.Info("console opened", "category", logging.Operation, "machine", m.UUID, "actor", env.Actor)
	var once sync.Once
	end := func() { once.Do(func() { _ = cmd.Process.Signal(syscall.SIGTERM) }) }
	// What arrives first tells the other side that the keys count from now on.
	if _, err := fmt.Fprintf(env.Output, "Serial console of %s. Ctrl-] ends it. If nothing appears, press Enter.\r\n", m.Name); err != nil {
		end()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		end()
	}()
	go func() {
		_, _ = io.Copy(pty, env.Input)
		cancel()
	}()
	_, _ = io.Copy(env.Output, pty) // ends with an error when virsh ends
	end()
	err = cmd.Wait()
	var e *exec.ExitError
	if errors.As(err, &e) && e.ExitCode() > 0 {
		return nil, errors.New("the console ended: another one may be open, or the machine ended")
	}
	return nil, nil
}

// terminal makes a pair of terminals: what is written to one appears as typed
// on the other.
func terminal() (pty, tty *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("no terminal: %w", err)
	}
	pty = os.NewFile(uintptr(fd), "/dev/ptmx")
	if err = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err == nil {
		var n int
		if n, err = unix.IoctlGetInt(fd, unix.TIOCGPTN); err == nil {
			tty, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
		}
	}
	if err == nil {
		_ = unix.IoctlSetWinsize(int(tty.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80})
		return pty, tty, nil
	}
	pty.Close()
	return nil, nil, fmt.Errorf("no terminal: %w", err)
}

// Screen passes the output of a machine to a terminal. Colours and movements
// of the cursor stay; what would set the title, the clipboard or the keys of
// the terminal, print, or move its window is left out.
func Screen(w io.Writer) io.Writer { return &screen{w: w} }

type screen struct {
	w io.Writer
	// state is what came last: nothing, ESC, "[", or a string such as a title.
	state byte
	seq   []byte
	part  []byte // an unfinished character
}

func (s *screen) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p))
	b := append(s.part, p...)
	s.part = nil
	for len(b) > 0 {
		if b[0] >= utf8.RuneSelf && !utf8.FullRune(b) {
			s.part = append([]byte{}, b...)
			break
		}
		r, n := utf8.DecodeRune(b)
		raw := b[:n]
		b = b[n:]
		switch s.state {
		case 0:
			switch {
			case r == 0x1b:
				s.state = 'e'
			case r == utf8.RuneError && n == 1 || r >= 0x80 && r < 0xa0 || r == 0x05:
				// 8-bit commands, and a question to which terminals answer
			default:
				out = append(out, raw...)
			}
		case 'e':
			switch r {
			case '[':
				s.state, s.seq = '[', []byte{0x1b, '['}
			case ']', 'P', '_', '^', 'X':
				s.state = 's'
			case '(', ')', '*', '+', '#', '%', ' ':
				s.state, s.seq = '(', []byte{0x1b, byte(r)}
			case 0x1b:
			default:
				if s.state = 0; r > 0x20 && r < 0x7f && r != 'Z' {
					out = append(out, 0x1b, byte(r))
				}
			}
		case '(':
			if s.state = 0; r > 0x20 && r < 0x7f {
				out = append(append(out, s.seq...), byte(r))
			}
		case '[':
			switch {
			case r >= 0x20 && r < 0x40 && len(s.seq) < 64:
				s.seq = append(s.seq, byte(r))
			case r >= 0x40 && r < 0x7f:
				if s.state = 0; harmless(s.seq[2:], byte(r)) {
					out = append(append(out, s.seq...), byte(r))
				}
			case r == 0x1b:
				s.state = 'e'
			default:
				s.state = 0
			}
		case 's':
			switch r {
			case 0x07, 0x18, 0x1a, 0x9c:
				s.state = 0
			case 0x1b:
				s.state = 'S'
			}
		case 'S': // the string ends with ESC \
			if s.state = 's'; r == '\\' {
				s.state = 0
			} else if r == 0x1b {
				s.state = 'S'
			}
		}
	}
	if len(out) > 0 {
		if _, err := s.w.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// harmless judges a command that begins with ESC [.
func harmless(args []byte, end byte) bool {
	switch end {
	case 'i', 't', 'p', 'q', 'u', 'y', 'x': // print, window, keys, reports
		return false
	case 'h', 'l':
		if len(args) > 0 && args[0] == '?' {
			for _, n := range splitNumbers(args[1:]) {
				switch n {
				case 1, 5, 6, 7, 12, 25, 45, 47, 66, 1047, 1048, 1049:
				default: // mouse, focus, pasting and the like
					return false
				}
			}
		}
	case 'c':
		return len(args) == 0
	}
	return true
}

func splitNumbers(b []byte) (out []int) {
	n := 0
	for _, c := range b {
		if c >= '0' && c <= '9' && n < 1<<20 {
			n = n*10 + int(c-'0')
		} else {
			out, n = append(out, n), 0
		}
	}
	return append(out, n)
}

// ResetScreen brings a terminal back after a machine has used it.
const ResetScreen = "\x1b\\\x1b[?1049l\x1b[?1l\x1b>\x1b(B\x0f\x1b[r\x1b[0m\x1b[?7h\x1b[?25h\r\n"

// Keys reads a terminal until it is told to stop, without taking a key that
// was meant for somebody else afterwards. It begins when Start is called.
type Keys struct {
	fd    int
	r, w  int // a pipe that wakes the reader
	begin chan struct{}
	once  sync.Once
	stop  sync.Once
}

// NewKeys prepares to read from a file.
func NewKeys(fd int) (*Keys, error) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return nil, err
	}
	return &Keys{fd: fd, r: p[0], w: p[1], begin: make(chan struct{})}, nil
}

// Start lets the reader begin.
func (k *Keys) Start() { k.once.Do(func() { close(k.begin) }) }

// Stop ends the reader.
func (k *Keys) Stop() {
	k.stop.Do(func() {
		_ = unix.Close(k.w)
		k.Start()
	})
}

func (k *Keys) Read(p []byte) (int, error) {
	<-k.begin
	for {
		fds := []unix.PollFd{{Fd: int32(k.fd), Events: unix.POLLIN}, {Fd: int32(k.r), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, -1); err == unix.EINTR {
			continue
		} else if err != nil {
			return 0, err
		}
		if fds[1].Revents != 0 {
			return 0, io.EOF
		}
		n, err := unix.Read(k.fd, p)
		if err == unix.EINTR || err == unix.EAGAIN {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err != nil {
			return 0, err
		}
		if n <= 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

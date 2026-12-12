// Package execx runs native system tools without a shell.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SearchPath is fixed: the caller's PATH is never trusted.
var SearchPath = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

const (
	defaultTimeout = 15 * time.Second
	maxOutput      = 8 << 20
)

// ErrMissingTool reports that a native utility is not installed.
type ErrMissingTool struct{ Name string }

func (e *ErrMissingTool) Error() string {
	return fmt.Sprintf("required system tool %q is not installed", e.Name)
}

// IsMissing reports whether err is caused by a missing tool.
func IsMissing(err error) bool {
	var m *ErrMissingTool
	return errors.As(err, &m)
}

// ExitError reports a tool that ran and failed.
type ExitError struct {
	Name   string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = "no error output"
	}
	return fmt.Sprintf("%s exited with status %d: %s", e.Name, e.Code, msg)
}

// Cmd is a command with separate arguments. Name must be a bare tool name.
type Cmd struct {
	Name    string
	Args    []string
	Stdin   []byte
	Timeout time.Duration
	// Transaction marks a command that must never be interrupted, such as
	// dpkg. It has no time limit, ignores cancellation and runs in its own
	// session, so that losing the terminal does not reach it.
	Transaction bool
	// Progress receives the output while the command runs. Write errors are
	// ignored: the terminal may disappear before the command ends.
	Progress io.Writer
	// Env adds variables to the fixed environment.
	Env []string
}

// Result is the captured output of a command.
type Result struct {
	Stdout    string
	Stderr    string
	Code      int
	Truncated bool
}

// Runner locates and runs tools. Tests substitute a Fake.
type Runner interface {
	Look(name string) (string, error)
	Run(ctx context.Context, c Cmd) (Result, error)
}

// System is the Runner for the real machine.
type System struct{}

// Look finds a tool in SearchPath.
func (System) Look(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '/') {
		return "", fmt.Errorf("invalid tool name %q", name)
	}
	for _, d := range SearchPath {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", &ErrMissingTool{Name: name}
}

// Run executes c and returns its output. A non-zero exit is an *ExitError.
func (s System) Run(ctx context.Context, c Cmd) (Result, error) {
	path, err := s.Look(c.Name)
	if err != nil {
		return Result{}, err
	}
	if c.Transaction {
		ctx = context.WithoutCancel(ctx)
	} else {
		if c.Timeout <= 0 {
			c.Timeout = defaultTimeout
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}

	var stdout, stderr capped
	cmd := exec.CommandContext(ctx, path, c.Args...)
	cmd.Env = []string{
		"PATH=" + strings.Join(SearchPath, ":"),
		"LC_ALL=C", "LANG=C", "TERM=dumb", "PAGER=cat", "SYSTEMD_PAGER=cat",
	}
	cmd.Env = append(cmd.Env, c.Env...)
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(c.Stdin)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if c.Progress != nil {
		w := &shared{w: c.Progress}
		cmd.Stdout, cmd.Stderr = tee{&stdout, w}, tee{&stderr, w}
	}
	// Own process group, so that a timeout also ends any children.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: !c.Transaction, Setsid: c.Transaction}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second

	err = cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String(), Truncated: stdout.over || stderr.over}
	if ctx.Err() != nil {
		res.Code = -1
		return res, fmt.Errorf("%s: %w", c.Name, ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.Code = ee.ExitCode()
		return res, &ExitError{Name: c.Name, Code: res.Code, Stderr: res.Stderr}
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		// The command succeeded, but a service it started kept the output open.
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("%s: %w", c.Name, err)
	}
	return res, nil
}

// shared serialises progress from standard output and standard error.
type shared struct {
	mu sync.Mutex
	w  io.Writer
}

type tee struct {
	keep io.Writer
	show *shared
}

func (t tee) Write(p []byte) (int, error) {
	t.show.mu.Lock()
	_, _ = t.show.w.Write(p)
	t.show.mu.Unlock()
	return t.keep.Write(p)
}

// capped keeps the first maxOutput bytes and discards the rest.
type capped struct {
	bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.Len(); room < len(p) {
		c.over = true
		if room > 0 {
			c.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return c.Buffer.Write(p)
}

// ReadFrom hides bytes.Buffer.ReadFrom, which would bypass the cap.
func (c *capped) ReadFrom(r io.Reader) (int64, error) {
	var total int64
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		total += int64(n)
		_, _ = c.Write(buf[:n])
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// Fake is a Runner for tests. Keys are "name arg1 arg2".
type Fake struct {
	Out   map[string]string
	Err   map[string]error
	Tools map[string]bool

	mu    sync.Mutex
	calls []string
}

// Calls returns the commands run so far.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// Look succeeds for any tool that has a canned answer or is listed in Tools.
func (f *Fake) Look(name string) (string, error) {
	if f.Tools[name] {
		return "/usr/bin/" + name, nil
	}
	for k := range f.Out {
		if k == name || strings.HasPrefix(k, name+" ") {
			return "/usr/bin/" + name, nil
		}
	}
	return "", &ErrMissingTool{Name: name}
}

// Run returns the canned answer for c.
func (f *Fake) Run(_ context.Context, c Cmd) (Result, error) {
	key := strings.Join(append([]string{c.Name}, c.Args...), " ")
	f.mu.Lock()
	f.calls = append(f.calls, key)
	f.mu.Unlock()
	if err := f.Err[key]; err != nil {
		return Result{Stdout: f.Out[key], Code: 1}, err
	}
	if out, ok := f.Out[key]; ok {
		return Result{Stdout: out}, nil
	}
	if _, err := f.Look(c.Name); err != nil {
		return Result{}, err
	}
	return Result{Code: 1}, &ExitError{Name: c.Name, Code: 1, Stderr: "no canned answer for " + key}
}

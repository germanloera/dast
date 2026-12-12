// Package permissions runs privileged operations in a short-lived helper.
//
// The interface stays unprivileged. For one request it starts itself again
// through sudo, sends JSON on standard input and reads JSON from standard
// output. The helper accepts registered operations only, never commands, and
// plans everything again as root.
package permissions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
)

// HelperArg is the hidden argument that starts the helper.
const HelperArg = "__helper"

// DetachedArg follows HelperArg in the process that carries out a change.
const DetachedArg = "detached"

// TrialArg and a trial ID follow HelperArg in the process that takes back a
// change which is not confirmed in time.
const TrialArg = "trial"

const maxRequest = 1 << 20

// Actions a request may ask for.
const (
	ActionPlan    = "plan"
	ActionExecute = "execute"
)

// Request is the only thing the helper reads.
type Request struct {
	Version   string                 `json:"version"`
	Action    string                 `json:"action"`
	Operation string                 `json:"operation"`
	Params    json.RawMessage        `json:"params"`
	Confirm   operation.Confirmation `json:"confirm"`
	DryRun    bool                   `json:"dry_run"`
	// Live asks for the terminal, to show the output of running tools.
	Live bool `json:"-"`
}

// Response is the only thing the helper writes to standard output.
type Response struct {
	Level   operation.Level    `json:"level,omitempty"`
	Plan    *operation.Plan    `json:"plan,omitempty"`
	Outcome *operation.Outcome `json:"outcome,omitempty"`
	Error   string             `json:"error,omitempty"`
}

// Handle answers one request. It runs in the helper, or directly in the
// interface when that already runs as root.
func Handle(ctx context.Context, env *operation.Env, reg operation.Registry, r Request) Response {
	fail := func(err error) Response { return Response{Error: err.Error()} }
	if r.Version != buildinfo.Version {
		return fail(errors.New("the DAST program was replaced while it was running; please restart it"))
	}
	op, err := reg.New(r.Operation, r.Params)
	if err != nil {
		return fail(err)
	}
	env.DryRun = env.DryRun || r.DryRun
	switch r.Action {
	case ActionPlan:
		p, err := operation.Prepare(ctx, env, op)
		if err != nil {
			return fail(err)
		}
		return Response{Level: op.Level(), Plan: &p}
	case ActionExecute:
		o := operation.Execute(ctx, env, op, r.Confirm.WithParams(r.Params))
		return Response{Level: op.Level(), Outcome: &o}
	}
	return fail(fmt.Errorf("unknown action %q", r.Action))
}

// Serve is the body of the helper process. newEnv opens logs and is called
// only for a well-formed request.
//
// A change is carried out by a second process in a session of its own. When a
// connection is lost, sudo ends its command and the terminal goes away, but a
// change that has begun must still be finished, checked and logged.
func Serve(in io.Reader, out io.Writer, detached bool, reg operation.Registry, newEnv func(dryRun bool) (*operation.Env, error)) error {
	if os.Geteuid() != 0 {
		return errors.New("the helper is started by DAST itself and needs root")
	}
	Uninterrupted()
	reply := func(r Response) error { return json.NewEncoder(out).Encode(r) }
	r, raw, err := read(in)
	if err != nil {
		return reply(Response{Error: err.Error()})
	}
	if r.Action == ActionExecute && !detached {
		cmd := exec.Command("/proc/self/exe", HelperArg, DetachedArg)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(raw), out, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		return cmd.Run()
	}
	env, err := newEnv(r.DryRun)
	if err != nil {
		return reply(Response{Error: err.Error()})
	}
	return reply(Handle(context.Background(), env, reg, r))
}

// Uninterrupted prepares a privileged process. It finishes what it started even
// if the terminal closes or Ctrl-C is hit. The signals are received and dropped
// rather than ignored, because ignored signals would be inherited by the tools
// DAST starts, and package scripts rely on the defaults. For the same reason
// the umask is the usual one; DAST sets the mode of its own files explicitly.
func Uninterrupted() {
	c := make(chan os.Signal, 8)
	signal.Notify(c, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGPIPE)
	go func() {
		for range c {
		}
	}()
	syscall.Umask(0o022)
}

func read(in io.Reader) (r Request, raw []byte, err error) {
	raw, err = io.ReadAll(io.LimitReader(in, maxRequest+1))
	if err == nil && len(raw) > maxRequest {
		err = errors.New("request is too large")
	}
	if err == nil {
		r, err = operation.Decode[Request](raw)
	}
	return r, raw, err
}

// ErrNoSudo explains what to do when elevation is impossible.
var ErrNoSudo = errors.New("this needs administrator rights, and sudo is not installed. " +
	"Log in as root (for example with \"su -\") and start DAST there, or keep using the read-only screens")

// Client sends requests to the helper.
type Client struct {
	// Local handles requests in this process. It is set when running as root
	// and for dry runs.
	Local func(context.Context, Request) Response
	// Root is set when running as root. Changes then also go to a helper, but
	// without sudo, so that they survive the end of the interface.
	Root bool
	// Suspend gives the terminal to sudo while f runs.
	Suspend func(f func())
	Runner  execx.Runner
}

// Call runs one request with root rights.
func (c *Client) Call(ctx context.Context, r Request) (Response, error) {
	r.Version = buildinfo.Version
	if c.Local != nil && !(c.Root && r.Action == ActionExecute) {
		if !r.Live {
			return result(c.Local(ctx, r))
		}
		var resp Response
		c.Suspend(func() { resp = c.Local(ctx, r) })
		return result(resp)
	}
	self, err := TrustedSelf()
	if err != nil {
		return Response{}, err
	}
	argv := []string{self, HelperArg}
	if !c.Root {
		sudo, err := c.Runner.Look("sudo")
		if err != nil {
			return Response{}, ErrNoSudo
		}
		// sudo asks for the password on the terminal; DAST never sees it.
		argv = append([]string{sudo, "-p", "[sudo] password for %p: ", "--"}, argv...)
	}
	in, err := json.Marshal(r)
	if err != nil {
		return Response{}, err
	}
	var out bytes.Buffer
	c.Suspend(func() {
		// Ctrl-C at the password prompt reaches this process too; it should
		// cancel sudo, not DAST.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGQUIT)
		defer signal.Stop(sig)
		if !c.Root {
			fmt.Fprintln(os.Stderr, "DAST needs administrator rights for:", r.Operation)
		}
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &out, os.Stderr
		err = cmd.Run()
	})
	var resp Response
	if jerr := json.Unmarshal(out.Bytes(), &resp); jerr != nil {
		if err != nil && !c.Root {
			return Response{}, fmt.Errorf("administrator rights were not granted (sudo: %v); nothing was changed", err)
		}
		return Response{}, errors.New("the privileged helper gave no valid answer; check the DAST log and the affected files")
	}
	return result(resp)
}

func result(r Response) (Response, error) {
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// TrustedSelf returns the path of this program, unless any user could have
// replaced it. os.Executable is used because /proc/self/exe would name sudo.
func TrustedSelf() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(p, " (deleted)") {
		return "", errors.New("the DAST program file was removed or replaced while it was running; please restart it")
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		return "", err
	}
	for q := p; ; q = filepath.Dir(q) {
		st, err := os.Lstat(q)
		if err != nil {
			return "", err
		}
		if st.Mode().Perm()&0o002 != 0 && (q == p || st.Mode()&os.ModeSticky == 0) {
			return "", fmt.Errorf("refusing to run DAST as root: every user can modify %s. Move DAST to a directory only you can write to", q)
		}
		if q == filepath.Dir(q) {
			return p, nil
		}
	}
}

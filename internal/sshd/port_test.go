package sshd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
)

// portFake is a server whose ports follow the files when it reloads.
type portFake struct {
	*fake
	env    *operation.Env
	broken int // a port that is configured but does not open
}

func (f *portFake) ports() (out []int) {
	for _, l := range strings.Split(f.fs.ReadString(PortFile), "\n") {
		if s, ok := strings.CutPrefix(l, "Port "); ok {
			n, _ := strconv.Atoi(s)
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = []int{22}
	}
	return
}

// kernel writes the table of connections: 192.0.2.1 at port 5000 is logged in.
func (f *portFake) kernel(over int) {
	var b strings.Builder
	b.WriteString("head\n")
	for _, n := range f.ports() {
		if n != f.broken {
			fmt.Fprintf(&b, "0: 00000000:%04X 00000000:0000 0A\n", n)
		}
	}
	fmt.Fprintf(&b, "1: 0A0200C0:%04X 010200C0:1388 01\n", over)
	os.MkdirAll(f.fs.Host("/proc/net"), 0o755)
	os.WriteFile(f.fs.Host("/proc/net/tcp"), []byte(b.String()), 0o644)
}

func (f *portFake) Look(n string) (string, error) {
	if n == "ufw" || n == "firewall-cmd" || n == "nft" {
		return "", &execx.ErrMissingTool{Name: n}
	}
	return f.fake.Look(n)
}

func (f *portFake) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	r, err := f.fake.Run(ctx, c)
	if c.Name == "sshd" && err == nil {
		r.Stdout = strings.Replace(r.Stdout, "listenaddress 127.0.0.1:22\n", "", 1)
		for _, n := range f.ports() {
			r.Stdout += fmt.Sprintf("port %d\nlistenaddress 0.0.0.0:%d\n", n, n)
		}
	}
	if c.Name == "systemctl" && slices.Contains(c.Args, "reload") {
		f.kernel(22)
	}
	return r, err
}

func portSetup(t *testing.T) (*operation.Env, *portFake) {
	env, f := setup(t)
	p := &portFake{fake: f, env: env}
	env.Run = p
	env.Self = func() ([]byte, error) { return []byte("x"), nil }
	p.kernel(22)
	Probe = func(a string) (string, error) {
		ap := netip.MustParseAddrPort(a)
		if int(ap.Port()) == p.broken || !slices.Contains(p.ports(), int(ap.Port())) {
			return "", errors.New("refused")
		}
		return "SSH-2.0-x\r\n", nil
	}
	return env, p
}

func doPort(t *testing.T, env *operation.Env, p PortParams) (operation.Plan, operation.Outcome, error) {
	t.Helper()
	op := &port{p: p}
	plan, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		return plan, operation.Outcome{}, err
	}
	b, _ := json.Marshal(p)
	o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: plan.Digest()}.WithParams(b))
	env.FS.Remove(operation.TrialPath)
	env.FS.Remove(operation.StartPath)
	return plan, o, nil
}

func TestPort(t *testing.T) {
	env, f := portSetup(t)
	p, o, err := doPort(t, env, PortParams{Port: 2022})
	if err != nil || o.Status != operation.Done || o.Trial == nil || !p.Restart {
		t.Fatalf("%v %+v", err, o)
	}
	if got := env.FS.ReadString(PortFile); got != header+"Port 22\nPort 2022" {
		t.Errorf("%q", got)
	}
	// Nobody has used the new port yet.
	if _, _, err := doPort(t, env, PortParams{Port: 22, Close: true}); err == nil || !strings.Contains(err.Error(), "only while an administrator is logged in over port 2022") {
		t.Error(err)
	}
	f.kernel(2022)
	// Somebody is connected, but did not log in, or is not an administrator.
	for _, log := range []string{"", "bob"} {
		if f.log = ""; log != "" {
			proof(f.fake, log, print())
			f.log = strings.ReplaceAll(strings.ReplaceAll(f.log, "192.168.1.5", "192.0.2.1"), "50000", "5000")
		}
		if _, _, err := doPort(t, env, PortParams{Port: 22, Close: true}); err == nil {
			t.Error("closed without a proof")
		}
	}
	proof(f.fake, "alice", print())
	if _, _, err := doPort(t, env, PortParams{Port: 22, Close: true}); err == nil {
		t.Error("the login came from somewhere else")
	}
	f.log = strings.ReplaceAll(strings.ReplaceAll(f.log, "192.168.1.5", "192.0.2.1"), "50000", "5000")
	if _, o, err := doPort(t, env, PortParams{Port: 22, Close: true}); err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if got := env.FS.ReadString(PortFile); got != header+"Port 2022" {
		t.Errorf("%q", got)
	}
	if _, _, err := doPort(t, env, PortParams{Port: 2022, Close: true}); err == nil || !strings.Contains(err.Error(), "only port") {
		t.Error(err)
	}
}

func TestPortReturns(t *testing.T) {
	env, f := portSetup(t)
	f.broken = 2022
	_, o, err := doPort(t, env, PortParams{Port: 2022})
	if err != nil || o.Status == operation.Done || env.FS.Exists(PortFile) {
		t.Errorf("%v %+v", err, o)
	}
}

func TestPortRefuses(t *testing.T) {
	for _, c := range []struct {
		file, text string
		port       int
		want       string
	}{
		{Dir + "/50-x.conf", "Port=2222\n", 2022, "sets the port already"},
		{Dir + "/50-x.conf", "ListenAddress 192.0.2.1:22\n", 2022, "sets the port already"},
		{Dir + "/50-x.conf", "ListenAddress [::1]:22\n", 2022, "sets the port already"},
		{Dir + "/50-x.conf", "ListenAddress ::1\nListenAddress 192.0.2.1\n", 70000, "from 1 to 65535"},
		{PortFile, "Port 22\n", 2022, "not written by DAST"},
		{"/proc/net/tcp", "head\n0: 00000000:07E6 00000000:0000 0A\n", 2022, "already uses port 2022"},
		{"/proc/net/tcp", "head\n0: garbage 00000000:0000 0A\n", 2022, "cannot be checked"},
	} {
		env, _ := portSetup(t)
		os.WriteFile(env.FS.Host(c.file), []byte(c.text), 0o644)
		if _, _, err := doPort(t, env, PortParams{Port: c.port}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
	}
}

package sshd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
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
	links  string
	more   string // of the table of connections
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
	fmt.Fprintf(&b, "1: 0A0200C0:%04X 010200C0:1388 01\n%s", over, f.more)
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
	if c.Name == "ip" {
		if slices.Contains(c.Args, "address") {
			return execx.Result{Stdout: f.links}, nil
		}
		return execx.Result{}, nil
	}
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
	ownAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(192, 0, 2, 10).To4(), Mask: net.CIDRMask(24, 32)}}, nil
	}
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

// Logins that never pass the way from outside prove nothing about it.
func TestPortProofFromOutside(t *testing.T) {
	const bridge = `[{"ifname":"docker0","link_type":"ether","linkinfo":{"info_kind":"bridge"},"addr_info":[{"local":"192.0.2.129","prefixlen":25}]},{"ifname":"veth1","link_type":"ether","master":"docker0","linkinfo":{"info_kind":"veth"}}`
	for _, c := range []struct {
		name, addr, hex, links string
		good                   bool
	}{
		{"another computer", "192.0.2.1", "010200C0", "", true},
		{"loopback", "127.0.0.1", "0100007F", "", false},
		{"own address", "192.0.2.10", "0A0200C0", "", false},
		{"container", "192.0.2.130", "820200C0", bridge + "]", false},
		{"bridge with a network card", "192.0.2.130", "820200C0", bridge + `,{"ifname":"eth0","link_type":"ether","master":"docker0"}]`, true},
	} {
		env, f := portSetup(t)
		if _, o, err := doPort(t, env, PortParams{Port: 2022}); err != nil || o.Status != operation.Done {
			t.Fatal(err, o)
		}
		f.links, f.more = c.links, "2: 0A0200C0:07E6 "+c.hex+":1770 01\n"
		f.kernel(22)
		f.log = fmt.Sprintf("1765500000.000001 host sshd-session[7]: Accepted publickey for alice from %s port 6000 ssh2: ED25519 %s\n", c.addr, print())
		p, _, err := doPort(t, env, PortParams{Port: 22, Close: true})
		if c.good && (err != nil || !strings.Contains(strings.Join(p.Warnings, " "), "alice from "+c.addr+" over port 2022")) {
			t.Errorf("%s: %v %q", c.name, err, p.Warnings)
		}
		if !c.good && (err == nil || !strings.Contains(err.Error(), "keep both ports")) {
			t.Errorf("%s counted as a proof: %v", c.name, err)
		}
	}
}

// Several logins must not make the plan change by itself.
func TestPortPlansStayTheSame(t *testing.T) {
	env, f := portSetup(t)
	doPort(t, env, PortParams{Port: 2022})
	rows, logs := []string{}, []string{}
	for i := 1; i < 9; i++ {
		rows = append(rows, fmt.Sprintf("%d: 0A0200C0:07E6 %02X0200C0:%04X 01\n", i, i, 6000+i))
		logs = append(logs, fmt.Sprintf("1765500000.00000%d host sshd-session[7]: Accepted publickey for alice from 192.0.2.%d port %d ssh2: ED25519 %s\n", i, i, 6000+i, print()))
	}
	first := ""
	for range 30 {
		rand.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
		rand.Shuffle(len(logs), func(i, j int) { logs[i], logs[j] = logs[j], logs[i] })
		f.more, f.log = strings.Join(rows, ""), strings.Join(logs, "")
		f.kernel(22)
		p, err := operation.Prepare(context.Background(), env, &port{p: PortParams{Port: 22, Close: true}})
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = p.Digest()
		}
		if p.Digest() != first {
			t.Fatalf("%+v", p)
		}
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

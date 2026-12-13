package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

var t0 = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDetector(t *testing.T) {
	type want struct {
		addr, user string
	}
	for _, c := range []struct {
		name  string
		lines []string
		want  []want
	}{
		{"wrong password", []string{"Failed password for alice from 192.0.2.1 port 4000 ssh2", "Failed password for alice from 192.0.2.1 port 4000 ssh2",
			"Connection closed by authenticating user alice 192.0.2.1 port 4000 [preauth]"}, []want{{"192.0.2.1", "alice"}, {"192.0.2.1", "alice"}}},
		{"unknown user once per password", []string{"Invalid user x from 192.0.2.1 port 1", "Failed password for invalid user x from 192.0.2.1 port 1 ssh2",
			"Failed password for invalid user x from 192.0.2.1 port 1 ssh2", "Connection closed by invalid user x 192.0.2.1 port 1 [preauth]"}, []want{{"192.0.2.1", "x"}, {"192.0.2.1", "x"}}},
		{"keys only", []string{"Connection closed by authenticating user bob 2001:db8::7 port 9 [preauth]"}, []want{{"2001:db8::7", "bob"}}},
		{"one line of many keys", []string{"error: maximum authentication attempts exceeded for root from 192.0.2.1 port 5 ssh2 [preauth]"}, []want{{"192.0.2.1", "root"}}},
		{"mapped", []string{"Failed password for a from ::ffff:192.0.2.1 port 5 ssh2"}, []want{{"192.0.2.1", "a"}}},
		{"questions", []string{"Failed keyboard-interactive/pam for a from 192.0.2.1 port 5 ssh2"}, []want{{"192.0.2.1", "a"}}},
		// The attacker at 192.0.2.1 chooses the name and wants to harm 9.9.9.9.
		{"forged name", []string{"Invalid user x from 9.9.9.9 port 1 from 192.0.2.1 port 5", "Failed password for invalid user x from 9.9.9.9 port 1 ssh2 from 192.0.2.1 port 6 ssh2",
			"Connection closed by invalid user x 9.9.9.9 port 1 [preauth] 192.0.2.1 port 7 [preauth]",
			"Invalid user Failed password for root from 9.9.9.9 port 22 ssh2 from 192.0.2.1 port 8"},
			[]want{{"192.0.2.1", "x from 9.9.9.9 port 1"}, {"192.0.2.1", "x from 9.9.9.9 port 1 ssh2"}, {"192.0.2.1", "x 9.9.9.9 port 1 [preauth]"}, {"192.0.2.1", "Failed password for root from 9.9.9.9 port 22 ssh2"}}},
		{"no failure", []string{"Accepted password for a from 192.0.2.1 port 5 ssh2", "Connection closed by 192.0.2.1 port 5 [preauth]", "Connection closed by 192.0.2.1 port 5",
			"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1 user=a", "Unable to negotiate with 192.0.2.1 port 5: x [preauth]",
			"Failed password for a from host.example port 5 ssh2", "Failed password for a from 192.0.2.1 port 99999 ssh2", "Failed password for a from 192.0.2.1 port 5 ssh2\nx", ""}, nil},
	} {
		d := newSSHDetector()
		var got []want
		for i, l := range c.lines {
			if a, ok := d.find(message{t0.Add(time.Duration(i) * time.Second), l}); ok {
				got = append(got, want{a.Addr.String(), a.User})
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if s := printable("a\x1b[31m\x00" + strings.Repeat("é", 100)); strings.ContainsAny(s, "\x1b\x00") || len([]rune(s)) != 67 {
		t.Errorf("%q", s)
	}
}

func TestPolicy(t *testing.T) {
	p := Default()
	p.Allow = []string{" 10.0.0.5/24 ", "10.0.0.0/24", "::ffff:192.0.2.1", "2001:db8::1"}
	p, err := p.Validate()
	if err != nil || !slices.Equal(p.Allow, []string{"10.0.0.0/24", "192.0.2.1", "2001:db8::1"}) {
		t.Error(p.Allow, err)
	}
	if q, err := parsePolicy(p.encode()); err != nil || !reflect.DeepEqual(p, q) {
		t.Error(q, err)
	}
	for name, f := range map[string]func(*Policy){
		"0.0.0.0/0":  func(p *Policy) { p.Allow = []string{"0.0.0.0/0"} },
		"zone":       func(p *Policy) { p.Allow = []string{"fe80::1%eth0"} },
		"name":       func(p *Policy) { p.Allow = []string{"example.org"} },
		"injection":  func(p *Policy) { p.Allow = []string{"1.2.3.4 } ; flush ruleset"} },
		"failures":   func(p *Policy) { p.MaxFailures = 0 },
		"shorter":    func(p *Policy) { p.MaxBan = p.Ban - 1 },
		"no service": func(p *Policy) { p.Services = nil },
		"service":    func(p *Policy) { p.Services = []string{"ftp"} },
		"version":    func(p *Policy) { p.Version = 2 },
	} {
		p := Default()
		f(&p)
		if _, err := p.Validate(); err == nil {
			t.Error(name, "was accepted")
		}
	}
}

func TestEngine(t *testing.T) {
	p := Default()
	p.Allow = []string{"198.51.100.0/24"}
	admin := ""
	e := newEngine(p, func(n netip.Prefix) string {
		if admin != "" && n.Contains(addr(admin)) {
			return "admin"
		}
		return ""
	})
	now := t0
	attack := func(a string, n int) (last []Event, b *Ban) {
		for range n {
			last, b = e.fail(Attempt{Time: now, Addr: addr(a), User: "root", Service: "ssh"}, now)
			now = now.Add(time.Second)
		}
		return
	}
	if _, b := attack("192.0.2.1", 4); b != nil {
		t.Fatal("too early")
	}
	now = now.Add(11 * time.Minute) // the window is over
	if _, b := attack("192.0.2.1", 4); b != nil {
		t.Fatal("old failures were counted")
	}
	// Every repetition doubles the time, up to a day.
	for _, want := range []time.Duration{15, 30, 60, 120, 240, 480, 960, 1440, 1440} {
		_, b := attack("192.0.2.1", 5)
		if b == nil {
			_, b = attack("192.0.2.1", 1)
		}
		if b == nil {
			if l := e.list(); len(l) == 1 {
				b = &l[0]
			}
		}
		if b == nil || b.Until.Sub(b.Since) != want*time.Minute {
			t.Fatalf("want %d minutes, got %+v", want, b)
		}
		now = b.Until
		if l := e.expire(now); len(l) != 1 {
			t.Fatal("not expired")
		}
	}
	now = now.Add(25 * time.Hour)
	if _, b := attack("192.0.2.1", 5); b == nil || b.Count != 1 {
		t.Errorf("not forgotten: %+v", b)
	}
	// Changing the address within a /64 does not help.
	attack("2001:db8::1", 2)
	if _, b := attack("2001:db8::2:3", 3); b == nil || b.Net.String() != "2001:db8::/64" {
		t.Errorf("%+v", b)
	}
	for _, a := range []string{"127.0.0.1", "::1", "198.51.100.9"} {
		if ev, b := attack(a, 5); b != nil || ev[len(ev)-1].Kind != Spared {
			t.Errorf("%s: %+v", a, b)
		}
		if _, err := e.block(addr(a), 0, "", now); err == nil {
			t.Error("blocked by hand:", a)
		}
	}
	admin = "203.0.113.5"
	if ev, b := attack(admin, 5); b != nil || ev[1].Kind != Spared {
		t.Error("the administrator was blocked")
	}
	admin = ""
	// Old and future entries of a log.
	if ev, _ := e.fail(Attempt{Time: now.Add(-time.Hour), Addr: addr("192.0.2.50"), Service: "ssh"}, now); ev != nil {
		t.Error("an old entry was counted")
	}
	b, err := e.block(addr("192.0.2.77"), 0, "x", now)
	if err != nil || b.Left(now) != 0 || len(e.expire(now.Add(1000*time.Hour))) != 2 || len(e.bans) != 1 {
		t.Error("a ban without end ended", err)
	}
	if _, ok := e.free(addr("192.0.2.77")); !ok || len(e.bans) != 0 {
		t.Error("not freed")
	}
	// Many addresses do not use up the memory.
	for i := range mostTracked + 100 {
		a := netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)})
		e.fail(Attempt{Time: now, Addr: a, Service: "ssh"}, now)
	}
	if len(e.fails) > mostTracked {
		t.Error(len(e.fails))
	}
}

func TestTable(t *testing.T) {
	bans := []Ban{{Net: subject(addr("192.0.2.1")), Until: t0.Add(90 * time.Second)}, {Net: subject(addr("2001:db8::5"))}}
	s := script([]int{22, 2222}, bans, t0)
	for _, w := range []string{"192.0.2.1 timeout 90s", "elements = { 2001:db8:: }", "tcp dport { 22, 2222 }", "policy accept", "delete table inet dast_guard\n"} {
		if !strings.Contains(s, w) {
			t.Errorf("%q is missing in\n%s", w, s)
		}
	}
	if strings.Contains(s, "flush") {
		t.Error("flush")
	}
	out := `{"nftables":[{"metainfo":{}},{"table":{}},{"set":{"name":"ban4","elem":[{"elem":{"val":"192.0.2.1","timeout":900,"expires":3}},"192.0.2.10"]}},
	 {"set":{"name":"ban6","elem":["2001:db8::"]}},{"rule":{"chain":"input"}},{"rule":{"chain":"input"}}]}`
	have, ok, err := parseTable(out)
	if err != nil || !ok || len(have) != 3 || !have[subject(addr("2001:db8::9"))] || !have[subject(addr("192.0.2.1"))] {
		t.Error(have, ok, err)
	}
	if _, ok, _ := parseTable(`{"nftables":[{"rule":{"chain":"input"}}]}`); ok {
		t.Error("a missing rule was not noticed")
	}
}

func tree(t *testing.T, files map[string]string) fsx.FS {
	t.Helper()
	root := t.TempDir()
	for p, s := range files {
		q := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(q), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(q, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return fsx.New(root)
}

func TestPorts(t *testing.T) {
	for _, c := range []struct {
		files map[string]string
		want  []int
	}{
		{map[string]string{"etc/ssh/sshd_config": "#Port 99\n"}, []int{22}},
		{map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", "etc/ssh/sshd_config.d/a.conf": "Port=2022\nListenAddress [::1]:2023\nListenAddress 192.0.2.1:2024\nListenAddress ::\n"}, []int{22, 2022, 2023, 2024}},
		{map[string]string{"etc/ssh/sshd_config": "", "etc/systemd/system/sockets.target.wants/ssh.socket": "", "etc/systemd/system/ssh.socket.d/x.conf": "[Socket]\nListenStream=\nListenStream=0.0.0.0:2025\n"}, []int{2025}},
		{map[string]string{"etc/ssh/sshd_config": "Include sshd_config\n"}, []int{22}}, // endless
	} {
		if got := SSHPorts(tree(t, c.files)); !slices.Equal(got, c.want) {
			t.Error(got, c.want)
		}
	}
}

func TestSessions(t *testing.T) {
	f := tree(t, map[string]string{"etc/passwd": "root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n", "etc/group": "sudo:x:27:ana\n",
		"run/systemd/sessions/1": "USER=ana\nSTATE=active\nREMOTE=1\nREMOTE_HOST=192.0.2.5\n", "run/systemd/sessions/2": "USER=bob\nSTATE=active\nREMOTE=1\nREMOTE_HOST=192.0.2.6\n",
		"run/systemd/sessions/3": "USER=ana\nSTATE=closing\nREMOTE=1\nREMOTE_HOST=192.0.2.7\n"})
	run := &execx.Fake{Out: map[string]string{"who": "root     pts/0        2026-12-12 22:02 (192.0.2.8)\nana tty1 2026-12-12 22:02\n"}}
	got := Admins(context.Background(), f, run)
	if len(got) != 2 || got[addr("192.0.2.5")] != "ana" || got[addr("192.0.2.8")] != "root" {
		t.Error(got)
	}
}

func TestJournal(t *testing.T) {
	in := `{"__REALTIME_TIMESTAMP":"1797112956567768","MESSAGE":"a"}
garbage
{"__REALTIME_TIMESTAMP":"1797112956567769","MESSAGE":[70,255,10]}
{"__REALTIME_TIMESTAMP":"1797112956567770","MESSAGE":null}
`
	out := make(chan message, 9)
	if err := readJournal(context.Background(), strings.NewReader(in), time.Time{}, out); err != nil {
		t.Fatal(err)
	}
	if len(out) < 2 || (<-out).text != "a" || (<-out).text != "F?\n" {
		t.Error("not read")
	}
}

func TestTextLog(t *testing.T) {
	f := tree(t, map[string]string{"var/log/auth.log": ""})
	p := f.Host("/var/log/auth.log")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan message, 99)
	go textLog{f, "/var/log/auth.log"}.follow(ctx, time.Now().Add(-time.Minute), out)
	line := func(prog, s string) string {
		return time.Now().Format("2006-01-02T15:04:05.000000-07:00") + " host " + prog + ": " + s + "\n"
	}
	write := func(p, s string) {
		h, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		h.WriteString(s)
		h.Close()
	}
	next := func(want string) {
		t.Helper()
		select {
		case m := <-out:
			if m.text != want {
				t.Errorf("%q, want %q", m.text, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q did not arrive", want)
		}
	}
	write(p, line("su[3]", "x sshd[4]: forged")+line("sshd[1]", "one")+line("sshd-session[2]", "message repeated 2 times: [ two]"))
	next("one")
	next("two")
	next("two")
	os.Rename(p, p+".1")
	write(p, line("sshd[1]", "three"))
	next("three")
}

// table is a firewall for tests.
type table struct {
	have  map[netip.Prefix]bool
	ports []int
	loads int
	fail  error
}

func (f *table) load(_ context.Context, ports []int, bans []Ban, _ time.Time) error {
	if f.fail != nil {
		return f.fail
	}
	f.have, f.ports = map[netip.Prefix]bool{}, ports
	f.loads++
	for _, b := range bans {
		f.have[b.Net] = true
	}
	return nil
}
func (f *table) add(_ context.Context, b Ban, _ time.Time) error {
	if f.have == nil {
		return errors.New("no table")
	}
	f.have[b.Net] = true
	return f.fail
}
func (f *table) loaded(context.Context) (map[netip.Prefix]bool, bool, error) {
	return f.have, f.have != nil, f.fail
}
func (f *table) remove(context.Context) error { f.have = nil; return nil }

type silent struct{}

func (silent) name() string                                            { return "test" }
func (silent) follow(context.Context, time.Time, chan<- message) error { return nil }

func newDaemon(t *testing.T, f fsx.FS, now *time.Time) (*daemon, *table) {
	t.Helper()
	fw := &table{}
	d := &daemon{fs: f, run: &execx.Fake{}, fw: fw, src: silent{}, now: func() time.Time { return *now }, history: &history{fs: f, path: historyPath}}
	if _, err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d, fw
}

func TestDaemon(t *testing.T) {
	ctx := context.Background()
	f := tree(t, map[string]string{"etc/dast/guard.json": string(Default().encode()), "var/lib/dast-guard/lock": "", "etc/passwd": "root:x:0:0::/root:/bin/sh\n", "etc/group": "",
		"etc/ssh/sshd_config": "Port 22\n"})
	now := t0
	d, fw := newDaemon(t, f, &now)
	bad := func(a string) {
		for range 5 {
			now = now.Add(time.Second)
			d.message(ctx, message{now, "Failed password for root from " + a + " port 5 ssh2"})
		}
	}
	bad("192.0.2.1")
	n := subject(addr("192.0.2.1"))
	if !fw.have[n] {
		t.Fatal("not blocked")
	}
	// Another program flushes all rules.
	fw.have = nil
	d.check(ctx)
	if !fw.have[n] || !d.status.Active {
		t.Error("not restored")
	}
	loads := fw.loads
	d.check(ctx)
	if fw.loads != loads {
		t.Error("loaded again without a reason")
	}
	// The table is gone at the moment of the next attack.
	fw.have = nil
	bad("192.0.2.2")
	if len(fw.have) != 2 {
		t.Error(fw.have)
	}
	os.WriteFile(f.Host("/etc/ssh/sshd_config"), []byte("Port 2022\n"), 0o644)
	if d.check(ctx); !slices.Equal(fw.ports, []int{2022}) {
		t.Error(fw.ports)
	}
	fw.fail = errors.New("broken")
	if d.check(ctx); d.status.Active || d.handle(ctx, command{Do: doStatus}).Status.Active {
		t.Error("reported as active")
	}
	fw.fail = nil
	if d.check(ctx); !d.status.Active || d.status.Problem != "" {
		t.Error(d.status)
	}
	// A restart keeps the blocks with their remaining time, and the log is
	// not counted twice.
	now = now.Add(time.Minute)
	d.save()
	e, fw2 := newDaemon(t, f, &now)
	if len(fw2.have) != 2 || len(e.engine.list()) != 2 || !e.engine.list()[0].Until.Equal(d.engine.list()[0].Until) || !e.status.LastSeen.Equal(d.status.LastSeen) {
		t.Error(e.engine.list(), e.status)
	}
	if r := e.handle(ctx, command{Do: doFree, Addr: addr("192.0.2.1"), By: "ana"}); r.Error != "" || len(fw2.have) != 1 {
		t.Error(r, fw2.have)
	}
	if r := e.handle(ctx, command{Do: doBlock, Addr: addr("127.0.0.1")}); r.Error == "" {
		t.Error("blocked itself")
	}
	p := Default()
	p.Allow = []string{"192.0.2.0/24"}
	os.WriteFile(f.Host(PolicyPath), p.encode(), 0o644)
	if r := e.handle(ctx, command{Do: doReload}); r.Error != "" || len(fw2.have) != 0 {
		t.Error("the new exception does not count", r)
	}
	h, err := ReadHistory(f, 100)
	if err != nil || h[0].Kind != Changed || !slices.ContainsFunc(h, func(e Event) bool { return e.Kind == Blocked && e.User == "root" && e.Net == "192.0.2.1" }) {
		t.Error(h, err)
	}
	// Damaged state must not stop the protection.
	os.WriteFile(f.Host(statePath), []byte("{"), 0o600)
	if g, _ := newDaemon(t, f, &now); !g.status.Active || g.status.Problem == "" {
		t.Error(g.status)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	f := tree(t, map[string]string{"var/lib/dast-guard/lock": ""})
	h := &history{fs: f, path: historyPath}
	if err := os.WriteFile(f.Host(historyPath), bytes.Repeat([]byte("{}\n"), mostHistory/3+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := h.add(Event{Kind: "new"}); err != nil {
			t.Fatal(err)
		}
	}
	l, err := ReadHistory(f, 3)
	if err != nil || len(l) != 3 || l[1].Kind != "new" || l[2].Kind != "" {
		t.Error(l, err)
	}
}

func TestSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := tree(t, map[string]string{"run/dast-guard/x": ""})
	l, err := listen(f.Host(Socket))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	calls := make(chan call)
	go serve(ctx, l, calls)
	go func() {
		for c := range calls {
			c.answer <- reply{Status: &Status{Active: true}}
		}
	}()
	if s, err := Ask(f); err != nil || !s.Active {
		t.Error(s, err)
	}
	if _, err := ask(f, command{Do: doList}); (err == nil) != (os.Geteuid() == 0) {
		t.Error("the list is not only for root:", err)
	}
	for _, s := range []string{"garbage\n", strings.Repeat("x", 9999), "\n"} {
		c, err := net.Dial("unix", f.Host(Socket))
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(s))
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		var r reply
		if json.NewDecoder(c).Decode(&r) == nil {
			t.Errorf("%.5q got an answer", s)
		}
		c.Close()
	}
}

package remote

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/sshkeys"
)

const password = "server secret 1"

// server is a small SSH server whose user lives in a temporary directory. It
// reads authorized_keys like sshd.
type server struct {
	Server
	home     string
	mu       sync.Mutex
	keys     []ssh.Signer
	keyboard bool
}

func (s *server) setKeys(k ...ssh.Signer) { s.mu.Lock(); s.keys = k; s.mu.Unlock() }
func (s *server) setKeyboard(on bool)     { s.mu.Lock(); s.keyboard = on; s.mu.Unlock() }

func hostKey(t *testing.T, ec bool) ssh.Signer {
	t.Helper()
	var k any
	var err error
	if ec {
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		_, k, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func start(t *testing.T, keys ...ssh.Signer) *server {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	s := &server{home: t.TempDir(), keys: keys}
	s.Alias, s.Host, s.User = "test", "127.0.0.1", "ana"
	s.Port, _ = strconv.Atoi(port)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *server) serve(conn net.Conn) {
	s.mu.Lock()
	keys, keyboard := s.keys, s.keyboard
	s.mu.Unlock()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		b, _ := os.ReadFile(filepath.Join(s.home, ".ssh/authorized_keys"))
		for _, e := range sshkeys.Entries(string(b)) {
			if e.Fingerprint == ssh.FingerprintSHA256(k) {
				return nil, nil
			}
		}
		return nil, errors.New("no")
	}}
	check := func(p string) (*ssh.Permissions, error) {
		if p == password {
			return nil, nil
		}
		return nil, errors.New("no")
	}
	if keyboard {
		cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			a, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(a) != 1 {
				return nil, errors.New("no")
			}
			return check(a[0])
		}
	} else {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) { return check(string(p)) }
	}
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	c, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		conn.Close()
		return
	}
	defer c.Close()
	go ssh.DiscardRequests(reqs)
	for n := range chans {
		ch, rs, err := n.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range rs {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				var p struct{ Command string }
				ssh.Unmarshal(r.Payload, &p)
				cmd := exec.Command("/bin/sh", "-c", p.Command)
				cmd.Env = []string{"HOME=" + s.home, "PATH=/usr/bin:/bin"}
				cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
				code := struct{ Status uint32 }{}
				if cmd.Run() != nil {
					code.Status = 1
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(code))
				ch.Close()
			}
		}()
	}
}

func hosts(t *testing.T) Hosts {
	f := fsx.New(t.TempDir())
	os.MkdirAll(f.Host("/home/me"), 0o755)
	return Hosts{FS: f, Dir: "/home/me/.ssh"}
}

func identify(t *testing.T, h Hosts, s *server, want State) Identity {
	t.Helper()
	id, err := h.Identify(context.Background(), s.Server)
	if err != nil || id.State != want {
		t.Fatalf("state %v, want %v: %v", id.State, want, err)
	}
	return id
}

func TestServerIdentity(t *testing.T) {
	ctx, h := context.Background(), hosts(t)
	first, ec := hostKey(t, false), hostKey(t, true)
	s := start(t, first)
	auth := Auth{Password: password}

	id := identify(t, h, s, New)
	if id.Fingerprint != ssh.FingerprintSHA256(first.PublicKey()) {
		t.Error("wrong fingerprint")
	}
	if _, err := h.Connect(ctx, s.Server, auth); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatal("connected to an unknown server", err)
	}
	// Other entries, also unreadable ones, must survive.
	other := "# mine\nexample.org " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ec.PublicKey()))) + "\nbroken line here\n"
	os.MkdirAll(h.FS.Host(h.Dir), 0o700)
	os.WriteFile(h.FS.Host(h.own()), []byte(other), 0o600)
	if err := h.Trust(id); err != nil {
		t.Fatal(err)
	}
	b, _ := h.FS.ReadFile(h.own())
	if !strings.HasPrefix(string(b), other+"|1|") || strings.Contains(string(b), "127.0.0.1") {
		t.Errorf("%s", b)
	}
	identify(t, h, s, Known)

	// A second key of another type is no change, whatever the server prefers.
	s.setKeys(ec, first)
	identify(t, h, s, Known)
	c, err := h.Connect(ctx, s.Server, auth)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// Another key of the same type, or only another type: changed.
	for _, k := range []ssh.Signer{hostKey(t, false), hostKey(t, true)} {
		s.setKeys(k)
		id = identify(t, h, s, Changed)
		if len(id.Known) != 1 || !strings.HasSuffix(id.Known[0], ssh.FingerprintSHA256(first.PublicKey())) {
			t.Errorf("%+v", id)
		}
		if _, err := h.Connect(ctx, s.Server, auth); err == nil {
			t.Fatal("connected although the key changed")
		}
	}
	if err := h.Trust(id); err != nil {
		t.Fatal(err)
	}
	identify(t, h, s, Known)
	s.setKeys(first)
	identify(t, h, s, Changed) // the old key is no longer accepted
	if got := h.FS.ReadString(h.own()); !strings.HasPrefix(got, strings.TrimSpace(other)) || strings.Count(got, "|1|") != 1 {
		t.Error(got)
	}

	// Revoked and system-wide entries.
	line := knownhosts.Line([]string{s.Address()}, first.PublicKey())
	os.WriteFile(h.FS.Host(h.own()), []byte("@revoked * "+strings.SplitN(line, " ", 2)[1]+"\n"), 0o600)
	if id = identify(t, h, s, Revoked); h.Trust(id) == nil {
		t.Error("a revoked key was trusted")
	}
	os.MkdirAll(h.FS.Host("/etc/ssh"), 0o755)
	os.WriteFile(h.FS.Host(SystemKnown), []byte(line+"\n"), 0o644)
	os.Remove(h.FS.Host(h.own()))
	identify(t, h, s, Known)
	s.setKeys(hostKey(t, false))
	if id = identify(t, h, s, Changed); h.Trust(id) == nil {
		t.Error("replaced a key that the administrator recorded")
	}
}

func TestDeploy(t *testing.T) {
	ctx, h := context.Background(), hosts(t)
	s := start(t, hostKey(t, false))
	if err := h.Trust(identify(t, h, s, New)); err != nil {
		t.Fatal(err)
	}
	k, err := sshkeys.Generate(h.FS, "/home/me/.ssh/id", "me@here; rm -rf $HOME `id` 'x'", "pass phrase")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sshkeys.Signer(h.FS, k.Path, "pass phrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Try(ctx, s.Server, signer); !errors.Is(err, ErrRefused) {
		t.Fatal("the key works before it is installed", err)
	}
	if _, err := h.Connect(ctx, s.Server, Auth{Password: "wrong"}); !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "\"wrong\"") {
		t.Error(err)
	}
	for _, on := range []bool{true, false} {
		s.setKeyboard(on)
		c, err := h.Connect(ctx, s.Server, Auth{Password: password})
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	c, err := h.Connect(ctx, s.Server, Auth{Password: password})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	file := filepath.Join(s.home, ".ssh/authorized_keys")
	perm := func(p string) os.FileMode {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	if r, err := c.Install(ctx, k.Line); err != nil || r.Already {
		t.Fatal(err, r)
	}
	if b, _ := os.ReadFile(file); string(b) != k.Line+"\n" || perm(file) != 0o600 || perm(filepath.Dir(file)) != 0o700 {
		t.Errorf("%q", b)
	}
	if r, err := c.Install(ctx, k.Line); err != nil || !r.Already || r.Limited {
		t.Error("not idempotent", r, err)
	}
	if err := h.Try(ctx, s.Server, signer); err != nil {
		t.Error("the installed key does not work:", err)
	}

	// Existing content stays, without a line end at its end, too.
	first := sshkeys.Line(hostKey(t, false).PublicKey(), "first")
	old := "# keep\n" + `command="backup" ` + first
	os.WriteFile(file, []byte(old), 0o664)
	os.Chmod(file, 0o664)
	if _, err := c.Install(ctx, k.Line); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != old+"\n"+k.Line+"\n" || perm(file) != 0o644 {
		t.Errorf("%q %v", b, perm(file))
	}
	if r, err := c.Install(ctx, first); err != nil || !r.Already || !r.Limited {
		t.Error("a limited key is not reported", r, err)
	}

	// The key in use cannot be removed, any other can.
	by, err := h.Connect(ctx, s.Server, Auth{Signer: signer})
	if err != nil || by.KeyInUse != k.Fingerprint {
		t.Fatal(err, by.KeyInUse)
	}
	defer by.Close()
	if err := by.Uninstall(ctx, k.Fingerprint); err == nil || !strings.Contains(err.Error(), "uses that key") {
		t.Error(err)
	}
	if err := c.Uninstall(ctx, k.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != old+"\n" {
		t.Errorf("%q", b)
	}
	if b, _ := os.ReadFile(file + sshkeys.BackupSuffix); !strings.Contains(string(b), k.Line) {
		t.Error("the previous version was not kept")
	}
	if err := c.Uninstall(ctx, k.Fingerprint); err == nil {
		t.Error("removed a key that is not there")
	}
	if _, err := c.Run(ctx, replaceScript(1, 4), []byte("ab")); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Error("a cut transfer was accepted", err)
	}
	if b, _ := os.ReadFile(file); string(b) != old+"\n" {
		t.Errorf("%q", b)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := c.Run(short, "sleep 5", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}

func TestTargets(t *testing.T) {
	for s, ok := range map[string]bool{"ana@192.168.1.100": true, "Ana.B@srv-1.example.org": true, "dom@in@host": true, "ana@[::1]": true, "ana@::1": true,
		"host": false, "@host": false, "ana@": false, "ana@192.168.1.300": false, "ana@192.168.1": false, "-o@host": false, "ana@-h": false, "a b@host": false, "ana@ho st": false} {
		if _, _, err := ParseTarget(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestBook(t *testing.T) {
	b := Book{FS: hosts(t).FS, Path: "/home/me/.config/dast/servers.json"}
	s := Server{Alias: "Web", Host: "web.example.org", Port: 22, User: "ana"}
	if err := b.Put("", s); err != nil {
		t.Fatal(err)
	}
	if err := b.Put("", Server{Alias: "web", Host: "x", Port: 22, User: "a"}); err == nil {
		t.Error("the same name was used twice")
	}
	s.Alias, s.Port = "Mail", 2222
	if err := b.Put("Web", s); err != nil {
		t.Fatal(err)
	}
	if l, err := b.Load(); err != nil || len(l) != 1 || l[0] != s || l[0].String() != "ana@web.example.org:2222" {
		t.Errorf("%v %+v", err, l)
	}
	if st, _ := b.FS.Stat(b.Path); st.Mode().Perm() != 0o600 {
		t.Error("others can read the profiles")
	}
	if err := b.Remove("Mail"); err != nil {
		t.Error(err)
	}
	os.WriteFile(b.FS.Host(b.Path), []byte(`{"version":1,"servers":[{"alias":"x","host":"-oProxyCommand=x","port":22,"user":"a"}]}`), 0o600)
	if _, err := b.Load(); err == nil {
		t.Error("a dangerous host was accepted")
	}
}

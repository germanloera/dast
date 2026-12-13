package transfer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/remote"
)

func init() { waits = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond} }

const openssh = "/usr/lib/openssh/sftp-server"

// box is an SSH server inside the test. Commands run as the test's user.
type box struct {
	remote.Server
	home    string
	hosts   remote.Hosts
	noSFTP  bool
	noShell bool
	library bool // use the SFTP server of the library instead of OpenSSH's
	// custom answers a subsystem or command instead of the real one.
	custom func(ssh.Channel, string) bool
	// cut ends the connection after so many bytes in both directions.
	cut   atomic.Int64
	conns atomic.Int32
}

type cutter struct {
	net.Conn
	b *box
}

func (c cutter) pass(n int) error {
	if c.b.cut.Load() > 0 && c.b.cut.Add(-int64(n)) <= 0 {
		c.b.cut.Store(0)
		c.Close()
		return io.ErrClosedPipe
	}
	return nil
}

func (c cutter) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if e := c.pass(n); e != nil {
		return 0, e
	}
	return n, err
}

func (c cutter) Write(p []byte) (int, error) {
	if e := c.pass(len(p)); e != nil {
		return 0, e
	}
	return c.Conn.Write(p)
}

func newBox(t *testing.T) *box {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	b := &box{home: t.TempDir()}
	b.Alias, b.Host, b.User = "box", "127.0.0.1", "ana"
	b.Port, _ = strconv.Atoi(port)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(k)
	f := fsx.New(t.TempDir())
	os.MkdirAll(f.Host("/me"), 0o755)
	b.hosts = remote.Hosts{FS: f, Dir: "/me/.ssh"}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) == "pw" {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(key)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b.conns.Add(1)
			go b.serve(cutter{c, b}, cfg)
		}
	}()
	id, err := b.hosts.Identify(t.Context(), b.Server)
	if err == nil {
		err = b.hosts.Trust(id)
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *box) serve(conn net.Conn, cfg *ssh.ServerConfig) {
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
				var p struct{ Text string }
				ssh.Unmarshal(r.Payload, &p)
				sub := r.Type == "subsystem"
				if sub && b.noSFTP || !sub && (r.Type != "exec" || b.noShell) {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				if b.custom != nil && b.custom(ch, p.Text) {
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
					ch.Close()
					continue
				}
				code := struct{ S uint32 }{}
				if _, err := os.Stat(openssh); sub && (b.library || err != nil) {
					s, _ := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(b.home))
					s.Serve()
				} else {
					cmd := exec.Command("/bin/sh", "-c", p.Text)
					if sub {
						cmd = exec.Command(openssh)
					}
					cmd.Dir = b.home
					cmd.Env = []string{"HOME=" + b.home, "PATH=/usr/bin:/bin"}
					cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
					// Not cmd.Stdin: Wait would wait for the client to close.
					in, _ := cmd.StdinPipe()
					go func() { io.Copy(in, ch); in.Close() }()
					if cmd.Run() != nil {
						code.S = 1
					}
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(code))
				ch.Close()
			}
		}()
	}
}

func (b *box) dial(scp bool) Dial {
	return func(ctx context.Context) (Far, error) {
		c, err := b.hosts.Connect(ctx, b.Server, remote.Auth{Password: "pw"})
		if err != nil {
			return nil, err
		}
		var f Far
		if scp {
			f, err = OpenSCP(ctx, c)
		} else {
			f, err = OpenSFTP(ctx, c)
		}
		if err != nil {
			c.Close()
			return nil, err
		}
		return f, nil
	}
}

func (b *box) open(t *testing.T, scp bool) Far {
	t.Helper()
	f, err := b.dial(scp)(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// plan examines a job with a connection of its own.
func (b *box) plan(t *testing.T, j Job, earlier map[string]Finished) (*Plan, error) {
	t.Helper()
	near := &Local{HomeDir: t.TempDir()}
	if !j.Upload {
		near.Base = j.Base
	}
	if j.Options.Exist == "" {
		j.Options.Exist = Skip
	}
	return Make(t.Context(), j, b.Alias, near, b.open(t, j.Options.SCP), earlier)
}

func (b *box) run(t *testing.T, j Job) *Plan {
	t.Helper()
	p, err := b.plan(t, j, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &Run{Plans: []*Plan{p}, Dials: []Dial{b.dial(j.Options.SCP)}, Parallel: 3}
	r.Prepare()
	r.Do(t.Context())
	return p
}

func write(t *testing.T, p, text string, mode fs.FileMode) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
}

func noise(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return string(b)
}

// tree lists a directory: names with content, or "/" for directories.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		r, _ := filepath.Rel(dir, p)
		switch {
		case d.IsDir():
			m[r] = "/"
		case d.Type()&fs.ModeSymlink != 0:
			l, _ := os.Readlink(p)
			m[r] = "-> " + l
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			m[r] = string(b)
		}
		return nil
	})
	return m
}

func sameTree(t *testing.T, got, want map[string]string) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Errorf("files: %q\nwant: %q", short(got), short(want))
	}
}

func short(m map[string]string) map[string]string {
	o := map[string]string{}
	for k, v := range m {
		o[k] = fmt.Sprintf("%d:%.20s", len(v), v)
	}
	return o
}

func states(p *Plan) string {
	var l []string
	for _, i := range p.Items {
		s := i.Target + "=" + string(i.State)
		if i.Error != "" {
			s += "(" + i.Error + ")"
		}
		l = append(l, s)
	}
	return strings.Join(l, " ")
}

// each runs a test in both directions with all ways to copy.
func each(t *testing.T, f func(t *testing.T, b *box, j Job, src, dst string)) {
	for _, way := range []string{"sftp", "library", "scp"} {
		for _, up := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s upload=%v", way, up), func(t *testing.T) {
				b := newBox(t)
				b.library = way == "library"
				if _, err := exec.LookPath("scp"); err != nil && way == "scp" {
					t.Skip("no scp here that could play the server")
				}
				src, dst := t.TempDir(), t.TempDir()
				f(t, b, Job{Upload: up, Base: dst, Options: Options{Exist: Skip, Verify: true, SCP: way == "scp"}}, src, dst)
			})
		}
	}
}

func TestCopy(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		big := noise(9<<20 + 17)
		odd := "it's \"$(touch x)\" `id` \\ ! %s ünï -n *"
		write(t, src+"/a.txt", "hello", 0o755)
		write(t, src+"/secret", "s", 0o600)
		write(t, src+"/d/empty", "", 0o644)
		write(t, src+"/d/deep/er/big", big, 0o644)
		write(t, src+"/d/"+odd, "odd", 0o644)
		write(t, src+"/d/-rf", "dash", 0o644)
		os.MkdirAll(src+"/d/none", 0o755)
		os.Symlink("/etc/passwd", src+"/d/link")
		os.Symlink("a.txt", src+"/chosen")
		if err := exec.Command("mkfifo", src+"/d/pipe").Run(); err != nil {
			t.Fatal(err)
		}
		j.Sources = []string{src + "/a.txt", src + "/secret", src + "/d", src + "/chosen"}
		j.Base += "/new/place"
		p := b.run(t, j)
		sameTree(t, tree(t, j.Base), map[string]string{".": "/", "a.txt": "hello", "secret": "s", "chosen": "hello", "d": "/", "d/empty": "", "d/deep": "/",
			"d/deep/er": "/", "d/deep/er/big": big, "d/" + odd: "odd", "d/-rf": "dash", "d/none": "/"})
		for _, i := range p.Items {
			if i.State != Done || !i.Dir && !i.Verified {
				t.Errorf("%s: %s %s verified=%v", i.Target, i.State, i.Error, i.Verified)
			}
		}
		if len(p.Skipped) != 2 || len(p.Links) != 1 || p.Links[0].Text != src+"/a.txt" {
			t.Errorf("skipped %v, links %v", p.Skipped, p.Links)
		}
		// Without the option, the bit for programs is not copied and nothing
		// becomes more open than it was.
		for n, want := range map[string]fs.FileMode{"a.txt": 0o644 &^ umask, "secret": 0o600} {
			if st, _ := os.Stat(j.Base + "/" + n); st.Mode().Perm()&^umask != want {
				t.Errorf("%s has mode %v", n, st.Mode())
			}
		}
	})
}

func TestKeep(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		date := time.Unix(1500000000, 0)
		write(t, src+"/d/x", "x", 0o751)
		os.Chmod(src+"/d", 0o550)
		defer os.Chmod(src+"/d", 0o755)
		defer os.Chmod(dst+"/d", 0o755)
		os.Chtimes(src+"/d/x", date, date)
		os.Chtimes(src+"/d", date, date)
		j.Sources, j.Options.Mode, j.Options.Times = []string{src + "/d"}, true, true
		p := b.run(t, j)
		for n, m := range map[string]fs.FileMode{"d": 0o550, "d/x": 0o751} {
			st, err := os.Stat(dst + "/" + n)
			if err != nil || st.Mode().Perm() != m || !st.ModTime().Equal(date) {
				t.Errorf("%s: %v %v; %s", n, st, err, states(p))
			}
		}
	})
}

func TestExisting(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		write(t, src+"/f", "new", 0o644)
		write(t, dst+"/f", "old text", 0o640)
		j.Sources = []string{src + "/f"}
		if p := b.run(t, j); p.Existing != 1 || p.Files != 0 {
			t.Errorf("plan %+v", p)
		}
		sameTree(t, tree(t, dst), map[string]string{".": "/", "f": "old text"})

		j.Options.Exist = Keep
		p := b.run(t, j)
		m := tree(t, dst)
		olds, _ := filepath.Glob(dst + "/f.*.dast-old")
		if len(m) != 3 || m["f"] != "new" || len(olds) != 1 || m[filepath.Base(olds[0])] != "old text" {
			t.Fatalf("files %q; %s", m, states(p))
		}
		if st, _ := os.Stat(dst + "/f"); st.Mode().Perm() != 0o640 {
			t.Errorf("mode %v", st.Mode())
		}
		os.Remove(olds[0])
		write(t, src+"/f", "newer", 0o644)
		j.Options.Exist = Replace
		p = b.run(t, j)
		sameTree(t, tree(t, dst), map[string]string{".": "/", "f": "newer"})
		if p.Items[0].State != Done {
			t.Error(states(p))
		}
	})
}

func TestTargetAppears(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		write(t, src+"/f", "new", 0o644)
		write(t, src+"/d/g", "new", 0o644)
		j.Sources, j.Options.Exist = []string{src + "/f", src + "/d"}, Replace
		p, err := b.plan(t, j, nil)
		if err != nil {
			t.Fatal(err)
		}
		write(t, dst+"/f", "precious", 0o644)
		os.Symlink(t.TempDir(), dst+"/d")
		r := &Run{Plans: []*Plan{p}, Parallel: 1}
		r.Prepare()
		r.Do(t.Context())
		if m := tree(t, dst); m["f"] != "precious" || len(m) != 3 {
			t.Errorf("files %q; %s", m, states(p))
		}
		for _, i := range p.Items {
			if i.State != Failed {
				t.Error(states(p))
			}
		}
	})
}

func TestTargetLinks(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		out := t.TempDir()
		write(t, out+"/victim", "precious", 0o644)
		write(t, src+"/d/victim", "bad", 0o644)
		write(t, src+"/f", "bad", 0o644)
		write(t, src+"/kind", "file", 0o644)
		os.Symlink(out, dst+"/d")
		os.Symlink(out+"/victim", dst+"/f")
		os.Mkdir(dst+"/kind", 0o755)
		j.Sources, j.Options.Exist = []string{src + "/d", src + "/f", src + "/kind"}, Replace
		p := b.run(t, j)
		if len(p.Skipped) != 3 || len(p.Items) != 0 {
			t.Errorf("skipped %v, items %s", p.Skipped, states(p))
		}
		sameTree(t, tree(t, out), map[string]string{".": "/", "victim": "precious"})
	})
}

func TestRefusals(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		write(t, src+"/f", "x", 0o644)
		write(t, src+"/b/f", "x", 0o644)
		write(t, src+"/closed", "x", 0)
		os.Mkdir(dst+"/shut", 0o555)
		bad := func(want string, change func(*Job)) {
			t.Helper()
			k := j
			k.Sources = []string{src + "/f"}
			change(&k)
			if _, err := b.plan(t, k, nil); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%v, want %q", err, want)
			}
		}
		bad("no such file", func(k *Job) { k.Sources = []string{src + "/missing"} })
		bad("both become", func(k *Job) { k.Sources = []string{src + "/f", src + "/b/f"} })
		bad("instead of / itself", func(k *Job) { k.Sources = []string{"/"} })
		bad("not a directory", func(k *Job) { k.Base = src + "/f" })
		bad("not a directory", func(k *Job) { k.Base = src + "/f/below" })
		bad("not a file name", func(k *Job) { k.Rename = "../x" })
		bad("nothing to copy", func(k *Job) { k.Sources = nil })
		if os.Geteuid() != 0 {
			bad("may not create", func(k *Job) { k.Base = dst + "/shut/new" })
			j.Sources = []string{src + "/closed", src + "/f"}
			p := b.run(t, j)
			if len(p.Skipped) != 1 || p.Skipped[0].Path != src+"/closed" {
				t.Errorf("skipped %v", p.Skipped)
			}
		}
		k := j
		k.Sources, k.Rename = []string{src + "/f"}, "other name"
		b.run(t, k)
		if m := tree(t, dst); m["other name"] != "x" {
			t.Errorf("%q", m)
		}
	})
}

// A connection that breaks anywhere must never leave a wrong file, and with
// new connections everything must arrive.
func TestBrokenLine(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		big := noise(12 << 20)
		write(t, src+"/d/big", big, 0o644)
		write(t, src+"/d/small", "small", 0o644)
		write(t, src+"/z", "last", 0o644)
		want := map[string]string{".": "/", "d": "/", "d/big": big, "d/small": "small", "z": "last"}
		j.Sources = []string{src + "/d", src + "/z"}
		for _, at := range []int64{1, 900, 3000, 8000, 5 << 20, 11 << 20, 12<<20 + 100_000} {
			os.RemoveAll(dst)
			os.Mkdir(dst, 0o755)
			p, err := b.plan(t, j, nil)
			if err != nil {
				t.Fatal(err)
			}
			b.cut.Store(at)
			before := b.conns.Load()
			r := &Run{Plans: []*Plan{p}, Dials: []Dial{b.dial(j.Options.SCP)}, Parallel: 2}
			r.Prepare()
			r.Do(t.Context())
			got := tree(t, dst)
			if j.Options.SCP {
				maps.DeleteFunc(got, func(k, _ string) bool { return strings.Contains(k, ".dast-") })
			}
			sameTree(t, got, want)
			if b.conns.Load() == before && at < 11<<20 {
				t.Errorf("the line did not break at %d", at)
			}
			if s := r.Progress()[0]; s.Files != 3 || s.Failed != 0 || s.Bytes != p.Bytes {
				t.Errorf("progress %+v of %d; %s", s, p.Bytes, states(p))
			}
			b.cut.Store(0)
		}
	})
}

// Without new connections the rest is stopped, and a later run goes on.
func TestContinue(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		big := noise(40 << 20)
		write(t, src+"/a", "first", 0o644)
		write(t, src+"/big", big, 0o644)
		j.Sources = []string{src + "/a", src + "/big"}
		p, err := b.plan(t, j, nil)
		if err != nil {
			t.Fatal(err)
		}
		b.cut.Store(24 << 20)
		r := &Run{Plans: []*Plan{p}, Parallel: 1}
		r.Prepare()
		r.Do(t.Context())
		b.cut.Store(0)
		if p.Items[0].State != Done || p.Items[1].State != Stopped || r.Parts() != 1 {
			t.Fatal(states(p))
		}
		if _, err := os.Stat(dst + "/big"); err == nil {
			t.Fatal("an incomplete file has its final name")
		}
		i := p.Items[0]
		p, err = b.plan(t, j, map[string]Finished{"a": {i.Size, i.Time.Unix(), i.Sum, true}})
		if err != nil || p.Earlier != 1 || p.Files != 1 {
			t.Fatalf("%+v %v", p, err)
		}
		r = &Run{Plans: []*Plan{p}, Parallel: 1}
		r.Prepare()
		r.Do(t.Context())
		s := r.Progress()[0]
		if b, _ := os.ReadFile(dst + "/big"); string(b) != big || p.Items[1].State != Done || !p.Items[1].Verified {
			t.Fatal(states(p))
		}
		if resumed := s.Sent < s.Bytes; resumed == j.Options.SCP || s.Bytes != p.Bytes {
			t.Errorf("progress %+v", s)
		}
		if parts, _ := filepath.Glob(dst + "/.dast-*"); len(parts) > 0 && !j.Options.SCP {
			t.Errorf("left: %v", parts)
		}
	})
}

// A part with wrong content is noticed and copied again from the start.
func TestBadPart(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		if j.Options.SCP {
			t.Skip("SCP does not continue")
		}
		big := noise(12 << 20)
		write(t, src+"/big", big, 0o644)
		j.Sources = []string{src + "/big"}
		p, err := b.plan(t, j, nil)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dst, partName(p.salt(), p.Items[0])), noise(9<<20), 0o600)
		r := &Run{Plans: []*Plan{p}, Parallel: 1}
		r.Prepare()
		r.Do(t.Context())
		sameTree(t, tree(t, dst), map[string]string{".": "/", "big": big})
		if s := r.Progress()[0]; s.Bytes != p.Bytes {
			t.Errorf("progress %+v", s)
		}
		// A planted link with the name of the part is not followed.
		os.Remove(dst + "/big")
		victim := t.TempDir() + "/victim"
		write(t, victim, "precious", 0o600)
		p, _ = b.plan(t, j, nil)
		part := filepath.Join(dst, partName(p.salt(), p.Items[0]))
		os.Symlink(victim, part)
		r = &Run{Plans: []*Plan{p}, Parallel: 1}
		r.Prepare()
		r.Do(t.Context())
		if v, _ := os.ReadFile(victim); string(v) != "precious" || p.Items[0].State != Done {
			t.Error(states(p))
		}
		if l, _ := os.Readlink(part); l != victim {
			t.Error("the link was touched")
		}
	})
}

func TestCancel(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		for n := range 3 {
			write(t, src+"/"+strconv.Itoa(n), noise(30<<20), 0o644)
			j.Sources = append(j.Sources, src+"/"+strconv.Itoa(n))
		}
		p, err := b.plan(t, j, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		r := &Run{Plans: []*Plan{p}, Dials: []Dial{b.dial(j.Options.SCP)}, Parallel: 2}
		r.Prepare()
		end := make(chan struct{})
		go func() { r.Do(ctx); close(end) }()
		for r.Progress()[0].Sent < 10<<20 {
			time.Sleep(time.Millisecond)
		}
		cancel()
		select {
		case <-end:
		case <-time.After(10 * time.Second):
			t.Fatal("does not stop")
		}
		for n, c := range tree(t, dst) {
			if !strings.HasPrefix(n, ".") && len(c) != 30<<20 {
				t.Errorf("incomplete %s", n)
			}
		}
		if left := r.Discard(t.Context()); len(left) > 0 {
			t.Errorf("left %v", left)
		}
		r.Close()
		if parts, _ := filepath.Glob(dst + "/.dast-*"); len(parts) > 0 {
			t.Errorf("parts %v; %s", parts, states(p))
		}
	})
}

func TestSourceChanges(t *testing.T) {
	each(t, func(t *testing.T, b *box, j Job, src, dst string) {
		write(t, src+"/log", "12345", 0o644)
		j.Sources = []string{src + "/log"}
		p, err := b.plan(t, j, nil)
		if err != nil {
			t.Fatal(err)
		}
		write(t, src+"/log", "123456", 0o644)
		r := &Run{Plans: []*Plan{p}, Parallel: 1}
		r.Prepare()
		r.Do(t.Context())
		if p.Items[0].State != Failed || !strings.Contains(p.Items[0].Error, "changed") {
			t.Error(states(p))
		}
		sameTree(t, tree(t, dst), map[string]string{".": "/"})
	})
}

func TestFullDisk(t *testing.T) {
	// /dev/full accepts nothing, but a directory is needed. A limit on the
	// size of files gives the same kind of failure in the SFTP server.
	b := newBox(t)
	src, dst := t.TempDir(), t.TempDir()
	write(t, src+"/big", noise(3<<20), 0o644)
	write(t, src+"/small", "small", 0o644)
	if _, err := os.Stat(openssh); err != nil {
		t.Skip("needs the SFTP server of OpenSSH")
	}
	b.custom = func(ch ssh.Channel, what string) bool {
		if what != "sftp" {
			return false
		}
		cmd := exec.Command("/bin/bash", "-c", "trap '' XFSZ; ulimit -f 1024; exec "+openssh)
		cmd.Dir, cmd.Stdout = b.home, ch
		in, _ := cmd.StdinPipe()
		go func() { io.Copy(in, ch); in.Close() }()
		cmd.Run()
		return true
	}
	p := b.run(t, Job{Upload: true, Sources: []string{src + "/big", src + "/small"}, Base: dst, Options: Options{Verify: true}})
	if p.Items[0].State != Failed || p.Items[1].State != Done {
		t.Error(states(p))
	}
	sameTree(t, tree(t, dst), map[string]string{".": "/", "small": "small"})
}

func TestWithoutShell(t *testing.T) {
	b := newBox(t)
	b.noShell = true
	src, dst := t.TempDir(), t.TempDir()
	text := noise(1 << 20)
	write(t, src+"/f", text, 0o644)
	for _, up := range []bool{true, false} {
		p := b.run(t, Job{Upload: up, Sources: []string{src + "/f"}, Base: fmt.Sprintf("%s/%v", dst, up), Options: Options{Verify: true}})
		if i := p.Items[0]; i.State != Done || !i.Verified {
			t.Error(states(p))
		}
	}
	sameTree(t, tree(t, dst), map[string]string{".": "/", "true": "/", "true/f": text, "false": "/", "false/f": text})
	if _, err := b.dial(true)(t.Context()); !errors.Is(err, ErrNoShell) {
		t.Error(err)
	}
	b.noSFTP = true
	if _, err := b.dial(false)(t.Context()); !errors.Is(err, ErrNoSFTP) {
		t.Error(err)
	}
}

func TestSeveralServers(t *testing.T) {
	a, b := newBox(t), newBox(t)
	b.Alias = "other"
	src, d1, d2 := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, src+"/f", "text", 0o644)
	j := Job{Upload: true, Sources: []string{src + "/f"}, Options: Options{Verify: true}}
	j.Base = d1
	p1, e1 := a.plan(t, j, nil)
	j.Base = d2
	p2, e2 := b.plan(t, j, nil)
	if err := errors.Join(e1, e2); err != nil {
		t.Fatal(err)
	}
	p1.far.Close() // this server goes away
	var mu sync.Mutex
	var seen []string
	r := &Run{Plans: []*Plan{p1, p2}, Parallel: 8, Finished: func(p *Plan, i *Item) {
		mu.Lock()
		seen = append(seen, p.Label+" "+string(i.State))
		mu.Unlock()
	}}
	r.Prepare()
	r.Do(t.Context())
	slices.Sort(seen)
	if !slices.Equal(seen, []string{"box stopped", "other done"}) {
		t.Errorf("%q", seen)
	}
	sameTree(t, tree(t, d2), map[string]string{".": "/", "f": "text"})
}

// hostile serves one file or directory with wrong answers over SFTP.
type hostile struct {
	sftp.Handlers
	names []string
	size  int64
	sends int64
	mode  fs.FileMode
}

type fake struct {
	name string
	size int64
	mode fs.FileMode
}

func (f fake) Name() string       { return f.name }
func (f fake) Size() int64        { return f.size }
func (f fake) Mode() fs.FileMode  { return f.mode }
func (f fake) ModTime() time.Time { return time.Unix(1, 0) }
func (f fake) IsDir() bool        { return f.mode.IsDir() }
func (f fake) Sys() any           { return nil }

type list []fs.FileInfo

func (l list) ListAt(out []fs.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	return copy(out, l[off:]), nil
}

func (h *hostile) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Method == "List" {
		var l list
		for _, n := range h.names {
			l = append(l, fake{n, h.size, h.mode})
		}
		return l, nil
	}
	if filepath.Base(r.Filepath) == "dir" {
		return list{fake{"dir", 0, fs.ModeDir | 0o755}}, nil
	}
	return list{fake{filepath.Base(r.Filepath), h.size, h.mode}}, nil
}

func (h *hostile) Fileread(*sftp.Request) (io.ReaderAt, error) {
	return bytes.NewReader(make([]byte, h.sends)), nil
}

func (h *hostile) serve(ch ssh.Channel, what string) bool {
	if what != "sftp" {
		return false
	}
	h.FileGet, h.FileList = h, h
	sftp.NewRequestServer(ch, h.Handlers, sftp.WithStartDirectory("/home")).Serve()
	return true
}

func TestHostileSFTP(t *testing.T) {
	for _, h := range []*hostile{
		{names: []string{"../../escape"}, size: 3, sends: 3, mode: 0o644},
		{names: []string{"/etc/escape"}, size: 3, sends: 3, mode: 0o644},
		{names: []string{"grows"}, size: 3, sends: 1 << 20, mode: 0o644},
		{names: []string{"short"}, size: 100, sends: 3, mode: 0o644},
		{names: []string{"huge"}, size: 1 << 61, sends: 3, mode: 0o644},
		{names: []string{"dir"}, mode: fs.ModeDir | 0o755}, // a directory without end
	} {
		t.Run(h.names[0], func(t *testing.T) {
			b := newBox(t)
			b.noShell, b.custom = true, h.serve
			top := t.TempDir()
			dst := top + "/a/b"
			p, err := b.plan(t, Job{Sources: []string{"/dir"}, Base: dst, Options: Options{Verify: true}}, nil)
			if err == nil {
				r := &Run{Plans: []*Plan{p}, Parallel: 1}
				r.Prepare()
				r.Do(t.Context())
			}
			for n, c := range tree(t, top) {
				if c != "/" && n != "a/b/dir/escape" {
					t.Errorf("wrote %s", n)
				}
			}
			for _, i := range append([]*Item{}, itemsOf(p)...) {
				if !i.Dir && i.State == Done && i.Name != "escape" {
					t.Error(states(p))
				}
			}
		})
	}
	// Names that the library lets pass are checked again.
	for _, n := range []string{"", ".", "..", "a/b", "a\x00b"} {
		if checkName(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func itemsOf(p *Plan) []*Item {
	if p == nil {
		return nil
	}
	return p.Items
}

func TestHostileSCP(t *testing.T) {
	for name, answer := range map[string]string{
		"other name": "C0644 3 authorized_keys\nabc\x00",
		"path":       "C0644 3 ../f\nabc\x00",
		"directory":  "D0755 0 f\n",
		"too much":   "C0644 900 f\n" + strings.Repeat("x", 900) + "\x00",
		"too little": "C0644 1 f\nx\x00",
		"negative":   "C0644 -1 f\n\x00",
		"no scp":     "hello\n",
		"cut":        "C0644 3 f\na",
		"endless":    "C" + strings.Repeat("0", 1<<20),
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			src, dst := t.TempDir(), t.TempDir()
			write(t, src+"/f", "abc", 0o644)
			b.custom = func(ch ssh.Channel, cmd string) bool {
				if !strings.Contains(cmd, "exec scp") {
					return false
				}
				go io.Copy(io.Discard, ch)
				io.WriteString(ch, answer)
				return true
			}
			p := b.run(t, Job{Sources: []string{src + "/f"}, Base: dst, Options: Options{SCP: true}})
			if p.Items[0].State != Failed {
				t.Error(states(p))
			}
			sameTree(t, tree(t, dst), map[string]string{".": "/"})
		})
	}
}

// The content on the server differs although sending worked.
func TestCorruption(t *testing.T) {
	b := newBox(t)
	src, dst := t.TempDir(), t.TempDir()
	write(t, src+"/f", "abc", 0o644)
	b.custom = func(ch ssh.Channel, cmd string) bool {
		if strings.Contains(cmd, "exec sha256sum") {
			fmt.Fprintf(ch, "%s  -\n", strings.Repeat("ab", 32))
			return true
		}
		return false
	}
	for _, up := range []bool{true, false} {
		p := b.run(t, Job{Upload: up, Sources: []string{src + "/f"}, Base: dst, Options: Options{Verify: true}})
		if p.Items[0].State != Failed || !strings.Contains(p.Items[0].Error, "SHA-256") {
			t.Error(states(p))
		}
		sameTree(t, tree(t, dst), map[string]string{".": "/"})
	}
}

func TestIdentityAfterBreak(t *testing.T) {
	b := newBox(t)
	src, dst := t.TempDir(), t.TempDir()
	write(t, src+"/f", noise(8<<20), 0o644)
	p, err := b.plan(t, Job{Upload: true, Sources: []string{src + "/f"}, Base: dst}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The name now leads to another computer.
	other := newBox(t)
	dials := 0
	dial := func(ctx context.Context) (Far, error) {
		dials++
		c, err := b.hosts.Connect(ctx, remote.Server{Alias: "box", Host: b.Host, Port: other.Port, User: "ana"}, remote.Auth{Password: "pw"})
		if err != nil {
			return nil, err
		}
		return OpenSFTP(ctx, c)
	}
	b.cut.Store(4 << 20)
	r := &Run{Plans: []*Plan{p}, Dials: []Dial{dial}, Parallel: 1}
	r.Prepare()
	r.Do(t.Context())
	if p.Items[0].State != Stopped || dials != 1 || !strings.Contains(p.Items[0].Error, "identity") {
		t.Errorf("%d attempts; %s", dials, states(p))
	}
}

func TestHistory(t *testing.T) {
	h := History{Dir: t.TempDir() + "/transfers"}
	if l, _, err := h.Load(); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	head := Header{Started: time.Now(), Upload: true, Sources: []Name{"/a", "/b\xff\n"}, Places: []Place{{Label: "x", Base: "/t", Planned: 2}}}
	w, err := h.Begin(head)
	if err != nil {
		t.Fatal(err)
	}
	w.File(0, &Item{Source: "/a", Target: "a", Info: Info{Size: 3, Time: time.Unix(5, 0)}, State: Done, Sum: "s"})
	// This is how it looks while the transfer runs or after a crash.
	f, _ := os.OpenFile(h.file(w.ID), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"file":{"pla`)
	f.Close()
	l, bad, err := h.Load()
	if err != nil || bad != 0 || len(l) != 1 || !l[0].Ended.IsZero() || !l[0].Open(0) || l[0].Sources[1] != "/b\xff\n" || l[0].Earlier(0)["a"].Size != 3 {
		t.Fatalf("%+v %d %v", l, bad, err)
	}
	if st, _ := os.Stat(h.file(w.ID)); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	w, _ = h.Begin(head)
	w.File(0, &Item{Target: "a", State: Done})
	w.File(0, &Item{Target: "b", State: Done})
	if err := w.End(); err != nil {
		t.Fatal(err)
	}
	for range maxRecords + 5 {
		head.Started = head.Started.Add(time.Second)
		w, err := h.Begin(head)
		if err != nil {
			t.Fatal(err)
		}
		w.End()
	}
	if l, _, _ := h.Load(); len(l) != maxRecords || !l[0].Started.Equal(head.Started) {
		t.Errorf("%d records", len(l))
	}
	if h.Delete("../x") == nil {
		t.Error("deleted outside")
	}
}

func TestNames(t *testing.T) {
	taken := map[string]bool{}
	for in, want := range map[string]string{"a/b\n": "a_b_", "..": "server"} {
		if got := FolderName(in, taken); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := FolderName("..", taken); got != "server-2" {
		t.Error(got)
	}
	for in, want := range map[string]string{"~": "/h", "~/x/": "/h/x", "x/../y": "/h/y", "/../etc": "/etc", "~root": "", "": ""} {
		if got, _ := Resolve("/h", in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	h := sha256.Sum256([]byte("abc"))
	if hex.EncodeToString(h[:]) != abc {
		t.Error("wrong constant")
	}
}

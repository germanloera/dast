// Package sshbox is an SSH server for unit tests. It offers SFTP and runs
// commands as the user of the test, and can be told to misbehave.
package sshbox

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/remote"
)

// Password opens the server.
const Password = "server secret 2"

// OpenSSH is the real SFTP server, used if it is installed.
const OpenSSH = "/usr/lib/openssh/sftp-server"

// Box is an SSH server inside the test. Commands run as the test's user.
type Box struct {
	remote.Server
	Home    string
	Hosts   remote.Hosts
	NoSFTP  bool
	NoShell bool
	Library bool // use the SFTP server of the library instead of OpenSSH's
	// Custom answers a subsystem or command instead of the real one.
	Custom func(ssh.Channel, string) bool
	// Cut ends the connection after so many bytes in both directions.
	Cut   atomic.Int64
	Conns atomic.Int32
	// Delay is the time that everything the server sends needs on its way.
	Delay atomic.Int64
}

type cutter struct {
	net.Conn
	b *Box
}

func (c cutter) pass(n int) error {
	if c.b.Cut.Load() > 0 && c.b.Cut.Add(-int64(n)) <= 0 {
		c.b.Cut.Store(0)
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

// New starts a server whose key is already trusted by Hosts.
func New(t *testing.T) *Box {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	b := &Box{Home: t.TempDir()}
	b.Alias, b.Host, b.User = "box", "127.0.0.1", "ana"
	b.Port, _ = strconv.Atoi(port)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(k)
	f := fsx.New(t.TempDir())
	os.MkdirAll(f.Host("/me"), 0o755)
	b.Hosts = remote.Hosts{FS: f, Dir: "/me/.ssh"}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) == Password {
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
			b.Conns.Add(1)
			if d := time.Duration(b.Delay.Load()); d > 0 {
				c = far(c, d)
			}
			go b.serve(cutter{c, b}, cfg)
		}
	}()
	id, err := b.Hosts.Identify(t.Context(), b.Server)
	if err == nil {
		err = b.Hosts.Trust(id)
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *Box) serve(conn net.Conn, cfg *ssh.ServerConfig) {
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
				if sub && b.NoSFTP || !sub && (r.Type != "exec" || b.NoShell) {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				if b.Custom != nil && b.Custom(ch, p.Text) {
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
					ch.Close()
					continue
				}
				code := struct{ S uint32 }{}
				if _, err := os.Stat(OpenSSH); sub && (b.Library || err != nil) {
					s, _ := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(b.Home))
					s.Serve()
				} else {
					cmd := exec.Command("/bin/sh", "-c", p.Text)
					if sub {
						cmd = exec.Command(OpenSSH)
					}
					cmd.Dir = b.Home
					cmd.Env = []string{"HOME=" + b.Home, "PATH=/usr/bin:/bin"}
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

// far puts a slow line, which is not narrow, in front of a connection.
func far(c net.Conn, d time.Duration) net.Conn {
	type piece struct {
		b  []byte
		at time.Time
	}
	line := make(chan piece, 4096)
	go func() {
		for p := range line {
			time.Sleep(time.Until(p.at))
			if _, err := c.Write(p.b); err != nil {
				c.Close()
			}
		}
		c.Close()
	}()
	return &distant{Conn: c, send: func(b []byte) { line <- piece{append([]byte(nil), b...), time.Now().Add(d)} }}
}

type distant struct {
	net.Conn
	send func([]byte)
}

func (d *distant) Write(b []byte) (int, error) { d.send(b); return len(b), nil }

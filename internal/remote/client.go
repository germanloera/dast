package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/germanloera/dast/internal/buildinfo"
)

const (
	dialTimeout  = 10 * time.Second
	loginTimeout = 60 * time.Second // servers may look up names or wait on purpose
	aliveEvery   = 15 * time.Second
	aliveLimit   = 45 * time.Second // a busy line answers late
	maxOutput    = 16 << 20
)

// Auth is how to log in. Exactly what is given is offered to the server.
type Auth struct {
	Password string
	Signer   ssh.Signer // an opened private key
	Agent    bool       // keys held by the running ssh-agent
}

// Client is a connection to a server whose identity was checked.
type Client struct {
	*ssh.Client
	Server Server
	// KeyInUse is the fingerprint of the key that was accepted, or "".
	KeyInUse string
	agent    net.Conn
}

// Close ends the connection.
func (c *Client) Close() error {
	if c.agent != nil {
		c.agent.Close()
	}
	return c.Client.Close()
}

// Alive asks the server for a sign of life.
func (c *Client) Alive(limit time.Duration) bool {
	answer := make(chan error, 1)
	go func() {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		answer <- err // refusing the request is an answer, too
	}()
	select {
	case err := <-answer:
		return err == nil
	case <-time.After(limit):
		return false
	}
}

// watch closes a connection that has gone silent, so that nothing waits
// forever on a network that is no longer there.
func (c *Client) watch() {
	end := make(chan struct{})
	go func() { _ = c.Wait(); close(end) }()
	for {
		select {
		case <-end:
			return
		case <-time.After(aliveEvery):
		}
		if !c.Alive(aliveLimit) {
			c.Client.Close()
			return
		}
	}
}

// errSeen ends a handshake that was only made to see the server's key.
var errSeen = errors.New("identity seen")

// Identify asks a server for its key and compares it. Nobody logs in.
func (h Hosts) Identify(ctx context.Context, s Server) (Identity, error) {
	var id Identity
	algos, err := h.algorithms(s.Address())
	if err != nil {
		return id, err
	}
	see := func(a []string) error {
		conn, err := dial(ctx, s)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(loginTimeout))
		var inner error
		_, _, _, err = ssh.NewClientConn(conn, s.Address(), &ssh.ClientConfig{User: s.User, HostKeyAlgorithms: a, ClientVersion: version(),
			HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
				id, inner = h.compare(s.Address(), remote, key)
				return errSeen
			}})
		if inner != nil {
			return inner
		}
		if id.Key == nil {
			return explain(err)
		}
		return nil
	}
	var mismatch *ssh.AlgorithmNegotiationError
	if err = see(algos); err != nil && algos != nil && errors.As(err, &mismatch) {
		// The server no longer has a key of the recorded type. That is a
		// change, which comparing any other key shows.
		err = see(nil)
	}
	return id, err
}

func version() string { return "SSH-2.0-DAST_" + strings.Map(clean, buildinfo.Version) }

func clean(r rune) rune {
	if r > ' ' && r < 127 && r != '-' {
		return r
	}
	return '_'
}

func dial(ctx context.Context, s Server) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", s.Address())
	if err != nil {
		return nil, fmt.Errorf("no connection: %w", err)
	}
	return c, nil
}

// explain turns errors of the library into plain words.
func explain(err error) error {
	switch {
	case err == nil:
		return errors.New("the server did not identify itself")
	case strings.Contains(err.Error(), "unable to authenticate"):
		return ErrRefused
	case errors.Is(err, io.EOF), strings.Contains(err.Error(), "connection reset"):
		return errors.New("the server closed the connection. It may block this address after failed logins, or may not be an SSH server")
	}
	return err
}

// ErrRefused reports that the server accepted none of the offered ways.
var ErrRefused = errors.New("the server refused the login: wrong user, password or key, or this way to log in is not allowed there")

// ErrIdentity reports that the server did not show the key on record.
var ErrIdentity = errors.New("the identity of the server is not confirmed; nothing was sent to it")

// recorder remembers which key the server accepted, which is the last one that
// had to sign.
type recorder struct {
	ssh.Signer
	used *string
}

func (r recorder) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	*r.used = ssh.FingerprintSHA256(r.PublicKey())
	return r.Signer.Sign(rand, data)
}

func (r recorder) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	*r.used = ssh.FingerprintSHA256(r.PublicKey())
	if s, ok := r.Signer.(ssh.AlgorithmSigner); ok {
		return s.SignWithAlgorithm(rand, data, algorithm)
	}
	return r.Signer.Sign(rand, data)
}

// Connect logs in. It fails unless the server shows the key on record.
func (h Hosts) Connect(ctx context.Context, s Server, a Auth) (*Client, error) {
	algos, err := h.algorithms(s.Address())
	if err != nil {
		return nil, err
	}
	c := &Client{Server: s}
	cfg := &ssh.ClientConfig{User: s.User, HostKeyAlgorithms: algos, ClientVersion: version(),
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			id, err := h.compare(s.Address(), remote, key)
			if err == nil && id.State != Known {
				err = ErrIdentity
			}
			return err
		}}
	var signers []ssh.Signer
	if a.Signer != nil {
		signers = append(signers, a.Signer)
	}
	if a.Agent {
		conn, list, err := agentSigners()
		if err != nil {
			return nil, err
		}
		c.agent, signers = conn, append(signers, list...)
	}
	if len(signers) > 0 {
		for i := range signers {
			signers[i] = recorder{signers[i], &c.KeyInUse}
		}
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signers...))
	}
	if a.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(a.Password), ssh.KeyboardInteractive(func(_, _ string, q []string, echo []bool) ([]string, error) {
			if len(q) == 0 {
				return nil, nil
			}
			if len(q) == 1 && !echo[0] && strings.Contains(strings.ToLower(q[0]), "password") {
				return []string{a.Password}, nil
			}
			return nil, errors.New("the server asks a question that DAST cannot answer, such as a one-time code")
		}))
	}
	done := false
	defer func() {
		if !done && c.agent != nil {
			c.agent.Close()
		}
	}()
	conn, err := dial(ctx, s)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(loginTimeout))
	cc, chans, reqs, err := ssh.NewClientConn(conn, s.Address(), cfg)
	if err != nil {
		conn.Close()
		return nil, explain(err)
	}
	_ = conn.SetDeadline(time.Time{})
	if a.Password != "" && len(signers) == 0 {
		c.KeyInUse = ""
	}
	c.Client, done = ssh.NewClient(cc, chans, reqs), true
	go c.watch()
	return c, nil
}

func agentSigners() (net.Conn, []ssh.Signer, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, errors.New("no ssh-agent is running in this session")
	}
	conn, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("the ssh-agent does not answer: %w", err)
	}
	l, err := agent.NewClient(conn).Signers()
	if err == nil && len(l) == 0 {
		err = errors.New("the ssh-agent holds no keys")
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, l, nil
}

// HasAgent reports whether an ssh-agent can be used.
func HasAgent() bool { return os.Getenv("SSH_AUTH_SOCK") != "" }

type capped struct {
	bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > maxOutput {
		c.over = true
		return 0, errors.New("the server sent too much")
	}
	return c.Buffer.Write(p)
}

// Run executes one of DAST's own scripts with /bin/sh, whatever the login
// shell of the user is. Data goes through standard input, never into the
// script. Scripts must not contain single quotes, "!" or line breaks.
func (c *Client) Run(ctx context.Context, script string, stdin []byte) (string, error) {
	return c.RunFrom(ctx, script, bytes.NewReader(stdin))
}

// RunFrom is Run with data of any length. It does not wait for a reader that
// has more to say than the script wanted to hear.
func (c *Client) RunFrom(ctx context.Context, script string, stdin io.Reader) (string, error) {
	if strings.ContainsAny(script, "'!\n") {
		return "", errors.New("internal error: unsafe script")
	}
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	var out, errs capped
	s.Stdout, s.Stderr = &out, &errs
	in, err := s.StdinPipe()
	if err != nil {
		return "", err
	}
	if err := s.Start("/bin/sh -c '" + script + "'"); err != nil {
		return "", err
	}
	go func() {
		_, _ = io.Copy(in, stdin)
		in.Close()
	}()
	end := make(chan error, 1)
	go func() { end <- s.Wait() }()
	select {
	case err = <-end:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if out.over || errs.over {
		return "", errors.New("the server sent too much")
	}
	if err != nil {
		msg := strings.TrimSpace(errs.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("the server reports: %s", msg)
	}
	return out.String(), nil
}

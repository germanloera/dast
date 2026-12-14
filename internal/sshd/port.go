package sshd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/authlog"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/users"
)

// PortID is the operation that opens or closes a port of the server.
const PortID = "sshd.port"

const (
	// PortFile holds the ports. They add up over all files, so they have a
	// file of their own.
	PortFile = Dir + "/00-dast-port.conf"
	// SocketFile is used where systemd listens and does not read the ports
	// from the configuration of the server.
	SocketFile = "/etc/systemd/system/ssh.socket.d/00-dast-port.conf"
	// generator tells systemd the ports, on Ubuntu.
	generator = "system-generators/sshd-socket-generator"
)

// PortParams opens a port beside the present ones, or closes one of them.
type PortParams struct {
	Port  int  `json:"port"`
	Close bool `json:"close,omitempty"`
	// Socket and Running are how the server ran before. DAST fills them in.
	Socket  bool `json:"socket,omitempty"`
	Running bool `json:"running,omitempty"`
}

type port struct {
	p     PortParams
	ports []int // those wanted in the end
	files map[string]string
	wall  *firewall.Part
}

func (*port) ID() string             { return PortID }
func (*port) Level() operation.Level { return operation.Reversible }
func (c *port) ForTrial() any        { return c.p }
func (c *port) Validate(_ context.Context, env *operation.Env) error {
	if _, err := env.Run.Look("sshd"); err != nil {
		return errors.New("the SSH server is not installed (package openssh-server)")
	}
	if c.p.Port < 1 || c.p.Port > 65535 {
		return errors.New("a port is a number from 1 to 65535")
	}
	if !included(env) {
		return fmt.Errorf("the SSH server does not read %s. Add the line \"Include %s/*.conf\" at the top of %s first", Dir, Dir, Main)
	}
	return nil
}

// elsewhere names files that set ports in a way DAST cannot combine with its
// own.
func elsewhere(env *operation.Env) error {
	for _, p := range files(env) {
		if p == PortFile {
			continue
		}
		b, err := env.FS.ReadFile(p)
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(strings.Replace(l, "=", " ", 1))
			if len(f) < 2 {
				continue
			}
			with := strings.EqualFold(f[0], "port")
			if v := strings.Trim(f[1], `"`); strings.EqualFold(f[0], "listenaddress") {
				_, err := netip.ParseAddrPort(v)
				with = err == nil || strings.Count(v, ":") == 1
			}
			if with {
				return fmt.Errorf("%s sets the port already (%s). Remove or comment out this line, reload the server, and try again; DAST does not change what others wrote", p, strings.Join(f[:2], " "))
			}
		}
	}
	return nil
}

// Ports are those in the configuration.
func (c Config) Ports() (out []int) {
	for _, s := range c["port"] {
		if n, err := strconv.Atoi(s); err == nil && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return
}

func (c *port) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: fmt.Sprintf("Let the SSH server also listen on port %d", c.p.Port)}
	if c.p.Close {
		p.Summary = fmt.Sprintf("Stop the SSH server from listening on port %d", c.p.Port)
	}
	if err := elsewhere(env); err != nil {
		return p, err
	}
	if b := env.FS.ReadString(PortFile); env.FS.Exists(PortFile) && !strings.HasPrefix(b, header) {
		return p, fmt.Errorf("%s was not written by DAST; remove it first", PortFile)
	}
	cfg, err := Effective(ctx, env, "")
	if err != nil {
		return p, err
	}
	have := cfg.Ports()
	if len(have) == 0 {
		return p, errors.New("the present ports cannot be read")
	}
	srv, err := server(ctx, env)
	if err != nil {
		return p, err
	}
	if !srv.active() {
		return p, errors.New("the SSH server is not running. Start it first, so that the new port can be tried")
	}
	c.p.Socket, c.p.Running = srv.socket, srv.unit.Running()
	if c.ports = slices.Clone(have); c.p.Close {
		if !slices.Contains(have, c.p.Port) {
			p.Nothing = true
			return p, nil
		}
		c.ports = slices.DeleteFunc(c.ports, func(n int) bool { return n == c.p.Port })
		if len(c.ports) == 0 {
			return p, errors.New("this is the only port of the SSH server. Open another one first")
		}
		who, local, err := c.proof(ctx, env)
		if err != nil {
			return p, err
		}
		if who == nil && local {
			return p, fmt.Errorf("the only logins over %s come from this computer itself or from its own containers and virtual machines. They do not show that the port can be reached from outside. Log in there from another computer, keep it open, and try again. If there is no other computer, keep both ports", words(c.ports))
		}
		if who == nil {
			return p, fmt.Errorf("port %d can be closed only while an administrator is logged in over %s. Log in there in a second terminal, keep it open, and try again", c.p.Port, words(c.ports))
		}
		p.Changes = append(p.Changes, operation.Change{Subject: fmt.Sprintf("Port %d", c.p.Port), Action: "close", Detail: "then only " + words(c.ports)})
		p.Warnings = append(p.Warnings, fmt.Sprintf("the proof that another port works is the login of %s from %s over port %d. Check that this is the way you need: other networks may be treated differently", who.User, who.Addr, who.Port))
		p.Warnings = append(p.Warnings, fmt.Sprintf("everything that logs in here over port %d, also backups and other computers, must use %s from now on", c.p.Port, words(c.ports)))
	} else {
		if slices.Contains(have, c.p.Port) {
			p.Nothing = true
			return p, nil
		}
		if used, err := network.InUse(env.FS, c.p.Port); err != nil {
			return p, fmt.Errorf("it cannot be checked whether port %d is free: %w", c.p.Port, err)
		} else if used {
			return p, fmt.Errorf("another program already uses port %d", c.p.Port)
		}
		c.ports = append(c.ports, c.p.Port)
		slices.Sort(c.ports)
		p.Changes = append(p.Changes, operation.Change{Subject: fmt.Sprintf("Port %d", c.p.Port), Action: "open", Detail: "beside " + words(have)})
		p.Warnings = append(p.Warnings, fmt.Sprintf("%s stays open. Try the new port from another computer, then close the old one here", words(have)))
		if c.p.Port >= 1024 {
			p.Warnings = append(p.Warnings, "every user of this computer may use a port from 1024 on while the SSH server does not run. A port below 1024 is safer")
		}
	}
	c.compose(env, srv, cfg.addresses())
	for _, f := range []string{PortFile, SocketFile} {
		text, ok := c.files[f]
		switch {
		case !ok:
		case text == "":
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "delete"})
		default:
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "write"})
		}
	}
	for _, f := range files(env) {
		if strings.Contains(strings.ToLower(env.FS.ReadString(f)), "localport") {
			p.Warnings = append(p.Warnings, f+" has rules for certain ports (Match LocalPort). Check whether they should also hold now")
		}
	}
	if err := c.planWall(ctx, env, have[0], &p); err != nil {
		return p, err
	}
	if guard.Fail2ban(ctx, env) {
		p.Warnings = append(p.Warnings, "fail2ban blocks addresses only on the ports in its own settings; change them there too")
	}
	p.Commands = append(p.Commands, "sshd -t")
	if env.FS.Exists("/run/systemd/system") {
		p.Commands = append(p.Commands, "systemctl daemon-reload")
	}
	for _, x := range steps(env, c.p) {
		p.Commands = append(p.Commands, strings.Join(x, " "))
	}
	p.Undo = "the old port settings and firewall rules return; open sessions are not affected"
	state := []string{p.State, configText(env), env.FS.ReadString(SocketFile), fmt.Sprint(srv.unit.Running(), srv.socket)}
	p.State = operation.Fingerprint(state...)
	operation.ReturnByItself(env, &p)
	return p, nil
}

func words(l []int) string {
	s := make([]string, len(l))
	for i, n := range l {
		s[i] = strconv.Itoa(n)
	}
	if len(l) == 1 {
		return "port " + s[0]
	}
	return "the ports " + strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// generated tells whether systemd reads the ports from the configuration.
func generated(env *operation.Env) bool {
	return env.FS.Exists("/usr/lib/systemd/"+generator) || env.FS.Exists("/lib/systemd/"+generator)
}

// addresses are those the server listens on, whatever the port.
func (c Config) addresses() (out []netip.Addr) {
	for _, l := range c["listenaddress"] {
		if a, err := netip.ParseAddrPort(l); err == nil && !slices.Contains(out, a.Addr()) {
			out = append(out, a.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return
}

// compose writes the files. The usual port needs none.
func (c *port) compose(env *operation.Env, srv state, addrs []netip.Addr) {
	c.files = map[string]string{PortFile: ""}
	usual := slices.Equal(c.ports, []int{22})
	if !usual {
		var b strings.Builder
		b.WriteString(header)
		for _, n := range c.ports {
			fmt.Fprintf(&b, "Port %d\n", n)
		}
		c.files[PortFile] = b.String()
	}
	if srv.socket && !generated(env) || env.FS.Exists(SocketFile) {
		c.files[SocketFile] = ""
		if !usual {
			var b strings.Builder
			// The unit may say something else about IPv6.
			b.WriteString(header + "[Socket]\nBindIPv6Only=ipv6-only\nFreeBind=yes\nListenStream=\n")
			for _, n := range c.ports {
				for _, a := range addrs {
					fmt.Fprintf(&b, "ListenStream=%s\n", netip.AddrPortFrom(a, uint16(n)))
				}
			}
			c.files[SocketFile] = b.String()
		}
	}
	for f, text := range c.files {
		if text == "" && !env.FS.Exists(f) {
			delete(c.files, f)
		}
	}
}

// planWall makes the firewall treat the new port like the old one.
func (c *port) planWall(ctx context.Context, env *operation.Env, old int, p *operation.Plan) (err error) {
	var stay []string
	c.wall, err = firewall.NewPart(ctx, env, func(v firewall.View) ([]firewall.Edit, error) {
		if c.p.Close {
			var l []firewall.Edit
			l, stay = v.Only(c.p.Port)
			return l, nil
		}
		return v.Like(old, c.p.Port), nil
	})
	if err != nil {
		return err
	}
	c.wall.Into(env, p)
	if len(stay) > 0 {
		p.Warnings = append(p.Warnings, "these firewall rules also cover other ports and stay: "+strings.Join(stay, "; "))
	}
	b, a := c.wall.Before, c.wall.After
	if b.Active && !c.p.Close {
		was, now := b.Public(old, "tcp"), a.Public(c.p.Port, "tcp")
		if now == "nobody" && was != "nobody" {
			return fmt.Errorf("the firewall has rules for port %d that DAST cannot copy. Allow port %d there first", old, c.p.Port)
		}
		if was != now {
			p.Warnings = append(p.Warnings, fmt.Sprintf("the firewall treats the ports differently. Port %d: %s. Port %d: %s", old, was, c.p.Port, now))
		}
	}
	if len(b.Foreign) > 0 && !c.p.Close {
		p.Warnings = append(p.Warnings, "the kernel has firewall rules that DAST does not manage. Check whether they accept the new port")
	}
	return nil
}

// steps are the commands that make the server use the files, given how it ran
// before. Open sessions are processes of their own and stay.
func steps(env *operation.Env, p PortParams) (out [][]string) {
	if p.Socket {
		// systemd opens no port again while the server holds it.
		out = [][]string{{"systemctl", "stop", "ssh.service", "ssh.socket"}, {"systemctl", "start", "ssh.socket"}}
		if p.Running {
			out = append(out, []string{"systemctl", "start", "ssh.service"})
		}
		return
	}
	return [][]string{strings.Fields(services.New(env.Run, env.FS).Command("reload", "ssh"))}
}

func activate(ctx context.Context, env *operation.Env, p PortParams) error {
	if env.FS.Exists("/run/systemd/system") {
		if _, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}}); err != nil {
			return err
		}
	}
	if !p.Socket {
		s, err := server(ctx, env)
		if err != nil {
			return err
		}
		do := "reload"
		if !s.unit.Running() {
			do = "start"
		}
		return services.New(env.Run, env.FS).Do(ctx, do, "ssh")
	}
	// Whatever fails, the next step is still tried: the port must open again.
	var errs []error
	for _, a := range steps(env, p) {
		_, err := env.Run.Run(ctx, execx.Cmd{Name: a[0], Args: a[1:], Timeout: time.Minute})
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func asks(ctx context.Context, env *operation.Env, what, unit string) bool {
	if !env.FS.Exists("/run/systemd/system") {
		return false
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{what, "--quiet", unit}})
	return err == nil
}

// InUse tells whether the server runs, or will at the next start.
func InUse(ctx context.Context, env *operation.Env) bool {
	if !env.FS.Exists("/run/systemd/system") {
		s, err := server(ctx, env)
		return err != nil || s.unit.Running()
	}
	for _, u := range []string{"ssh.socket", "ssh.service"} {
		if asks(ctx, env, "is-active", u) || asks(ctx, env, "is-enabled", u) {
			return true
		}
	}
	return false
}

// Reload makes the server use files that came from a backup, and waits until
// it answers. A server that was switched off stays off.
func Reload(ctx context.Context, env *operation.Env) error {
	if _, err := tool(ctx, env, "-t"); err != nil {
		return fmt.Errorf("the SSH server does not accept the configuration: %w", err)
	}
	s, err := server(ctx, env)
	if err != nil {
		return err
	}
	on := func(unit string) bool { return asks(ctx, env, "is-enabled", unit) }
	// A step before may have failed halfway, so what should run counts too.
	socket := s.socket || on("ssh.socket")
	if !socket && !s.unit.Running() && !on("ssh.service") {
		return nil
	}
	cfg, err := Effective(ctx, env, "")
	if err != nil {
		return err
	}
	if err := activate(ctx, env, PortParams{Socket: socket, Running: s.unit.Running()}); err != nil {
		return err
	}
	return allAnswer(ctx, env, cfg.Ports())
}

func (c *port) Apply(ctx context.Context, env *operation.Env) error {
	for _, f := range []string{PortFile, SocketFile} {
		text, ok := c.files[f]
		var err error
		switch {
		case !ok:
		case text == "":
			err = env.FS.Remove(f)
		default:
			if f == SocketFile {
				err = env.FS.MkdirAll("/etc/systemd/system/ssh.socket.d", 0o755)
			}
			err = errors.Join(err, env.FS.WriteAtomic(f, []byte(text), fsx.Meta{Mode: 0o644}))
		}
		if err != nil {
			return err
		}
	}
	if err := c.check(ctx, env); err != nil {
		return err
	}
	// A port opens in the firewall before the server uses it, and closes
	// after the server left it.
	if !c.p.Close {
		if err := c.wall.Apply(ctx, env); err != nil {
			return err
		}
		return activate(ctx, env, c.p)
	}
	if err := activate(ctx, env, c.p); err != nil {
		return err
	}
	return c.wall.Apply(ctx, env)
}

func (c *port) check(ctx context.Context, env *operation.Env) error {
	if _, err := tool(ctx, env, "-t"); err != nil {
		return fmt.Errorf("the SSH server does not accept the configuration: %w", err)
	}
	cfg, err := Effective(ctx, env, "")
	if err != nil {
		return err
	}
	if have := cfg.Ports(); !slices.Equal(have, c.ports) {
		return fmt.Errorf("the configuration names %s instead of %s", words(have), words(c.ports))
	}
	return nil
}

func (c *port) Verify(ctx context.Context, env *operation.Env) error {
	if err := c.check(ctx, env); err != nil {
		return err
	}
	if err := allAnswer(ctx, env, c.ports); err != nil {
		return err
	}
	if c.p.Close {
		if used, err := network.InUse(env.FS, c.p.Port); err != nil || used {
			return errors.Join(err, fmt.Errorf("port %d is still open", c.p.Port))
		}
	}
	if err := c.wall.Verify(ctx, env); err != nil {
		return err
	}
	return guarded(ctx, env, c.ports)
}

// allAnswer wants an SSH greeting on every port.
func allAnswer(ctx context.Context, env *operation.Env, ports []int) error {
	cfg, err := Effective(ctx, env, "")
	if err != nil {
		return err
	}
	var last error
	for range 10 {
		time.Sleep(wait)
		last = nil
		for _, n := range ports {
			var err error
			good := false
			for _, l := range cfg["listenaddress"] {
				a, perr := netip.ParseAddrPort(l)
				if perr != nil || int(a.Port()) != n {
					continue
				}
				var text string
				if text, err = Probe(local(a).String()); err == nil && strings.HasPrefix(text, "SSH-") {
					good = true
					break
				}
			}
			if !good {
				last = errors.Join(last, fmt.Errorf("no SSH greeting on port %d", n), err)
			}
		}
		if last == nil {
			return nil
		}
	}
	return fmt.Errorf("the SSH server does not answer: %w", last)
}

// local replaces "every address" with this computer.
func local(a netip.AddrPort) netip.AddrPort {
	if !a.Addr().IsUnspecified() {
		return a
	}
	ip := netip.MustParseAddr("127.0.0.1")
	if a.Addr().Is6() {
		ip = netip.IPv6Loopback()
	}
	return netip.AddrPortFrom(ip, a.Port())
}

// guarded makes sure that the Brute Force Protection covers the ports. It
// looks at them every few seconds by itself.
func guarded(ctx context.Context, env *operation.Env, ports []int) error {
	for i := 0; ; i++ {
		s, err := guard.Ask(env.FS)
		if err != nil {
			return nil // not in use, or broken before this change
		}
		missing := slices.DeleteFunc(slices.Clone(ports), func(n int) bool { return slices.Contains(s.Ports, n) })
		if len(missing) == 0 {
			return nil
		}
		if i == 40 || ctx.Err() != nil {
			return fmt.Errorf("the Brute Force Protection does not watch %s", words(missing))
		}
		time.Sleep(wait)
	}
}

// ownAddrs are the addresses of this computer, also those that come and go.
// Tests replace it.
var ownAddrs = net.InterfaceAddrs

// inside tells whether an address is part of this computer: its own, or behind
// a bridge that no network card belongs to, as for containers and virtual
// machines. Logins from there do not pass the way from outside.
func inside(ctx context.Context, env *operation.Env) (func(netip.Addr) bool, error) {
	l, err := ownAddrs()
	if err != nil {
		return nil, err
	}
	o, err := network.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return nil, err
	}
	var in []netip.Prefix
	for _, a := range l {
		if n, err := netip.ParsePrefix(a.String()); err == nil {
			x := n.Addr().Unmap()
			in = append(in, netip.PrefixFrom(x, x.BitLen()))
		}
	}
	for _, b := range o.Links {
		out := slices.ContainsFunc(o.Links, func(m network.Link) bool {
			return m.Master == b.Name && slices.Contains([]string{"ethernet", "wifi", "bond", "team", "vlan"}, m.Kind)
		})
		for _, a := range b.Addresses {
			if b.Kind == "bridge" && !out {
				in = append(in, a.Prefix.Masked())
			}
		}
	}
	return func(a netip.Addr) bool {
		a = a.WithZone("").Unmap()
		return a.IsLoopback() || slices.ContainsFunc(in, func(p netip.Prefix) bool { return p.Contains(a) })
	}, nil
}

// proof finds a login of an administrator from another computer over one of
// the ports. If there are only logins from this computer, local is set.
func (c *port) proof(ctx context.Context, env *operation.Env) (found *Session, local bool, err error) {
	l, err := Open(ctx, env, time.Time{})
	if err != nil {
		return nil, false, err
	}
	db, err := users.Load(env.FS)
	if err != nil {
		return nil, false, err
	}
	in, err := inside(ctx, env)
	if err != nil {
		return nil, false, fmt.Errorf("the addresses of this computer cannot be read: %w", err)
	}
	// The plan names the login, so it must not depend on the kernel's order.
	slices.SortFunc(l, func(a, b Session) int {
		return cmp.Or(cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.User, b.User), cmp.Compare(a.Port, b.Port))
	})
	for _, s := range l {
		if !slices.Contains(c.ports, s.Port) || s.User != "root" && !db.IsAdmin(s.User) {
			continue
		}
		if a, err := netip.ParseAddr(s.Addr); err != nil || in(a) {
			local = true
			continue
		}
		return &s, false, nil
	}
	return nil, local, nil
}

// Session is a login that is open now.
type Session struct {
	authlog.Login
	Port int `json:"port"` // of this computer
}

// Open compares the kernel's table of connections with what the server noted
// about logins. Both know the port of the other side.
func Open(ctx context.Context, env *operation.Env, since time.Time) (out []Session, err error) {
	socks, err := network.Sockets(env.FS)
	if err != nil {
		return nil, err
	}
	if since.IsZero() {
		since = env.Now().AddDate(0, 0, -30)
	}
	l, err := authlog.Accepted(ctx, env.Run, env.FS, since, env.Now())
	if err != nil {
		return nil, err
	}
	ours := guard.SSHPorts(env.FS)
	for _, s := range socks {
		if s.Listening || !slices.Contains(ours, int(s.Local.Port())) {
			continue
		}
		// The newest entry counts, because ports are used again.
		i := slices.IndexFunc(l, func(x authlog.Login) bool {
			a, err := netip.ParseAddr(x.Addr)
			return err == nil && a.WithZone("").Unmap() == s.Remote.Addr() && x.Port == int(s.Remote.Port())
		})
		if i >= 0 {
			out = append(out, Session{l[i], int(s.Local.Port())})
		}
	}
	return out, nil
}

// Rollback also serves the automatic return, so it uses only the backup.
func (c *port) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	if _, err := env.Backups.Restore(ref); err != nil {
		return err
	}
	if _, err := tool(ctx, env, "-t"); err != nil {
		return err
	}
	// Both are tried, whatever the other says.
	return errors.Join(firewall.Undo(ctx, env, ref), activate(ctx, env, c.p))
}

// VerifyUndo implements operation.UndoVerifier.
func (c *port) VerifyUndo(ctx context.Context, env *operation.Env) error {
	cfg, err := Effective(ctx, env, "")
	if err != nil {
		return err
	}
	return allAnswer(ctx, env, cfg.Ports())
}

// AtStart implements operation.Starter: systemd decided before the old files
// returned which ports it opens.
func (*port) AtStart(ctx context.Context, env *operation.Env) error {
	if os.Geteuid() != 0 {
		return nil
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}})
	return err
}

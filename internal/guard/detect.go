package guard

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Attempt is one failed login.
type Attempt struct {
	Time    time.Time
	Addr    netip.Addr
	User    string
	Service string
}

// message is a log entry that really comes from the service.
type message struct {
	time time.Time
	text string
}

// detector finds failed logins in the messages of one service.
type detector interface {
	find(message) (Attempt, bool)
}

// The user name in these messages is chosen by the attacker and may look like
// the rest of a message. Every expression is therefore anchored at both ends
// and reads the address from the end, which the server writes.
var (
	failedRE  = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/\S+) for (invalid user )?(.*) from (\S+) port ([0-9]+)(?: ssh2)?$`)
	invalidRE = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port ([0-9]+))$`)
	closedRE  = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user (.*) (\S+) port ([0-9]+) \[preauth\]$`)
	tooManyRE = regexp.MustCompile(`^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(.*) from (\S+) port ([0-9]+) ssh2 \[preauth\]$`)
)

// sshDetector counts every wrong password, and each connection that ended
// without a login although the client tried: with keys only, the server does
// not log more than that.
type sshDetector struct {
	seen map[netip.AddrPort]*connection
}

type connection struct {
	last    time.Time
	counted bool // at least one failure was counted
	credit  bool // the next "Failed ... for invalid user" was counted before
}

func newSSHDetector() *sshDetector { return &sshDetector{seen: map[netip.AddrPort]*connection{}} }

// most connections that are remembered at a time.
const mostConnections = 20000

func (d *sshDetector) find(m message) (a Attempt, ok bool) {
	var user, addr, port string
	var kind int
	if x := failedRE.FindStringSubmatch(m.text); x != nil {
		user, addr, port, kind = x[2], x[3], x[4], 1
		if x[1] != "" {
			kind = 2
		}
	} else if x := invalidRE.FindStringSubmatch(m.text); x != nil {
		user, addr, port, kind = x[1], x[2], x[3], 3
	} else if x := closedRE.FindStringSubmatch(m.text); x != nil {
		user, addr, port, kind = x[1], x[2], x[3], 4
	} else if x := tooManyRE.FindStringSubmatch(m.text); x != nil {
		user, addr, port, kind = x[1], x[2], x[3], 4
	} else {
		return a, false
	}
	ap, err := netip.ParseAddrPort(joinAddr(addr, port))
	if err != nil {
		return a, false
	}
	a = Attempt{Time: m.time, Addr: ap.Addr().WithZone("").Unmap(), User: printable(user), Service: "ssh"}
	ap = netip.AddrPortFrom(a.Addr, ap.Port())
	c := d.seen[ap]
	if c == nil || m.time.Sub(c.last) > 10*time.Minute { // the port number was used again
		d.clean(m.time)
		c = &connection{}
		d.seen[ap] = c
	}
	c.last = m.time
	switch kind {
	case 2:
		if c.credit {
			c.credit = false
			return a, false
		}
	case 3:
		c.credit = true
	case 4:
		if c.counted {
			return a, false
		}
	}
	c.counted = true
	return a, true
}

func (d *sshDetector) clean(now time.Time) {
	if len(d.seen) < mostConnections {
		return
	}
	for k, c := range d.seen {
		if now.Sub(c.last) > 2*time.Minute {
			delete(d.seen, k)
		}
	}
	if len(d.seen) >= mostConnections {
		clear(d.seen) // at worst, a few attempts are counted twice
	}
}

func joinAddr(addr, port string) string {
	if strings.Contains(addr, ":") {
		return "[" + addr + "]:" + port
	}
	return addr + ":" + port
}

// printable shortens a name for the history and removes control characters.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64]) + "..."
	}
	return s
}

package guard

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Ban is a blocked address. IPv6 is blocked by /64, the smallest network that
// a single customer gets, because such a customer has countless addresses.
type Ban struct {
	Net      netip.Prefix `json:"net"`
	Since    time.Time    `json:"since"`
	Until    time.Time    `json:"until,omitzero"` // zero: until it is removed by hand
	Reason   string       `json:"reason"`
	Manual   bool         `json:"manual,omitempty"`
	Failures int          `json:"failures,omitempty"`
	Count    int          `json:"count,omitempty"` // how often this address was blocked lately
	Service  string       `json:"service,omitempty"`
	User     string       `json:"user,omitempty"` // the last name that was tried
}

// Left is the remaining time, or 0 for a ban without end.
func (b Ban) Left(now time.Time) time.Duration {
	if b.Until.IsZero() {
		return 0
	}
	return max(0, b.Until.Sub(now))
}

// Event is an entry of the history.
type Event struct {
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"`
	Net     string    `json:"net,omitempty"`
	User    string    `json:"user,omitempty"`
	Service string    `json:"service,omitempty"`
	Count   int       `json:"count,omitempty"` // failures in the window
	Until   time.Time `json:"until,omitzero"`
	Text    string    `json:"text,omitempty"`
}

// Kinds of events.
const (
	Failure = "failed login"
	Blocked = "blocked"
	Freed   = "unblocked"
	Expired = "expired"
	Spared  = "not blocked"
	Started = "started"
	Stopped = "stopped"
	Changed = "policy changed"
	Trouble = "problem"
)

type offence struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"` // end of the last ban
}

// Limits keep an attack from many addresses from using up all memory.
const (
	mostTracked = 50000
	mostBans    = 10000
)

// engine decides. It does not touch the system.
type engine struct {
	policy Policy
	allow  []netip.Prefix
	fails  map[netip.Prefix][]time.Time
	bans   map[netip.Prefix]Ban
	past   map[netip.Prefix]offence
	// busy tells why an address must not be blocked now, for example because
	// an administrator is logged in from there.
	busy func(netip.Prefix) string
}

func newEngine(p Policy, busy func(netip.Prefix) string) *engine {
	e := &engine{fails: map[netip.Prefix][]time.Time{}, bans: map[netip.Prefix]Ban{}, past: map[netip.Prefix]offence{}, busy: busy}
	e.use(p)
	return e
}

// use sets a validated policy.
func (e *engine) use(p Policy) {
	e.policy, e.allow = p, nil
	for _, s := range p.Allow {
		if n, err := ParseNetwork(s); err == nil {
			e.allow = append(e.allow, n)
		}
	}
}

// subject is what gets blocked for an address.
func subject(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p
	}
	return netip.PrefixFrom(a, a.BitLen())
}

// allowed tells why an address is never blocked.
func (e *engine) allowed(n netip.Prefix) string {
	switch a := n.Addr(); {
	case !a.IsValid() || a.IsUnspecified() || a.IsMulticast():
		return "not the address of a computer"
	case a.IsLoopback() || n.Contains(netip.IPv6Loopback()):
		return "this computer itself"
	}
	for _, x := range e.allow {
		if x.Overlaps(n) {
			return "on the list of exceptions: " + short(x)
		}
	}
	if e.busy != nil {
		return e.busy(n)
	}
	return ""
}

// fail counts an attempt. It returns what to record, and a ban if the limit
// was reached.
func (e *engine) fail(a Attempt, now time.Time) ([]Event, *Ban) {
	n := subject(a.Addr)
	window := minutes(e.policy.Window)
	if a.Time.After(now) {
		a.Time = now
	}
	if _, ok := e.bans[n]; ok || now.Sub(a.Time) > window || !slices.Contains(e.policy.Services, a.Service) {
		return nil, nil
	}
	if len(e.fails) >= mostTracked && e.fails[n] == nil {
		e.forget(now)
	}
	l := slices.DeleteFunc(e.fails[n], func(t time.Time) bool { return now.Sub(t) > window })
	l = append(l, a.Time)
	e.fails[n] = l
	ev := []Event{{Time: a.Time, Kind: Failure, Net: a.Addr.String(), User: a.User, Service: a.Service, Count: len(l)}}
	if len(l) < e.policy.MaxFailures {
		return ev, nil
	}
	delete(e.fails, n)
	if why := e.allowed(n); why != "" {
		return append(ev, Event{Time: now, Kind: Spared, Net: short(n), User: a.User, Service: a.Service, Count: len(l), Text: why}), nil
	}
	if len(e.bans) >= mostBans {
		return append(ev, Event{Time: now, Kind: Trouble, Net: short(n), Text: "too many addresses are blocked at once"}), nil
	}
	o := e.past[n]
	if o.Count > 0 && now.Sub(o.Last) > minutes(e.policy.Forget) {
		o.Count = 0
	}
	o.Count++
	d := e.duration(o.Count)
	b := Ban{Net: n, Since: now, Until: now.Add(d), Reason: fmt.Sprintf("%d failed logins within %d minutes", len(l), e.policy.Window), Failures: len(l), Count: o.Count, Service: a.Service, User: a.User}
	o.Last = b.Until
	e.past[n], e.bans[n] = o, b
	return append(ev, b.event(Blocked, now)), &b
}

func (b Ban) event(kind string, now time.Time) Event {
	return Event{Time: now, Kind: kind, Net: short(b.Net), User: b.User, Service: b.Service, Count: b.Failures, Until: b.Until, Text: b.Reason}
}

// duration grows with each repetition.
func (e *engine) duration(count int) time.Duration {
	d, most := minutes(e.policy.Ban), minutes(e.policy.MaxBan)
	if !e.policy.Progressive {
		return d
	}
	for ; count > 1 && d < most; count-- {
		d *= 2
	}
	return min(d, most)
}

// block adds a ban by hand. A duration of 0 means without end.
func (e *engine) block(a netip.Addr, d time.Duration, reason string, now time.Time) (Ban, error) {
	n := subject(a)
	if why := e.allowed(n); why != "" {
		return Ban{}, fmt.Errorf("%s is not blocked: %s", short(n), why)
	}
	if len(e.bans) >= mostBans {
		return Ban{}, fmt.Errorf("too many addresses are blocked at once")
	}
	b := Ban{Net: n, Since: now, Reason: reason, Manual: true}
	if d > 0 {
		b.Until = now.Add(d)
	}
	e.bans[n] = b
	delete(e.fails, n)
	return b, nil
}

// free removes a ban and lets the address start anew.
func (e *engine) free(a netip.Addr) (Ban, bool) {
	n := subject(a)
	b, ok := e.bans[n]
	delete(e.bans, n)
	delete(e.fails, n)
	delete(e.past, n)
	return b, ok
}

// expire removes bans whose time is over.
func (e *engine) expire(now time.Time) (out []Ban) {
	for n, b := range e.bans {
		if !b.Until.IsZero() && !b.Until.After(now) {
			delete(e.bans, n)
			out = append(out, b)
		}
	}
	return
}

// spare frees bans that the present policy no longer allows.
func (e *engine) spare() (out []Ban) {
	for n, b := range e.bans {
		if e.allowed(n) != "" {
			delete(e.bans, n)
			out = append(out, b)
		}
	}
	return
}

// forget drops what no longer matters, and everything if that is not enough.
func (e *engine) forget(now time.Time) {
	for n, l := range e.fails {
		if now.Sub(l[len(l)-1]) > minutes(e.policy.Window) {
			delete(e.fails, n)
		}
	}
	for n, o := range e.past {
		if _, banned := e.bans[n]; !banned && now.Sub(o.Last) > minutes(e.policy.Forget) {
			delete(e.past, n)
		}
	}
	if len(e.fails) >= mostTracked {
		clear(e.fails)
	}
	if len(e.past) >= 2*mostBans {
		clear(e.past)
	}
}

func (e *engine) list() []Ban {
	out := make([]Ban, 0, len(e.bans))
	for _, b := range e.bans {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b Ban) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}
		return a.Net.Addr().Compare(b.Net.Addr())
	})
	return out
}

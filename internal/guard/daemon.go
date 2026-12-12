package guard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Status tells whether the protection really works.
type Status struct {
	Version  string    `json:"version"`
	Active   bool      `json:"active"`
	Problem  string    `json:"problem,omitempty"`
	Started  time.Time `json:"started"`
	Source   string    `json:"source"`
	WeakLog  bool      `json:"weak_log,omitempty"` // other users could write false entries
	Ports    []int     `json:"ports"`
	Blocked  int       `json:"blocked"`
	Watched  int       `json:"watched"` // addresses with recent failures
	LastSeen time.Time `json:"last_seen,omitzero"`
	// LastBlock is when an attack was last stopped since the start.
	LastBlock time.Time `json:"last_block,omitzero"`
}

// command is a request over the control socket.
type command struct {
	Do      string     `json:"do"`
	Addr    netip.Addr `json:"addr,omitzero"`
	Seconds int64      `json:"seconds,omitempty"`
	Reason  string     `json:"reason,omitempty"`
	By      string     `json:"by,omitempty"`
}

// Requests. Everyone may ask for the status, which names no addresses; the
// rest is for root.
const (
	doStatus = "status"
	doList   = "list"
	doBlock  = "block"
	doFree   = "free"
	doReload = "reload"
)

type reply struct {
	Status *Status `json:"status,omitempty"`
	Bans   []Ban   `json:"bans,omitempty"`
	Error  string  `json:"error,omitempty"`
}

type call struct {
	command
	answer chan reply
}

// saved is what survives a restart.
type saved struct {
	Version int                `json:"version"`
	Seen    time.Time          `json:"seen"`
	Bans    []Ban              `json:"bans"`
	Past    map[string]offence `json:"past"`
}

// daemon connects the engine with the system.
type daemon struct {
	fs      fsx.FS
	run     execx.Runner
	fw      firewall
	src     source
	now     func() time.Time
	engine  *engine
	find    map[string]detector
	status  Status
	ports   []int
	history *history
	unsaved bool
}

const (
	statePath   = StateDir + "/state.json"
	historyPath = StateDir + "/events.jsonl"
)

func (d *daemon) busy(n netip.Prefix) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for a, u := range Admins(ctx, d.fs, d.run) {
		if n.Contains(a) {
			return "the administrator " + u + " is logged in from there"
		}
	}
	return ""
}

func (d *daemon) record(ev ...Event) {
	for _, e := range ev {
		if err := d.history.add(e); err != nil {
			d.problem("the history cannot be written: " + err.Error())
		}
	}
}

func (d *daemon) problem(s string) {
	if d.status.Problem != s {
		fmt.Fprintln(os.Stderr, "dast-guard:", s) // goes to the journal
	}
	d.status.Problem = s
}

// start restores the last state and takes over the firewall table.
func (d *daemon) start(ctx context.Context) (since time.Time, err error) {
	p, err := LoadPolicy(d.fs)
	if err != nil {
		return since, err
	}
	now := d.now()
	d.engine = newEngine(p, d.busy)
	d.find = map[string]detector{"ssh": newSSHDetector()}
	d.ports = sshPorts(d.fs)
	since = now.Add(-minutes(p.Window))
	if b, err := d.fs.ReadFile(statePath); err == nil {
		var s saved
		if err := json.Unmarshal(b, &s); err != nil || s.Version != 1 {
			d.problem("the saved state is damaged; starting without it")
		} else {
			for _, b := range s.Bans {
				if b.Net.IsValid() && (b.Until.IsZero() || b.Until.After(now)) && d.engine.allowed(b.Net) == "" {
					d.engine.bans[b.Net] = b
				}
			}
			for k, o := range s.Past {
				if n, err := netip.ParsePrefix(k); err == nil {
					d.engine.past[n] = o
				}
			}
			if s.Seen.After(since) && !s.Seen.After(now) {
				since = s.Seen
			}
		}
	}
	if err := d.fw.load(ctx, d.ports, d.engine.list(), now); err != nil {
		return since, fmt.Errorf("the firewall table cannot be loaded: %w", err)
	}
	d.status = Status{Version: buildinfo.Version, Active: true, Started: now, Source: d.src.name(), LastSeen: since, Problem: d.status.Problem}
	_, d.status.WeakLog = d.src.(textLog)
	d.record(Event{Time: now, Kind: Started, Count: len(d.engine.bans), Text: fmt.Sprintf("watching the %s, %d addresses blocked", d.src.name(), len(d.engine.bans))})
	return since, nil
}

func (d *daemon) message(ctx context.Context, m message) {
	now := d.now()
	if m.time.After(d.status.LastSeen) {
		d.status.LastSeen = m.time
	}
	a, ok := d.find["ssh"].find(m)
	if !ok {
		return
	}
	ev, ban := d.engine.fail(a, now)
	if ban != nil {
		d.status.LastBlock = now
		if err := d.fw.add(ctx, *ban, now); err != nil {
			// Most likely something else removed the table.
			if err := d.fw.load(ctx, d.ports, d.engine.list(), now); err != nil {
				d.problem("an address could not be blocked: " + err.Error())
				d.status.Active = false
			}
		}
		d.save()
	}
	d.record(ev...)
	d.unsaved = true
}

// check compares the kernel with what should be blocked, and repairs it.
// Reloading the rules of another firewall often removes all tables.
func (d *daemon) check(ctx context.Context) {
	now := d.now()
	ports := sshPorts(d.fs)
	have, ok, err := d.fw.loaded(ctx)
	why := ""
	switch {
	case err != nil:
		d.status.Active = false
		d.problem("the firewall cannot be read: " + err.Error())
		return
	case !ok:
		why = "the firewall table was removed by something else and is loaded again"
	case !slices.Equal(ports, d.ports):
		why = fmt.Sprintf("the SSH server uses other ports now: %v", ports)
	default:
		for n, b := range d.engine.bans {
			if !have[n] && (b.Until.IsZero() || b.Until.Sub(now) > 10*time.Second) {
				why = "blocked addresses were missing in the firewall and are added again"
				break
			}
		}
		for n := range have {
			if _, want := d.engine.bans[n]; !want && why == "" {
				why = "the firewall blocked addresses that are not on the list; they are removed"
			}
		}
	}
	if why != "" {
		d.ports = ports
		if err := d.fw.load(ctx, ports, d.engine.list(), now); err != nil {
			d.status.Active = false
			d.problem("the firewall table cannot be loaded: " + err.Error())
			return
		}
		d.record(Event{Time: now, Kind: Trouble, Count: len(d.engine.bans), Text: why})
	}
	if strings.HasPrefix(d.status.Problem, "the firewall") || strings.HasPrefix(d.status.Problem, "an address") {
		d.status.Problem = ""
	}
	d.status.Active = true
}

func (d *daemon) handle(ctx context.Context, c command) (r reply) {
	now := d.now()
	fail := func(err error) reply { return reply{Error: err.Error()} }
	switch c.Do {
	case doStatus:
		s := d.status
		s.Ports, s.Blocked, s.Watched = d.ports, len(d.engine.bans), len(d.engine.fails)
		return reply{Status: &s}
	case doList:
		return reply{Bans: d.engine.list()}
	case doBlock:
		if !c.Addr.IsValid() || c.Seconds < 0 || c.Seconds > mostMinutes*60 {
			return fail(errors.New("invalid address or time"))
		}
		b, err := d.engine.block(c.Addr, time.Duration(c.Seconds)*time.Second, printable(c.Reason), now)
		if err != nil {
			return fail(err)
		}
		if err := d.fw.load(ctx, d.ports, d.engine.list(), now); err != nil {
			delete(d.engine.bans, b.Net)
			return fail(err)
		}
		e := b.event(Blocked, now)
		e.Text = "by " + printable(c.By) + ": " + b.Reason
		d.record(e)
	case doFree:
		b, ok := d.engine.free(c.Addr)
		if !ok {
			return fail(errors.New("this address is not blocked"))
		}
		if err := d.fw.load(ctx, d.ports, d.engine.list(), now); err != nil {
			d.engine.bans[b.Net] = b
			return fail(err)
		}
		e := b.event(Freed, now)
		e.Text = "by " + printable(c.By)
		d.record(e)
	case doReload:
		p, err := LoadPolicy(d.fs)
		if err != nil {
			return fail(err)
		}
		d.engine.use(p)
		for _, b := range d.engine.spare() {
			e := b.event(Freed, now)
			e.Text = "now on the list of exceptions"
			d.record(e)
		}
		if err := d.fw.load(ctx, d.ports, d.engine.list(), now); err != nil {
			return fail(err)
		}
		d.record(Event{Time: now, Kind: Changed, Text: "by " + printable(c.By)})
	default:
		return fail(errors.New("unknown request"))
	}
	d.save()
	return reply{Bans: d.engine.list()}
}

func (d *daemon) save() {
	s := saved{Version: 1, Seen: d.status.LastSeen, Bans: d.engine.list(), Past: map[string]offence{}}
	for n, o := range d.engine.past {
		s.Past[n.String()] = o
	}
	b, err := json.Marshal(s)
	if err == nil {
		err = d.fs.WriteAtomic(statePath, b, fsx.Meta{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid()})
	}
	if err != nil {
		d.problem("the state cannot be saved: " + err.Error())
		return
	}
	d.unsaved = false
}

// loop runs until ctx ends. Everything that changes the engine happens here.
func (d *daemon) loop(ctx context.Context, messages <-chan message, calls <-chan call, alive func()) {
	second, slow := time.NewTicker(time.Second), time.NewTicker(5*time.Second)
	defer second.Stop()
	defer slow.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-messages:
			d.message(ctx, m)
		case c := <-calls:
			c.answer <- d.handle(ctx, c.command)
		case <-second.C:
			if l := d.engine.expire(d.now()); len(l) > 0 {
				for _, b := range l {
					d.record(b.event(Expired, d.now()))
				}
				d.save()
			}
		case <-slow.C:
			d.check(ctx)
			d.engine.forget(d.now())
			if d.unsaved {
				d.save()
			}
			alive()
		}
	}
}

// Run is the body of the service. It needs only the right to change the
// network rules and to read the log.
func Run() error {
	if os.Geteuid() == 0 {
		return errors.New("the protection runs as a service with its own user, not as root; DAST starts it")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	f, run := fsx.New("/"), execx.System{}
	src, err := pick(f, run)
	if err != nil {
		return err
	}
	// One instance only.
	lock, err := os.OpenFile(StateDir+"/lock", os.O_RDWR|os.O_CREATE|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("the protection is already running")
	}
	d := &daemon{fs: f, run: run, fw: nft{run}, src: src, now: time.Now, history: &history{fs: f, path: historyPath}}
	since, err := d.start(ctx)
	if err != nil {
		return err
	}
	calls := make(chan call)
	l, err := listen(Socket)
	if err != nil {
		return err
	}
	defer l.Close()
	go serve(ctx, l, calls)
	messages, trouble := make(chan message, 256), make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			at := time.Now()
			err := src.follow(ctx, since, messages)
			if ctx.Err() != nil {
				return
			}
			trouble <- err
			since = at.Add(-time.Second)
			time.Sleep(2 * time.Second)
		}
	}()
	// A reader that ends again and again is a fault that systemd should see.
	failed := 0
	feed := make(chan message)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-messages:
				select {
				case feed <- m:
				case <-ctx.Done():
					return
				}
			case err := <-trouble:
				fmt.Fprintln(os.Stderr, "dast-guard: the log cannot be read:", err)
				if failed++; failed >= 5 {
					stop()
					return
				}
			}
		}
	}()
	notify("READY=1")
	d.loop(ctx, feed, calls, func() { notify("WATCHDOG=1") })
	notify("STOPPING=1")
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d.record(Event{Time: d.now(), Kind: Stopped, Count: len(d.engine.bans)})
	d.save()
	// Without the service nobody could lift a ban, so none stays.
	err = d.fw.remove(end)
	if failed >= 5 {
		return errors.Join(err, errors.New("the log cannot be read"))
	}
	return err
}

// notify tells systemd about the state, if it asked for that.
func notify(s string) {
	p := os.Getenv("NOTIFY_SOCKET")
	if p == "" {
		return
	}
	if p[0] == '@' {
		p = "\x00" + p[1:]
	}
	if c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p, Net: "unixgram"}); err == nil {
		_, _ = c.Write([]byte(s))
		c.Close()
	}
}

func listen(p string) (*net.UnixListener, error) {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) { // left over from a crash; the lock is ours
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(p, 0o666) // who may do what is decided per connection
}

func serve(ctx context.Context, l *net.UnixListener, calls chan<- call) {
	slots := make(chan struct{}, 16)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close() // too many at once
			continue
		}
		go func() {
			defer func() { c.Close(); <-slots }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			answer(ctx, c, calls)
		}()
	}
}

func answer(ctx context.Context, c *net.UnixConn, calls chan<- call) {
	var r reply
	var q command
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &q) != nil {
		return
	}
	if q.Do != doStatus && caller(c) != 0 {
		r.Error = "only root may do this"
	} else {
		x := call{q, make(chan reply, 1)}
		select {
		case calls <- x:
			r = <-x.answer
		case <-ctx.Done():
			return
		}
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	_ = json.NewEncoder(c).Encode(r)
}

// caller returns the user ID of the other side, as the kernel reports it.
func caller(c *net.UnixConn) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1
	}
	id := -1
	_ = raw.Control(func(fd uintptr) {
		if u, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			id = int(u.Uid)
		}
	})
	return id
}

// ask sends one request to the running service.
func ask(f fsx.FS, q command) (r reply, err error) {
	c, err := net.DialTimeout("unix", f.Host(Socket), 3*time.Second)
	if err != nil {
		return r, ErrNotRunning
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return r, err
	}
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return r, fmt.Errorf("the protection service gave no valid answer: %w", err)
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// ErrNotRunning reports that nobody answers on the control socket.
var ErrNotRunning = errors.New("the protection service is not running")

// Ask returns the status of the running service. Every user may call it.
func Ask(f fsx.FS) (Status, error) {
	r, err := ask(f, command{Do: doStatus})
	if err != nil {
		return Status{}, err
	}
	if r.Status == nil {
		return Status{}, errors.New("the protection service gave no valid answer")
	}
	return *r.Status, nil
}

// --- history

// history is a file with one event per line. It never grows beyond two files
// of a fixed size.
type history struct {
	fs   fsx.FS
	path string
}

const mostHistory = 5 << 20

func (h *history) add(e Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	p := h.fs.Host(h.path)
	if st, err := os.Stat(p); err == nil && st.Size() > mostHistory {
		if err := os.Rename(p, p+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// ReadHistory returns the newest events first.
func ReadHistory(f fsx.FS, most int) ([]Event, error) {
	var out []Event
	for _, p := range []string{historyPath, historyPath + ".1"} {
		b, err := f.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		for i := len(l) - 1; i >= 0 && len(out) < most; i-- {
			var e Event
			if json.Unmarshal([]byte(l[i]), &e) == nil {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

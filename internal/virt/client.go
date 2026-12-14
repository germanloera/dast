// Package virt shows and manages virtual machines through libvirt: its program
// virsh and the XML definitions behind it. Only the connection of the system
// is changed; machines of single users are shown.
package virt

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

const system = "qemu:///system"

// Places where libvirt keeps its definitions.
const (
	machineDir = "/etc/libvirt/qemu"
	networkDir = "/etc/libvirt/qemu/networks"
	poolDir    = "/etc/libvirt/storage"
	runDir     = "/run/libvirt/qemu"
	nvramDir   = "/var/lib/libvirt/qemu/nvram"
	saveDir    = "/var/lib/libvirt/qemu/save"
	tpmDir     = "/var/lib/libvirt/swtpm"
	leaseDir   = "/var/lib/libvirt/dnsmasq"
	// images is the usual place for disks.
	images = "/var/lib/libvirt/images"
)

var (
	errAbsent  = errors.New("libvirt is not installed")
	errStopped = errors.New("libvirt is switched off. Start it first")
)

// client runs virsh.
type client struct {
	env *operation.Env
}

// call is one run of virsh. Definitions go through its input, so that nothing
// of them appears in a list of processes or stays in a file.
type call struct {
	args     []string
	stdin    string
	limit    time.Duration
	progress bool
	// whole commands are finished also if somebody loses patience.
	whole bool
}

func (c client) run(ctx context.Context, x call) (string, error) {
	if x.limit == 0 {
		x.limit = time.Minute
	}
	cmd := execx.Cmd{Name: "virsh", Args: append([]string{"-q", "-c", system}, x.args...), Stdin: []byte(x.stdin), Timeout: x.limit, Transaction: x.whole}
	if x.progress {
		cmd.Progress = c.env.Progress
	}
	r, err := c.env.Run.Run(ctx, cmd)
	if err != nil {
		return r.Stdout, explain(err)
	}
	if r.Truncated {
		return "", errors.New("the answer of libvirt is too long")
	}
	return r.Stdout, nil
}

func (c client) out(ctx context.Context, args ...string) (string, error) {
	return c.run(ctx, call{args: args})
}

func (c client) do(ctx context.Context, args ...string) error {
	_, err := c.run(ctx, call{args: args, limit: 3 * time.Minute})
	return err
}

// feed gives virsh a definition. Most commands want a file; this one is a pipe.
func (c client) feed(ctx context.Context, xml string, args ...string) error {
	_, err := c.run(ctx, call{args: args, stdin: xml, limit: 3 * time.Minute})
	return err
}

// input is the name under which virsh finds what feed sends.
const input = "/dev/stdin"

// explain keeps what matters of an error and says it in plain words.
func explain(err error) error {
	var e *execx.ExitError
	if !errors.As(err, &e) {
		return err
	}
	var lines []string
	for _, l := range strings.Split(e.Stderr, "\n") {
		if l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "error:")); l != "" {
			lines = append(lines, l)
		}
	}
	s := clean(strings.Join(lines, "; "))
	if s == "" {
		s = fmt.Sprintf("no reason (status %d)", e.Code)
	}
	hint := ""
	switch {
	case strings.Contains(s, "Permission denied"):
		hint = ". Either the file rights or AppArmor keep QEMU from this file. Files in a storage pool can always be used"
	case strings.Contains(s, "missing backend for pool type"):
		hint = ". A part of libvirt for this kind of pool is not installed"
	case strings.Contains(s, "/dev/kvm") && strings.Contains(s, "No such file"), strings.Contains(s, "KVM is not available"), strings.Contains(s, "does not support KVM"):
		hint = ". The processor cannot run virtual machines, or this is switched off in the firmware of the computer"
	}
	return &refusal{text: "libvirt says: " + cut(s, 600) + hint, code: e.Code}
}

// refusal is an answer of libvirt, unlike a failure to ask it.
type refusal struct {
	text string
	code int
}

func (r *refusal) Error() string { return r.text }

// missing tells whether libvirt does not know what was asked for.
func missing(err error) bool {
	var r *refusal
	return errors.As(err, &r) && (strings.Contains(r.text, "not found") || strings.Contains(r.text, "failed to get"))
}

// lines splits output with one item per line.
func lines(s string) (out []string) {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return
}

// set asks for a list of machines, networks or pools by UUID.
func (c client) set(ctx context.Context, args ...string) (map[string]bool, error) {
	s, err := c.out(ctx, args...)
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, l := range lines(s) {
		if !uuidRE.MatchString(l) {
			return nil, fmt.Errorf("libvirt gave an answer that DAST does not understand: %q", cut(clean(l), 80))
		}
		m[l] = true
	}
	return m, nil
}

func (c client) xml(ctx context.Context, args ...string) (*node, error) {
	s, err := c.out(ctx, args...)
	if err != nil {
		return nil, err
	}
	return parseXML(s)
}

// major is the version of libvirt, such as 11.3 as 11003.
func (c client) version(ctx context.Context) (int, error) {
	r, err := c.env.Run.Run(ctx, execx.Cmd{Name: "virsh", Args: []string{"--version"}})
	if err != nil {
		return 0, err
	}
	a, rest, _ := strings.Cut(strings.TrimSpace(r.Stdout), ".")
	b, _, _ := strings.Cut(rest, ".")
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("virsh names its version %q, which DAST does not understand", strings.TrimSpace(r.Stdout))
	}
	return x*1000 + y, nil
}

// --- the service

// Daemon is how libvirt runs here.
type Daemon struct {
	// Units are the services: one for everything, or one for each part.
	Units   []string `json:"units,omitempty"`
	Modular bool     `json:"modular,omitempty"`
	Active  string   `json:"active"`
	Startup string   `json:"startup"`
	// Socket tells whether a question would start it. It then ends by itself
	// after two minutes without machines.
	Socket bool `json:"socket,omitempty"`
}

// Known reports whether there is a libvirt at all.
func (d Daemon) Known() bool { return len(d.Units) > 0 }

// Running reports whether it answers without being started.
func (d Daemon) Running() bool { return d.Active == "active" }

// parts of the modular libvirt that DAST needs.
var modules = []string{"virtqemud", "virtnetworkd", "virtstoraged", "virtnodedevd", "virtsecretd", "virtnwfilterd"}

// daemon looks at the services. This starts nothing.
func daemon(ctx context.Context, env *operation.Env) (Daemon, error) {
	var d Daemon
	m := services.New(env.Run, env.FS)
	systemd := env.FS.Exists("/run/systemd/system")
	names := []string{"libvirtd"}
	if systemd {
		names = append(names, "libvirtd.socket", "virtqemud", "virtqemud.socket")
	}
	l, err := m.Get(ctx, names...)
	if err != nil {
		return d, err
	}
	use := func(s services.Service, sock *services.Service, units ...string) {
		d.Units, d.Active, d.Startup = units, s.Active, s.Startup
		if sock != nil && sock.Known() {
			d.Socket = sock.Running()
			if !s.Enabled() && sock.Enabled() {
				d.Startup = sock.Startup
			}
		}
	}
	on := func(i int) bool { return l[i].Running() || l[i+1].Running() }
	switch {
	case !systemd:
		if l[0].Known() {
			use(l[0], nil, "libvirtd")
		}
	case l[2].Known() && (!l[0].Known() || on(2) && !on(0)):
		d.Modular = true
		use(l[2], &l[3], modules...)
	case l[0].Known():
		use(l[0], &l[1], "libvirtd")
	}
	return d, nil
}

// connect makes sure that libvirt may be asked. It starts only what systemd
// starts for every program that asks, never a service that was switched off.
func connect(ctx context.Context, env *operation.Env) (client, error) {
	d, err := daemon(ctx, env)
	switch {
	case err != nil:
		return client{}, err
	case !d.Known():
		return client{}, errAbsent
	case !d.Running() && !d.Socket:
		return client{}, errStopped
	}
	if _, err := env.Run.Look("virsh"); err != nil {
		return client{}, errors.New("the program virsh is missing. Install the package libvirt-clients")
	}
	return client{env}, nil
}

// wait gives a service that was just started the time to answer.
func wait(ctx context.Context, env *operation.Env) (c client, err error) {
	for end := env.Now().Add(patience); ; time.Sleep(pause) {
		if c, err = connect(ctx, env); err == nil {
			if _, err = c.out(ctx, "uri"); err == nil {
				_, err = c.out(ctx, "version")
			}
		}
		if err == nil || errors.Is(err, errAbsent) || env.Now().After(end) {
			return c, err
		}
	}
}

// Times that tests shorten.
var (
	patience = 60 * time.Second
	pause    = 500 * time.Millisecond
)

// --- names

var (
	uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// Libvirt allows almost everything. New names are kept simple, because
	// they also become names of files.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,49}$`)
	macRE  = regexp.MustCompile(`^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$`)
)

// ValidName checks the name of a new machine, disk, network or pool.
func ValidName(s string) error {
	if !nameRE.MatchString(s) {
		return errors.New("use 1 to 50 letters, digits or . _ - +, starting with a letter or digit")
	}
	return nil
}

// ValidMAC checks the address of a network card.
func ValidMAC(s string) error {
	if !macRE.MatchString(strings.ToLower(s)) {
		return errors.New("write it as 52:54:00:12:34:56; the second digit must be even")
	}
	return nil
}

func newUUID() string {
	s := fsx.RandomID(16)
	return s[:8] + "-" + s[8:12] + "-4" + s[13:16] + "-a" + s[17:20] + "-" + s[20:]
}

// newMAC is in the range that QEMU uses.
func newMAC() string {
	s := fsx.RandomID(3)
	return "52:54:00:" + s[:2] + ":" + s[2:4] + ":" + s[4:]
}

// clean removes what could change the terminal or imitate another text.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' {
			return ' '
		}
		if r < ' ' || r >= 0x7f && r < 0xa0 || r >= 0x200b && r <= 0x200f || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0xfeff {
			return -1
		}
		return r
	}, s)
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + " ..."
	}
	return s
}

func number(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

// units of sizes in definitions. "k" and the like count in 1024, "KB" in 1000.
func size(n *node) int64 {
	if n == nil {
		return 0
	}
	v, u := number(n.value("")), n.get("unit")
	if u == "" && n.name != "capacity" && n.name != "allocation" && n.name != "available" && n.name != "physical" {
		u = "KiB"
	}
	for i, p := range []string{"K", "M", "G", "T", "P", "E"} {
		if strings.EqualFold(u, p) || strings.EqualFold(u, p+"iB") {
			return v << (10 * (i + 1))
		}
		if strings.EqualFold(u, p+"B") {
			for range i + 1 {
				v *= 1000
			}
			return v
		}
	}
	return v
}

func base(p string) string { return path.Base(p) }

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func yes(s string) bool { return s == "yes" || s == "on" }

func addOnce(l []string, s ...string) []string {
	for _, x := range s {
		if x != "" && !slices.Contains(l, x) {
			l = append(l, x)
		}
	}
	return l
}

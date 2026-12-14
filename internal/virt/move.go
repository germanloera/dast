package virt

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/remote"
	"github.com/germanloera/dast/internal/ui"
)

// Moving a machine to another computer: the helper reads it as root and sends
// it to the interface, which holds the SSH connection. On the other side small
// scripts write it. The machine here is only read.

// Parcel is a machine that is ready to be sent.
type Parcel struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
	// State is a fingerprint, to notice a change during the copy.
	State string `json:"state"`
	// Definition has no password.
	Definition string `json:"definition"`
	Next       Config `json:"next"`
	Disks      []Load `json:"disks,omitempty"`
	TPM        bool   `json:"tpm,omitempty"`
	// TPMTool is the version of the program that wrote the TPM.
	TPMTool   string `json:"tpm_tool,omitempty"`
	Autostart bool   `json:"autostart,omitempty"`
	// Notes are what will be different afterwards.
	Notes []string `json:"notes,omitempty"`
}

// Load is a file to send.
type Load struct {
	Target string `json:"target"` // vda and the like
	Format string `json:"format"`
	Size   int64  `json:"size"` // of the file
	Used   int64  `json:"used"`
}

func parcel(ctx context.Context, env *operation.Env, p IDParams) (any, error) {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return nil, err
	}
	if err := asleep(m); err != nil {
		return nil, err
	}
	images, err := c.plainDisks(ctx, m)
	if err != nil {
		return nil, err
	}
	def := m.def.clone()
	fresh(def)
	x := Parcel{Name: m.def.value("name"), UUID: m.UUID, Next: config(def), Autostart: m.Autostart}
	if m.Snapshots > 0 {
		return nil, errors.New("the machine has snapshots, which cannot be moved. Delete them, or move a copy of the machine")
	}
	if len(m.Next.Passed) > 0 {
		return nil, fmt.Errorf("the machine uses parts of this computer: %s. Take them away first", strings.Join(m.Next.Passed, ", "))
	}
	state := []string{m.def.canon()}
	for _, d := range m.Next.Disks {
		i, ok := images[d.Target]
		if !ok {
			continue
		}
		if i.Backing != "" {
			return nil, fmt.Errorf("the disk %s is based on %s. Move it into a pool first, or move a copy of the machine", d.Target, clean(i.Backing))
		}
		if len(i.Snapshots) > 0 {
			return nil, fmt.Errorf("there are snapshots in the file of the disk %s. Move a copy of the machine", d.Target)
		}
		l := Load{Target: d.Target, Format: i.Format, Size: i.Size, Used: i.Used}
		if i.Format != "raw" {
			st, err := env.FS.Stat(d.Path)
			if err != nil {
				return nil, err
			}
			if l.Format != "qcow2" || !st.Mode().IsRegular() {
				return nil, fmt.Errorf("the disk %s has the format %s in a place that DAST cannot move", d.Target, i.Format)
			}
			l.Size = st.Size()
		}
		x.Disks = append(x.Disks, l)
		state = append(state, c.seen(d.Path))
	}
	for _, g := range def.all("devices/graphics") {
		if g.get("passwd") != "" {
			g.unset("passwd")
			x.Notes = append(x.Notes, "the password of the screen is not sent")
		}
		if d := (Display{Type: g.get("type"), Listen: g.get("listen")}); !d.Local() {
			g.set("listen", "127.0.0.1")
			g.drop("listen", nil)
			x.Notes = append(x.Notes, "the screen can then be reached only from the other computer itself")
		}
	}
	for _, d := range m.Next.Disks {
		switch {
		case d.Seed:
			x.Notes = append(x.Notes, "the data for the first start stay here")
		case d.Device == "cdrom" && d.Path != "":
			x.Notes = append(x.Notes, "the CD "+clean(d.Path)+" stays here, so the drive is empty")
			if n := diskAt(def, d.Target); n != nil {
				n.drop("source", nil)
			}
		}
	}
	if x.TPM = m.Next.TPM != "" && len(tpmFiles(env.FS, m.UUID)) > 0; x.TPM {
		if r, err := env.Run.Run(ctx, execx.Cmd{Name: "swtpm", Args: []string{"--version"}}); err == nil {
			x.TPMTool, _, _ = strings.Cut(clean(strings.TrimSpace(r.Stdout)), ",")
		}
	}
	x.Definition, x.State = def.String(), operation.Fingerprint(state...)
	return x, nil
}

// SendParams chooses what is sent: "disk", "nvram" or "tpm".
type SendParams struct {
	UUID   string `json:"uuid"`
	What   string `json:"what"`
	Target string `json:"target,omitempty"`
}

// Sent describes what was sent, before it was compressed.
type Sent struct {
	Bytes int64  `json:"bytes"`
	Sum   string `json:"sum"`
}

func send(ctx context.Context, env *operation.Env, p SendParams) (any, error) {
	if env.Output == nil {
		return nil, errors.New("nobody receives the data")
	}
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return nil, err
	}
	if err := asleep(m); err != nil {
		return nil, err
	}
	z, _ := gzip.NewWriterLevel(env.Output, gzip.BestSpeed) // the level exists
	s := sha256.New()
	w := &counting{ctx: ctx, w: z, sum: s, out: env.Progress, now: env.Now}
	src := ""
	switch p.What {
	case "tpm":
		t := tar.NewWriter(w)
		for _, f := range tpmFiles(env.FS, m.UUID) {
			b, err := env.FS.ReadFile(path.Join(tpmDir, m.UUID, f))
			if err != nil {
				return nil, err
			}
			if err := t.WriteHeader(&tar.Header{Name: f, Mode: 0o600, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
				return nil, err
			}
			if _, err := t.Write(b); err != nil {
				return nil, err
			}
		}
		if err := t.Close(); err != nil {
			return nil, err
		}
	case "nvram":
		src = m.Next.NVRAM
	case "disk":
		i := slices.IndexFunc(m.Next.Disks, func(d Disk) bool { return d.Target == p.Target && d.Writable() })
		if i < 0 {
			return nil, errors.New("the machine does not have this disk any more")
		}
		src = m.Next.Disks[i].Path
	default:
		return nil, fmt.Errorf("unknown part %q", clean(p.What))
	}
	if src != "" {
		before := c.seen(src)
		h, err := os.OpenFile(env.FS.Host(src), os.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if w.all, err = h.Seek(0, io.SeekEnd); err == nil {
			_, err = h.Seek(0, io.SeekStart)
		}
		if err == nil {
			_, err = io.CopyBuffer(w, struct{ io.Reader }{h}, make([]byte, 1<<20))
		}
		if err != nil {
			return nil, err
		}
		if c.seen(src) != before {
			return nil, errors.New("the disk changed during the copy")
		}
		if x, ok, err := c.again(ctx, m.UUID); err != nil || !ok || x.Active() {
			return nil, errors.Join(err, errors.New("somebody started the machine during the copy"))
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return Sent{w.n, hex.EncodeToString(s.Sum(nil))}, nil
}

// counting calculates the sum and tells how far it is.
type counting struct {
	ctx    context.Context
	w      io.Writer
	sum    hash.Hash
	n, all int64
	out    io.Writer
	now    func() time.Time
	last   time.Time
}

func (c *counting) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.w.Write(p)
	c.sum.Write(p[:n])
	c.n += int64(n)
	if c.out != nil && c.all > 0 && c.now().Sub(c.last) > 5*time.Second {
		c.last = c.now()
		fmt.Fprintf(c.out, "%s of %s\n", ui.Bytes(uint64(c.n)), ui.Bytes(uint64(c.all)))
	}
	return n, err
}

// --- the other computer

// Place is another computer that machines can be moved to.
type Place struct {
	c interface {
		RunFrom(ctx context.Context, script string, stdin io.Reader) (string, error)
	}
	// sudo is "" for root, -n if no password is needed, -S if it is.
	sudo     string
	password string
}

// ErrPassword means that sudo on the other computer asks for a password.
var ErrPassword = errors.New("sudo on the other computer asks for a password")

// Reach finds out how to get the rights of root there.
func Reach(ctx context.Context, c *remote.Client, password string) (*Place, error) {
	out, err := c.Run(ctx, "id -u; sudo -n true 2>/dev/null && echo free; command -v sudo >/dev/null && echo sudo", nil)
	l := lines(out)
	switch {
	case len(l) == 0:
		return nil, errors.Join(errors.New("the other computer does not answer as expected"), err)
	case l[0] == "0":
		return &Place{c: c}, nil
	case slices.Contains(l, "free"):
		return &Place{c: c, sudo: "-n"}, nil
	case !slices.Contains(l, "sudo"):
		return nil, errors.New("this needs the rights of root on the other computer. Log in there as root, or install sudo")
	case password == "":
		return nil, ErrPassword
	}
	p := &Place{c: c, sudo: "-S", password: password}
	if out, err := p.run(ctx, "id -u", nil); err != nil || strings.TrimSpace(out) != "0" {
		return nil, errors.Join(errors.New("sudo on the other computer refused"), err)
	}
	return p, nil
}

// encode8 writes text as numbers, so that no shell can take it for a command.
func encode8(name, s string) string {
	var b strings.Builder
	b.WriteString(name + `=$(printf %b "`)
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, `\0%03o`, s[i])
	}
	b.WriteString(`x"); ` + name + `=${` + name + `%x}; `)
	return b.String()
}

// run executes a script as root. Its arguments are $a, $b and so on.
func (p *Place) run(ctx context.Context, script string, stdin io.Reader, args ...string) (string, error) {
	s := "LC_ALL=C; export LC_ALL; "
	for i, a := range args {
		s += encode8(string(rune('a'+i)), a)
	}
	s += script
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if p.sudo != "" {
		s = encode8("s", s)
		if p.sudo == "-S" {
			// -k forgets an earlier answer, so that sudo always reads the line.
			s += `exec sudo -k -S -p "" /bin/sh -c "$s"`
			stdin = io.MultiReader(strings.NewReader(p.password+"\n"), stdin)
		} else {
			s += `exec sudo -n /bin/sh -c "$s"`
		}
	}
	return p.c.RunFrom(ctx, s, stdin)
}

// Facts are what the other computer offers.
type Facts struct {
	Host     string
	Arch     string
	Version  string
	KVM      bool
	Memory   int64
	Names    []string
	UUIDs    []string
	MACs     []string
	Networks []string
	Pools    []Pool
	TPM      bool
	TPMTool  string
	// Loader is set if the UEFI firmware is at the same place, or not needed.
	Loader bool
	// Machine is set if its QEMU knows the mainboard, CPU if it has all that
	// the machine wants from the processor.
	Machine bool
	CPU     bool
	Bridges []string
}

const lookScript = `cd /; for p in virsh qemu-img gzip sha256sum dd tar; do command -v $p >/dev/null || { echo "missing $p"; exit 0; }; done; ` +
	`v() { virsh -q -c qemu:///system "$@"; }; v uri >/dev/null || exit 4; ` +
	`echo "host $(hostname)"; echo "arch $(uname -m)"; echo "version $(virsh --version)"; [ -e /dev/kvm ] && echo kvm; ` +
	`while read -r k n x; do [ "$k" = MemTotal: ] && echo "memory $n"; done < /proc/meminfo; ` +
	`v list --all --name | while read -r n; do [ -n "$n" ] && echo "name $n"; done; v list --all --uuid | while read -r n; do [ -n "$n" ] && echo "uuid $n"; done; ` +
	`v net-list --all --name | while read -r n; do [ -n "$n" ] && echo "net $n"; done; ` +
	`for f in /etc/libvirt/qemu/*.xml; do [ -f "$f" ] && grep -io "mac address=.[0-9a-f:]*" "$f"; done; ` +
	`command -v swtpm >/dev/null && echo "tpm $(swtpm --version 2>/dev/null | head -n 1)"; { [ -z "$a" ] || [ -f "$a" ]; } && echo loader; ` +
	`v domcapabilities --machine "$b" --arch "$c" >/dev/null 2>&1 && echo machine; ` +
	`for f in /sys/class/net/*/bridge; do [ -d "$f" ] && { f=${f%/bridge}; echo "bridge ${f##*/}"; }; done; echo done`

// Look examines the other computer.
func (p *Place) Look(ctx context.Context, x Parcel) (f Facts, err error) {
	def, err := parseXML(x.Definition)
	if err != nil {
		return f, err
	}
	out, err := p.run(ctx, lookScript, nil, def.value("os/loader"), x.Next.Model, x.Next.Arch)
	if err != nil {
		return f, fmt.Errorf("libvirt on the other computer does not answer: %w", err)
	}
	ended := false
	for _, l := range lines(out) {
		k, v, _ := strings.Cut(clean(l), " ")
		switch k {
		case "missing":
			return f, fmt.Errorf("the other computer has no %s. Install virtualization there first, for example with DAST", v)
		case "host":
			f.Host = v
		case "arch":
			f.Arch = v
		case "version":
			f.Version = v
		case "kvm":
			f.KVM = true
		case "memory":
			f.Memory = number(v) << 10
		case "name":
			f.Names = append(f.Names, v)
		case "uuid":
			f.UUIDs = append(f.UUIDs, v)
		case "net":
			f.Networks = append(f.Networks, v)
		case "bridge":
			f.Bridges = append(f.Bridges, v)
		case "tpm":
			f.TPM = true
			f.TPMTool, _, _ = strings.Cut(v, ",")
		case "loader":
			f.Loader = true
		case "machine":
			f.Machine = true
		case "done":
			ended = true
		default:
			if _, m, ok := strings.Cut(strings.ToLower(l), "address="); ok && len(m) == 18 {
				f.MACs = append(f.MACs, m[1:])
			}
		}
	}
	if !ended {
		return f, errors.New("the other computer did not answer completely")
	}
	out, err = p.run(ctx, `virsh -q -c qemu:///system pool-list --uuid | while read -r n; do [ -n "$n" ] && { virsh -q -c qemu:///system pool-refresh "$n" >/dev/null; virsh -q -c qemu:///system pool-dumpxml "$n"; echo "=="; }; done`, nil)
	if err != nil {
		return f, err
	}
	for _, s := range strings.Split(out, "==") {
		if n, err := parseXML(s); err == nil && n.name == "pool" {
			y := pool(n)
			y.Active = true
			if y.Usable() && y.Type != LVMPool && ValidPoolPath(y.Path) {
				f.Pools = append(f.Pools, y)
			}
		}
	}
	f.CPU = true
	if cpu := def.at("cpu"); cpu != nil && cpu.get("mode") == "custom" {
		_, err := p.run(ctx, `virsh -q -c qemu:///system hypervisor-cpu-compare /dev/stdin --error`, strings.NewReader(cpu.String()))
		f.CPU = err == nil
	}
	return f, nil
}

// ValidPoolPath tells whether DAST writes to a directory on another computer.
func ValidPoolPath(p string) bool { return path.IsAbs(p) && path.Clean(p) == p && p != "/" }

// Route is what a person chose for a move.
type Route struct {
	Name string
	Pool Pool
	// Networks maps the networks and bridges here to those there.
	Networks map[string]string
	// Board is the mainboard there, if the old one is not known.
	Board string
}

// Wanted lists the networks and bridges that the machine uses here.
func (x Parcel) Wanted() (nets, bridges []string) {
	for _, n := range x.Next.NICs {
		switch n.Type {
		case "network":
			nets = addOnce(nets, n.Source)
		case "bridge":
			bridges = addOnce(bridges, n.Source)
		}
	}
	return
}

// Check finds what stands against the move, and what will be different.
func (f Facts) Check(x Parcel, r Route) (bad, notes []string) {
	say := func(l *[]string, hit bool, format string, a ...any) {
		if hit {
			*l = append(*l, clean(fmt.Sprintf(format, a...)))
		}
	}
	need := int64(0)
	for _, d := range x.Disks {
		need += min(max(d.Used, 0), d.Size)
	}
	say(&bad, f.Arch != x.Next.Arch, "it has another kind of processor (%s instead of %s)", f.Arch, x.Next.Arch)
	say(&bad, x.Next.Type == "kvm" && !f.KVM, "it does not offer KVM")
	say(&bad, !f.CPU, "its processor, or its QEMU, lacks something that the machine wants")
	say(&bad, !f.Loader, "the UEFI firmware of the machine is not at the same place there. Install the package ovmf there")
	say(&bad, x.Next.TPM != "" && !f.TPM, "it has no imitated TPM. Install the package swtpm there")
	if x.TPM && f.TPM {
		// An older program refuses what a newer one wrote, and the machine would not start.
		a, b := release(x.TPMTool), release(f.TPMTool)
		say(&bad, a != nil && b != nil && slices.Compare(a, b) > 0, "its swtpm (%s) is older than the one here (%s) and cannot read the TPM of the machine. Take the TPM away first, if nothing in the machine needs it", clean(f.TPMTool), clean(x.TPMTool))
		say(&notes, a == nil || b == nil, "it is not known whether its swtpm can read the TPM of the machine")
	}
	say(&bad, slices.Contains(f.Names, r.Name), "it already has a machine %s", r.Name)
	say(&bad, slices.Contains(f.UUIDs, x.UUID), "this machine is there already (the same UUID)")
	for _, n := range x.Next.NICs {
		say(&bad, slices.Contains(f.MACs, strings.ToLower(n.MAC)), "another machine there has the network address %s", n.MAC)
	}
	say(&bad, r.Pool.Path == "", "it has no storage pool that is a directory. Make one there first")
	say(&bad, r.Pool.Path != "" && need > r.Pool.Available, "the disks need %s, but only %s are free in its pool %s", ui.Bytes(uint64(need)), ui.Bytes(uint64(max(0, r.Pool.Available))), r.Pool.Name)
	say(&bad, f.Memory > 0 && x.Next.Memory > f.Memory, "it has only %s of memory", ui.Bytes(uint64(f.Memory)))
	nets, bridges := x.Wanted()
	for _, n := range nets {
		to := r.Networks[n]
		say(&bad, to == "" || !slices.Contains(f.Networks, to), "it has no network %s", orElse(to, n))
		say(&notes, to != "" && to != n, "the network %s becomes %s", n, to)
	}
	for _, b := range bridges {
		say(&bad, !slices.Contains(f.Bridges, b), "it has no bridge %s", b)
	}
	if !f.Machine {
		say(&bad, r.Board == "", "its QEMU does not know the mainboard %s", x.Next.Model)
		say(&notes, r.Board != "", "its QEMU does not know the mainboard %s, so the machine gets the newest one of its kind. Linux does not mind; Windows may ask for its licence again", x.Next.Model)
	}
	say(&notes, x.Next.CPU == Same || x.Next.CPU == Similar, "the machine sees the processor of the other computer")
	say(&notes, len(x.Next.Pins) > 0, "the bindings to processors of this computer are removed")
	say(&notes, x.Next.Huge, "it uses large memory pages, which must be set aside there before it can start")
	return bad, append(notes, x.Notes...)
}

var releaseRE = regexp.MustCompile(`(\d{1,6})\.(\d{1,6})`)

// release finds the first two numbers of a version.
func release(s string) []int {
	m := releaseRE.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	return []int{atoi(m[1]), atoi(m[2])}
}

// Board is the general name of a mainboard, which every QEMU knows.
func Board(model string) string {
	switch {
	case strings.HasPrefix(model, "pc-q35"), model == "q35":
		return "q35"
	case strings.HasPrefix(model, "virt"):
		return "virt"
	}
	return "" // the old one differs too much
}

// undefineScript removes a machine if it is there. An answer that does not come
// is an error.
const undefineScript = `l=$(virsh -q -c qemu:///system list --all --uuid) || exit 1; case "$l" in *"$a"*) ;; *) exit 0;; esac; ` +
	`virsh -q -c qemu:///system undefine "$a" --nvram --tpm 2>/dev/null || virsh -q -c qemu:///system undefine "$a" --nvram`

// Carry sends a machine. source writes one part to w and returns its sum,
// still tells at the end whether the machine here is as it was.
func (p *Place) Carry(ctx context.Context, x Parcel, r Route, source func(SendParams, io.Writer) (Sent, error), say func(string), still func() error) (err error) {
	if err := ValidName(r.Name); err != nil {
		return err
	}
	def, err := parseXML(x.Definition)
	if err != nil {
		return err
	}
	var made []string // files there that belong to this run
	tpm, tried := "", false
	defer func() {
		if err == nil {
			return
		}
		// The old context may have ended.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		say("Removing what was sent ...")
		var rest []string
		var cerr error
		drop := func(what, script, arg string) bool {
			_, err := p.run(ctx, script, nil, arg)
			if err != nil {
				rest, cerr = append(rest, what), err
			}
			return err == nil
		}
		// Libvirt may have taken the machine although no answer came. Its UUID
		// was not there before, so it is the one from here. Its files stay if it
		// does.
		if tried && !drop("the machine "+r.Name, undefineScript, x.UUID) {
			rest = append(append(rest, made...), tpm)
		} else {
			for _, f := range made {
				drop(f, `rm -f -- "$a"`, f)
			}
			if tpm != "" {
				drop(tpm, `rm -rf -- "$a"`, tpm)
			}
		}
		if cerr != nil {
			rest = slices.DeleteFunc(rest, func(s string) bool { return s == "" })
			err = fmt.Errorf("%w. The other computer could not be cleaned up (%v). Look there for these and delete them, the machine first (virsh undefine): %s", err, cerr, strings.Join(rest, ", "))
		}
	}()
	put := func(to string, s SendParams) error {
		if _, err := p.run(ctx, `umask 077; set -C; : > "$a"`, nil, to); err != nil {
			return fmt.Errorf("%s cannot be made there: %w", to, err)
		}
		made = append(made, to)
		pr, pw := io.Pipe()
		type result struct {
			s   Sent
			err error
		}
		done := make(chan result, 1)
		go func() {
			s, err := source(s, pw)
			pw.CloseWithError(err)
			done <- result{s, err}
		}()
		out, err := p.run(ctx, `gzip -dc | dd of="$a" bs=1M iflag=fullblock conv=sparse,notrunc status=none; echo ok`, pr, to)
		pr.CloseWithError(errors.New("the other computer does not listen any more"))
		sent := <-done
		if err == nil {
			err = sent.err
		} else if sent.err != nil && !errors.Is(sent.err, io.ErrClosedPipe) {
			err = errors.Join(sent.err, err)
		}
		if err == nil && strings.TrimSpace(out) != "ok" {
			err = errors.New("the other computer did not finish writing")
		}
		if err != nil {
			return err
		}
		// Holes at the end are not written, so the size is set afterwards.
		out, err = p.run(ctx, `truncate -s "$b" "$a" && sync "$a" && sha256sum < "$a"`, nil, to, strconv.FormatInt(sent.s.Bytes, 10))
		if err != nil {
			return err
		}
		if h, _, _ := strings.Cut(out, " "); h != sent.s.Sum || h == "" {
			return fmt.Errorf("%s arrived damaged: the checksums differ", to)
		}
		return nil
	}

	def.need("name").put(r.Name)
	if r.Board != "" {
		def.at("os/type").set("machine", r.Board)
	}
	def.at("cputune").drop("vcpupin", nil)
	if t := def.at("cputune"); t != nil && t.canon() == "<cputune/>" {
		def.drop("cputune", nil)
	}
	def.at("vcpu").unset("cpuset")
	def.at("devices").drop("emulator", nil) // it can have another name there
	for _, n := range def.all("devices/interface") {
		if to := r.Networks[n.at("source").get("network")]; n.get("type") == "network" && to != "" {
			n.at("source").set("network", to)
		}
	}
	for i, d := range x.Disks {
		name := r.Name
		if i > 0 {
			name += fmt.Sprintf("-%d", i+1)
		}
		to := path.Join(r.Pool.Path, name+map[bool]string{true: ".qcow2", false: ".img"}[d.Format == "qcow2"])
		say(fmt.Sprintf("Sending the disk %s (%s) ...", d.Target, ui.Bytes(uint64(d.Size))))
		if err := put(to, SendParams{UUID: x.UUID, What: "disk", Target: d.Target}); err != nil {
			return err
		}
		if d.Format == "qcow2" {
			if _, err := p.run(ctx, `qemu-img check -q -f qcow2 "$a"`, nil, to); err != nil {
				return err
			}
		}
		relocate(diskAt(def, d.Target), to, d.Format, false)
	}
	if n := def.at("os/nvram"); n != nil {
		if x.Next.NVRAM != "" {
			to := path.Join(nvramDir, r.Name+"_VARS"+path.Ext(x.Next.NVRAM))
			say("Sending the UEFI settings ...")
			if err := put(to, SendParams{UUID: x.UUID, What: "nvram"}); err != nil {
				return err
			}
			n.put(to)
		}
	}
	if x.TPM {
		say("Sending the TPM ...")
		to := path.Join(tpmDir, x.UUID)
		if _, err := p.run(ctx, `umask 066; mkdir -p "$b" && mkdir "$a"`, nil, to, tpmDir); err != nil {
			return err
		}
		tpm = to
		box := path.Join(r.Pool.Path, r.Name+"-tpm.part")
		if err := put(box, SendParams{UUID: x.UUID, What: "tpm"}); err != nil {
			return err
		}
		if _, err := p.run(ctx, `umask 077; tar -C "$a" --no-same-owner -xf "$b" && rm -f -- "$b"`, nil, to, box); err != nil {
			return err
		}
	}
	if err := still(); err != nil {
		return err
	}
	say("Making the machine there ...")
	tried = true
	if _, err := p.run(ctx, `virsh -q -c qemu:///system define /dev/stdin`, strings.NewReader(def.String())); err != nil {
		return err
	}
	out, err := p.run(ctx, `virsh -q -c qemu:///system pool-refresh "$b" >/dev/null; virsh -q -c qemu:///system dumpxml --inactive "$a"`, nil, x.UUID, r.Pool.Name)
	if err != nil {
		return err
	}
	got, err := parseXML(out)
	if err != nil {
		return err
	}
	want := def.clone()
	want.at("os").drop("type", nil)
	if s := lacks(want, got); s != "" {
		return fmt.Errorf("the other libvirt did not take over: %s", s)
	}
	return nil
}

// Ended tells whether a copy of the machine is complete: nothing changed here
// since the parcel was made.
func (x Parcel) Ended(now Parcel) error {
	if x.State != now.State {
		return errors.New("the machine changed here during the copy")
	}
	return nil
}

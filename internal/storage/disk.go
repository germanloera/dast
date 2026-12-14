package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Filesystem is one that DAST can make.
type Filesystem struct {
	Name  string
	Tool  string
	About string
	label int // longest label
	// foreign systems expect another type of partition.
	foreign bool
}

// Filesystems lists them, the usual one first.
var Filesystems = []Filesystem{
	{"ext4", "mkfs.ext4", "the usual one for Linux", 16, false},
	{"xfs", "mkfs.xfs", "for large files and servers; can only grow", 12, false},
	{"btrfs", "mkfs.btrfs", "with snapshots and checksums", 200, false},
	{"vfat", "mkfs.vfat", "FAT, read by every system; files up to 4 GiB", 11, true},
	{"exfat", "mkfs.exfat", "for memory sticks and cards, read by Windows and macOS", 15, true},
	{"ntfs", "mkfs.ntfs", "of Windows", 32, true},
}

func filesystem(name string) (Filesystem, error) {
	for _, f := range Filesystems {
		if f.Name == name {
			return f, nil
		}
	}
	return Filesystem{}, fmt.Errorf("DAST does not make the filesystem %q", name)
}

var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]*$`)

func (f Filesystem) check(label string) error {
	if label == "" {
		return nil
	}
	if !labelRE.MatchString(label) || len(label) > f.label {
		return fmt.Errorf("a label on %s has at most %d letters, digits, dots, dashes and spaces", f.Name, f.label)
	}
	return nil
}

// args returns the arguments that make the filesystem without questions.
func (f Filesystem) args(label, dev string) []string {
	a := map[string][]string{"ext4": {"-q", "-F"}, "xfs": {"-q", "-f"}, "btrfs": {"-q", "-f"}, "vfat": nil, "exfat": nil, "ntfs": {"--quick", "--force"}}[f.Name]
	if label != "" {
		flag := "-L"
		if f.Name == "vfat" {
			flag, label = "-n", strings.ToUpper(label)
		}
		a = append(slices.Clone(a), flag, label)
	}
	return append(slices.Clone(a), dev)
}

// partType is the type of a partition for this filesystem.
func (f Filesystem) partType(table string) string {
	if table == "dos" {
		switch {
		case f.Name == "vfat":
			return "c"
		case f.foreign:
			return "7"
		}
		return "83"
	}
	if f.foreign {
		return "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
	}
	return "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
}

// MayChange checks that a device can be overwritten or divided: neither it
// nor its disk may be in use, and never the disk of the running system.
func (v View) MayChange(n *Node) error {
	var roots []*Node
	v.Walk(func(x *Node, above []*Node) {
		if x == n && len(above) > 0 {
			roots = append(roots, above[0])
		}
	})
	if a, ok := v.Array(n.Path); ok { // it is listed below one of its disks only
		for _, m := range a.Members {
			if d := v.DiskOf(m.Path); d != nil {
				roots = append(roots, d)
			}
		}
	}
	for _, d := range append(roots, n) {
		if p := v.System(d); p != "" {
			return fmt.Errorf("%s holds %s of the running system. DAST never changes such a disk", d.Path, p)
		}
	}
	if err := v.Free(n); err != nil {
		return err
	}
	if d := v.DiskOf(n.Path); n.Type == "part" && d != nil {
		for _, x := range d.Children {
			y := *x
			y.Fstab = nil // a note in a file is no use of the disk
			if why := v.Uses(&y); x != n && len(why) > 0 {
				return fmt.Errorf("the disk %s is in use: %s. DAST changes only disks that are not in use", d.Path, strings.Join(why, "; "))
			}
		}
	}
	return nil
}

// alone asks the kernel whether anything holds the device right now. This is
// the last look before something is written.
var alone = func(f fsx.FS, p string) error {
	if !f.IsHost() {
		return nil // a test
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_EXCL|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s is in use, so nothing was written: %w", p, err)
	}
	return unix.Close(fd)
}

// need checks that a program is there.
func (v View) need(tools ...string) error {
	for _, t := range tools {
		if !v.Has(t) {
			return fmt.Errorf("%s is missing; install the package %s", t, Tools[t])
		}
	}
	return nil
}

// identity is what a person compares with the label on the disk.
func (v View) identity(n *Node) string {
	d := v.DiskOf(n.Path)
	if d == nil {
		d = n
	}
	s := n.Path + ", " + Size(n.Size)
	if d != n {
		s += ", on " + d.Path + ", " + Size(d.Size)
	}
	if d.Model != "" {
		s += ", " + d.Model
	}
	if d.Serial != "" {
		s += ", serial number " + d.Serial
	}
	return s
}

// gone lists for the plan what is lost.
func (v View) gone(nodes ...*Node) (out []operation.Change) {
	for _, n := range nodes {
		l := v.Content(n)
		for _, c := range l {
			out = append(out, operation.Change{Subject: c, Action: "DELETE"})
		}
		if len(l) == 0 {
			out = append(out, operation.Change{Subject: n.Path, Action: "overwrite", Detail: "nothing known is on it"})
		}
	}
	return
}

const lost = "everything listed as DELETE is lost for good. The saved partition table only tells where the partitions were; it does not bring their content back"

// tableDir keeps the partition tables from before a change.
const tableDir = "/var/lib/dast/tables"

// save writes the partition table of a disk to a file, if it has one.
func (s system) save(ctx context.Context, env *operation.Env, d *Node) (dump string, err error) {
	if d.Table == "" {
		return "", nil
	}
	if dump, err = s.out(ctx, "sfdisk", "--dump", d.Path); err != nil {
		return "", err
	}
	if err := s.fs.MkdirAll(tableDir, 0o700); err != nil {
		return "", err
	}
	p := tableDir + "/" + path.Base(d.Path) + "-" + env.Now().UTC().Format("20060102T150405Z") + ".sfdisk"
	return dump, s.fs.WriteAtomic(p, []byte(dump), fsx.Meta{Mode: 0o600})
}

// sfdisk runs a script. The kernel and udev learn about the result. With wipe
// the marks in every partition that the script names are removed. That is
// right only for new partitions: an old table that is written back names the
// partitions with data too.
func (s system) sfdisk(ctx context.Context, wipe bool, script string, args ...string) error {
	when := "never"
	if wipe {
		when = "always"
	}
	_, err := s.run.Run(ctx, execx.Cmd{Name: "sfdisk", Args: append([]string{"--quiet", "--wipe", when, "--wipe-partitions", when}, args...), Stdin: []byte(script), Timeout: 2 * time.Minute})
	return errors.Join(err, s.settle(ctx))
}

// settle waits until the names of new devices exist.
func (s system) settle(ctx context.Context) error {
	return s.do(ctx, "udevadm", "settle", "--timeout=30")
}

// mkfs makes a filesystem and lets udev look at the device again, because
// lsblk reports what udev found. Waiting alone is not enough: the notice about
// the new content can arrive after the wait.
func (s system) mkfs(ctx context.Context, f Filesystem, label, dev string) error {
	if err := s.do(ctx, f.Tool, f.args(label, dev)...); err != nil {
		return err
	}
	return errors.Join(s.do(ctx, "udevadm", "trigger", "--action=change", "--settle", dev), s.settle(ctx))
}

// probe reads directly from a device what is on it.
func (s system) probe(ctx context.Context, p string) (map[string]string, error) {
	out, err := s.out(ctx, "blkid", "--probe", "--output", "export", p)
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m, err
}

// made checks that a device has the filesystem.
func (s system) made(ctx context.Context, p, fstype, label string) error {
	m, err := s.probe(ctx, p)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if m["TYPE"] != fstype {
		return fmt.Errorf("%s has %q instead of %s", p, m["TYPE"], fstype)
	}
	if got := strings.NewReplacer(`\ `, " ").Replace(m["LABEL"]); label != "" && !strings.EqualFold(got, label) {
		return fmt.Errorf("%s has the label %q instead of %q", p, got, label)
	}
	return nil
}

// base holds what all operations here share.
type base struct {
	v    View
	done []string
}

func (b *base) read(ctx context.Context, env *operation.Env, p string) (*Node, error) {
	var err error
	if b.v, err = Read(ctx, env.Run, env.FS); err != nil {
		return nil, err
	}
	if p == "" {
		return nil, nil
	}
	n := b.v.Find(p)
	if n == nil {
		return nil, fmt.Errorf("%s does not exist any more", p)
	}
	return n, nil
}

// Report implements operation.Reporter.
func (b *base) Report(context.Context, *operation.Env) (done, missing []string, err error) {
	return b.done, nil, nil
}

func (*base) Rollback(context.Context, *operation.Env, string) error { return nil }

// Operations on disks.
const (
	FormatID = "storage.format"
	TableID  = "storage.table"
	PartID   = "storage.partition"
)

// --- format

// FormatParams makes a filesystem on a device. With Whole a disk first gets a
// new partition table with one partition.
type FormatParams struct {
	Path  string `json:"path"`
	FS    string `json:"fs"`
	Label string `json:"label,omitempty"`
	Whole bool   `json:"whole,omitempty"`
}

type format struct {
	base
	p  FormatParams
	n  *Node
	fs Filesystem
	at string // where the filesystem is
}

func (*format) ID() string             { return FormatID }
func (*format) Level() operation.Level { return operation.Destructive }

func (o *format) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.n, err = o.read(ctx, env, o.p.Path); err != nil {
		return err
	}
	if o.fs, err = filesystem(o.p.FS); err != nil {
		return err
	}
	if err := errors.Join(o.fs.check(o.p.Label), o.v.need(o.fs.Tool)); err != nil {
		return err
	}
	switch {
	case o.p.Whole && o.n.Type != "disk":
		return fmt.Errorf("%s is not a disk", o.n.Path)
	case !o.p.Whole && o.n.Type != "part" && o.n.Type != "lvm" && !strings.HasPrefix(o.n.Type, "raid"):
		return fmt.Errorf("%s is neither a partition nor a volume", o.n.Path)
	case o.p.Whole:
		err = o.v.need("sfdisk")
	}
	return errors.Join(err, o.v.MayChange(o.n))
}

func (o *format) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: fmt.Sprintf("Make the filesystem %s on %s", o.fs.Name, o.v.identity(o.n)), Phrase: path.Base(o.n.Path),
		Changes: o.v.gone(o.n), NoUndo: "what was on it cannot be brought back", Warnings: []string{lost}, State: operation.Fingerprint(o.v.state(o.n))}
	if o.p.Whole {
		p.Commands = append(p.Commands, "sfdisk "+o.n.Path+" (a new table gpt with one partition)")
		if o.n.Table != "" {
			p.Artifacts = []string{tableDir + " (the old partition table)"}
		}
	}
	p.Commands = append(p.Commands, o.fs.Tool+" "+strings.Join(o.fs.args(o.p.Label, "..."), " "))
	return p, nil
}

func (o *format) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	if err := alone(env.FS, o.n.Path); err != nil {
		return err
	}
	o.at = o.n.Path
	if o.p.Whole {
		if _, err := s.save(ctx, env, o.n); err != nil {
			return err
		}
		if err := s.wipe(ctx, o.n); err != nil {
			return err
		}
		if err := s.sfdisk(ctx, true, "label: gpt\ntype="+o.fs.partType("gpt")+"\n", o.n.Path); err != nil {
			return err
		}
		o.done = append(o.done, "new partition table on "+o.n.Path)
		now, err := Read(ctx, env.Run, env.FS)
		if err != nil {
			return err
		}
		n := now.Find(o.n.Path)
		if n == nil || len(n.Children) != 1 {
			return errors.New("the new partition did not appear")
		}
		o.at = n.Children[0].Path
	} else if err := s.do(ctx, "wipefs", "--all", "--quiet", o.at); err != nil {
		return err
	}
	if err := s.mkfs(ctx, o.fs, o.p.Label, o.at); err != nil {
		return err
	}
	o.done = append(o.done, o.fs.Name+" on "+o.at)
	return s.settle(ctx)
}

// wipe removes the marks of everything on a disk, its partitions first, so
// that nothing old comes back to life in a new partition at the same place.
func (s system) wipe(ctx context.Context, d *Node) error {
	for _, c := range d.Children {
		if err := s.do(ctx, "wipefs", "--all", "--quiet", c.Path); err != nil {
			return err
		}
	}
	return errors.Join(s.do(ctx, "wipefs", "--all", "--quiet", d.Path), s.settle(ctx))
}

func (o *format) Verify(ctx context.Context, env *operation.Env) error {
	return of(env).made(ctx, o.at, o.fs.Name, o.p.Label)
}

// Result tells where the filesystem is, for the next step.
func (o *format) Result() any { return o.at }

// --- table

// TableParams makes a new, empty partition table.
type TableParams struct {
	Disk string `json:"disk"`
	Type string `json:"type"` // gpt or dos
}

type table struct {
	base
	p TableParams
	n *Node
}

func (*table) ID() string             { return TableID }
func (*table) Level() operation.Level { return operation.Destructive }

func (o *table) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.n, err = o.read(ctx, env, o.p.Disk); err != nil {
		return err
	}
	if o.p.Type != "gpt" && o.p.Type != "dos" {
		return errors.New("the partition table must be gpt or dos")
	}
	if o.n.Type != "disk" && !strings.HasPrefix(o.n.Type, "raid") {
		return fmt.Errorf("%s is not a disk", o.n.Path)
	}
	if o.p.Type == "dos" && o.n.Size > 2<<40 {
		return errors.New("a table of the type dos reaches only 2 TiB; use gpt")
	}
	return errors.Join(o.v.need("sfdisk"), o.v.MayChange(o.n))
}

func (o *table) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: fmt.Sprintf("Make a new, empty partition table (%s) on %s", o.p.Type, o.v.identity(o.n)), Phrase: path.Base(o.n.Path),
		Changes: o.v.gone(o.n), NoUndo: "what was on it cannot be brought back", Warnings: []string{lost}, Commands: []string{"sfdisk " + o.n.Path},
		State: operation.Fingerprint(o.v.state(o.n))}
	if o.n.Table != "" {
		p.Artifacts = []string{tableDir + " (the old partition table)"}
	}
	return p, nil
}

func (o *table) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	if err := alone(env.FS, o.n.Path); err != nil {
		return err
	}
	if _, err := s.save(ctx, env, o.n); err != nil {
		return err
	}
	if err := s.wipe(ctx, o.n); err != nil {
		return err
	}
	return s.sfdisk(ctx, true, "label: "+o.p.Type+"\n", o.n.Path)
}

func (o *table) Verify(ctx context.Context, env *operation.Env) error {
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	if n := v.Find(o.n.Path); n == nil || n.Table != o.p.Type || len(n.Children) != 0 {
		return fmt.Errorf("%s does not have the new table", o.n.Path)
	}
	return nil
}

// --- partitions

// Actions of PartParams.
const (
	Add    = "add"
	Delete = "delete"
)

// PartParams adds a partition to free space or deletes one.
type PartParams struct {
	Action string `json:"action"`
	Disk   string `json:"disk,omitempty"` // for Add
	Path   string `json:"path,omitempty"` // for Delete
	Size   string `json:"size,omitempty"` // such as 20G, or all
	// FS, if set, is made on the new partition.
	FS    string `json:"fs,omitempty"`
	Label string `json:"label,omitempty"`
}

type part struct {
	base
	p    PartParams
	disk *Node
	n    *Node // for Delete
	size uint64
	// start is the first sector of the largest free place.
	start uint64
	fs    Filesystem
	dump  string
	at    string
}

func (*part) ID() string { return PartID }
func (o *part) Level() operation.Level {
	if o.p.Action == Add {
		return operation.Reversible
	}
	return operation.Destructive
}

func (o *part) Validate(ctx context.Context, env *operation.Env) (err error) {
	switch o.p.Action {
	case Delete:
		if o.n, err = o.read(ctx, env, o.p.Path); err != nil {
			return err
		}
		if o.n.Type != "part" || o.n.PartN == 0 {
			return fmt.Errorf("%s is not a partition", o.n.Path)
		}
		if o.disk = o.v.DiskOf(o.n.Path); o.disk == nil {
			return fmt.Errorf("the disk of %s was not found", o.n.Path)
		}
		return errors.Join(o.v.need("sfdisk"), o.v.MayChange(o.n))
	case Add:
		if o.disk, err = o.read(ctx, env, o.p.Disk); err != nil {
			return err
		}
		if o.disk.Table == "" {
			return fmt.Errorf("%s has no partition table; make one first", o.disk.Path)
		}
		if o.size, err = ParseSize(o.p.Size); err != nil {
			return err
		}
		if o.p.FS != "" {
			if o.fs, err = filesystem(o.p.FS); err != nil {
				return err
			}
			err = errors.Join(o.fs.check(o.p.Label), o.v.need(o.fs.Tool))
		}
		// Nothing on it is overwritten, but the kernel reads the table of a
		// disk in use only in part, and an error there would be serious.
		d := *o.disk
		if why := o.v.active(&d); why != "" && o.v.System(o.disk) == "" {
			err = errors.Join(err, fmt.Errorf("%s. DAST divides only disks that are not in use", why))
		} else if p := o.v.System(o.disk); p != "" {
			err = errors.Join(err, fmt.Errorf("%s holds %s of the running system. DAST never changes such a disk", o.disk.Path, p))
		}
		if err != nil {
			return err
		}
		if err := o.v.need("sfdisk"); err != nil {
			return err
		}
		free, start, err := of(env).free(ctx, o.disk.Path)
		if err != nil {
			return err
		}
		if want := max(o.size, 1<<20); free < want {
			return fmt.Errorf("the largest free place on %s has %s", o.disk.Path, Size(free))
		}
		o.start = start
		return nil
	}
	return fmt.Errorf("unknown action %q", o.p.Action)
}

// active returns how a disk is in use, apart from entries in /etc/fstab.
func (v View) active(d *Node) string {
	bare := map[*Node][]string{}
	var strip func(n *Node, back bool)
	strip = func(n *Node, back bool) {
		if back {
			n.Fstab = bare[n]
		} else if _, ok := bare[n]; !ok {
			bare[n], n.Fstab = n.Fstab, nil
		}
		for _, c := range n.Children {
			strip(c, back)
		}
	}
	strip(d, false)
	defer strip(d, true)
	return strings.Join(v.Uses(d), "; ")
}

// free returns the size of the largest free place on a disk and where it starts.
func (s system) free(ctx context.Context, disk string) (most, start uint64, err error) {
	out, err := s.out(ctx, "sfdisk", "--list-free", "--bytes", "--quiet", disk)
	if err != nil {
		return 0, 0, err
	}
	for _, l := range strings.Split(out, "\n") {
		var a, b, n, size uint64
		if _, err := fmt.Sscan(l, &a, &b, &n, &size); err == nil && size > most {
			most, start = size, a
		}
	}
	return most, start, nil
}

func (o *part) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Artifacts: []string{tableDir + " (the partition table as it is now)"}, State: operation.Fingerprint(o.v.state(o.disk))}
	if o.p.Action == Delete {
		p.Summary, p.Phrase = "Delete the partition "+o.v.identity(o.n), path.Base(o.n.Path)
		p.Changes = o.v.gone(o.n)
		p.NoUndo, p.Warnings = "what was on it cannot be brought back", []string{lost}
		p.Commands = []string{fmt.Sprintf("sfdisk --delete %s %d", o.disk.Path, o.n.PartN)}
		return p, nil
	}
	size := "all of the largest free place"
	if o.size > 0 {
		size = Size(o.size)
	}
	p.Summary = "Add a partition to " + o.v.identity(o.disk)
	p.Changes = []operation.Change{{Subject: "new partition", Action: "create", Detail: size}}
	p.Commands = []string{"sfdisk --append " + o.disk.Path}
	if o.p.FS != "" {
		p.Changes[0].Detail += ", " + o.p.FS
		p.Commands = append(p.Commands, o.fs.Tool+" "+strings.Join(o.fs.args(o.p.Label, "..."), " "))
	}
	p.Undo = "the partition table returns as it is now"
	return p, nil
}

func (o *part) Apply(ctx context.Context, env *operation.Env) (err error) {
	s := of(env)
	if err := alone(env.FS, o.disk.Path); err != nil {
		return err
	}
	if o.dump, err = s.save(ctx, env, o.disk); err != nil {
		return err
	}
	if o.p.Action == Delete {
		if err := s.do(ctx, "wipefs", "--all", "--quiet", o.n.Path); err != nil {
			return err
		}
		return s.sfdisk(ctx, false, "", "--delete", o.disk.Path, fmt.Sprint(o.n.PartN))
	}
	fs := o.fs
	if fs.Name == "" {
		fs = Filesystems[0]
	}
	line := "type=" + fs.partType(o.disk.Table)
	if o.size > 0 {
		line = fmt.Sprintf("size=%dMiB, ", o.size>>20) + line
	} else {
		// By itself sfdisk takes the first free place on tables of the type dos.
		line = fmt.Sprintf("start=%d, ", o.start) + line
	}
	if err := s.sfdisk(ctx, true, line+"\n", "--append", o.disk.Path); err != nil {
		return err
	}
	now, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	if o.at = added(o.v, now, o.disk.Path); o.at == "" {
		return errors.New("the new partition did not appear")
	}
	if o.p.FS != "" {
		if err := s.mkfs(ctx, o.fs, o.p.Label, o.at); err != nil {
			return err
		}
	}
	return s.settle(ctx)
}

// added returns the partition of a disk that was not there before.
func added(old, now View, disk string) string {
	a, b := old.Find(disk), now.Find(disk)
	if a == nil || b == nil {
		return ""
	}
	for _, c := range b.Children {
		if !slices.ContainsFunc(a.Children, func(x *Node) bool { return x.Path == c.Path }) {
			return c.Path
		}
	}
	return ""
}

func (o *part) Verify(ctx context.Context, env *operation.Env) error {
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	if o.p.Action == Delete {
		if n := v.Find(o.disk.Path); n == nil || len(n.Children) != len(o.disk.Children)-1 {
			return fmt.Errorf("%s is still there", o.n.Path)
		}
		return nil
	}
	n := v.Find(o.at)
	if n == nil {
		return errors.New("the new partition is not there")
	}
	// Partitions begin and end at whole MiB.
	if o.size > 0 && (n.Size > o.size+1<<20 || n.Size+1<<20 < o.size) {
		return fmt.Errorf("the new partition has %s instead of %s", Size(n.Size), Size(o.size))
	}
	if o.p.FS != "" {
		return of(env).made(ctx, o.at, o.p.FS, o.p.Label)
	}
	return nil
}

// Result tells where the new partition is.
func (o *part) Result() any { return o.at }

func (o *part) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	if o.dump == "" {
		return nil // nothing was written
	}
	return of(env).sfdisk(ctx, false, o.dump, o.disk.Path)
}

// VerifyUndo implements operation.UndoVerifier.
func (o *part) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if o.dump == "" {
		return nil
	}
	now, err := of(env).out(ctx, "sfdisk", "--dump", o.disk.Path)
	if err == nil && now != o.dump {
		err = errors.New("the partition table differs from before")
	}
	return err
}

// notExist hides the error for a file that is not there.
func notExist(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

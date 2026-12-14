package virt

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
)

// Snapshot is a state of a machine that it can return to.
type Snapshot struct {
	Name    string `json:"name"`
	Note    string `json:"note,omitempty"`
	Created int64  `json:"created"`
	State   string `json:"state"` // of the machine at that time
	Parent  string `json:"parent,omitempty"`
	Current bool   `json:"current,omitempty"`
	// Memory is set if the memory of the machine is in it as well.
	Memory bool `json:"memory,omitempty"`
	// Outside is set if it is kept in other files. Only other programs make
	// such snapshots, and DAST does not touch them.
	Outside bool `json:"outside,omitempty"`

	files []string // other files that it needs
	def   *node    // the machine at that time
}

func snapshot(n *node) Snapshot {
	s := Snapshot{Name: n.value("name"), Note: clean(n.value("description")), Created: number(n.value("creationTime")), State: clean(n.value("state")),
		Parent: n.value("parent/name"), Memory: n.at("memory").get("snapshot") != "no" && n.at("memory") != nil, def: n.at("domain")}
	if n.at("memory").get("snapshot") == "external" {
		s.Outside = true
		s.files = append(s.files, n.at("memory").get("file"))
	}
	for _, d := range n.all("disks/disk") {
		if d.get("snapshot") == "external" {
			s.Outside = true
			s.files = addOnce(s.files, d.at("source").get("file")+d.at("source").get("dev"))
		}
	}
	// The disks that the machine had then are still needed.
	if s.def != nil {
		for _, d := range config(s.def).Disks {
			if d.Writable() && path.IsAbs(d.Path) {
				s.files = addOnce(s.files, d.Path)
			}
		}
	}
	return s
}

// snapshots lists the snapshots of a machine, the oldest first.
func (c client) snapshots(ctx context.Context, uuid string) (out []Snapshot, err error) {
	l, err := c.out(ctx, "snapshot-list", "--domain", uuid, "--name")
	if err != nil {
		return nil, err
	}
	names := lines(l)
	if len(names) == 0 {
		return nil, nil
	}
	now, _ := c.out(ctx, "snapshot-current", "--domain", uuid, "--name") // an error means there is none
	for _, name := range names {
		n, err := c.xml(ctx, "snapshot-dumpxml", "--domain", uuid, "--snapshotname", name)
		if err != nil {
			return nil, err
		}
		s := snapshot(n)
		s.Current = s.Name == strings.TrimSpace(now)
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Snapshot) int {
		return cmp.Or(cmp.Compare(a.Created, b.Created), strings.Compare(a.Name, b.Name))
	})
	return out, nil
}

// snapshotUsers lists the machines with a snapshot whose definition fits, and
// those that cannot tell.
func snapshotUsers(ctx context.Context, c client, l []Machine, f func(Config) bool) (out, unknown []string) {
	for _, m := range l {
		if m.Snapshots == 0 {
			continue
		}
		s, err := c.snapshots(ctx, m.UUID)
		if err != nil {
			unknown = append(unknown, m.Name)
		} else if slices.ContainsFunc(s, func(s Snapshot) bool { return s.def != nil && f(config(s.def)) }) {
			out = append(out, m.Name)
		}
	}
	return
}

// --- changes

// Revert returns a machine to a snapshot.
const Revert = "revert"

// SnapshotParams describes a change of a snapshot.
type SnapshotParams struct {
	UUID   string `json:"uuid"`
	Action string `json:"action"` // create, revert or remove
	Name   string `json:"name"`
	Note   string `json:"note,omitempty"`
}

var snapshotRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,49}$`)

// ValidSnapshot checks the name of a new snapshot.
func ValidSnapshot(s string) error {
	if !snapshotRE.MatchString(s) {
		return errors.New("use 1 to 50 letters, digits or . _ -, starting with a letter or digit")
	}
	return nil
}

// insides tells whether the state of a machine can be kept inside its disks.
func insides(m Machine) error {
	x := m.Current()
	n := 0
	for _, d := range x.Disks {
		if !d.Writable() {
			continue
		}
		if n++; d.Format != "qcow2" {
			return fmt.Errorf("the disk %s has the format %s. Only disks of the format qcow2 can keep snapshots", d.Target, orElse(d.Format, "unknown"))
		}
	}
	if n == 0 {
		return errors.New("the machine has no disk that could keep a snapshot")
	}
	if len(x.Passed) > 0 && m.Active() {
		return errors.New("the machine uses devices or directories of this computer, whose state cannot be kept. Shut it down first")
	}
	if m.Active() && x.NVRAM != "" && x.NVFormat != "qcow2" {
		return errors.New("the settings of its UEFI firmware are in a file of the old format (raw), which cannot keep snapshots while the machine runs. Shut it down first")
	}
	return nil
}

func changeSnapshot(ctx context.Context, env *operation.Env, t *task, p SnapshotParams) error {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	if m.Saved {
		return errors.New("the memory of the machine is saved. Start it, or delete the saved memory")
	}
	if m.State != Running && m.State != Off && m.State != Paused && m.State != Crashed {
		return fmt.Errorf("the machine is %s", m.State)
	}
	l, err := c.snapshots(ctx, m.UUID)
	if err != nil {
		return err
	}
	t.before(c, m)
	i := slices.IndexFunc(l, func(s Snapshot) bool { return s.Name == p.Name })
	has := func(ctx context.Context) (bool, error) {
		s, err := c.out(ctx, "snapshot-list", "--domain", m.UUID, "--name")
		return slices.Contains(lines(s), p.Name), err
	}
	long := func(args ...string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := c.run(ctx, call{args: args, limit: 30 * time.Minute, whole: true})
			return err
		}
	}
	remove := long("snapshot-delete", "--domain", m.UUID, "--snapshotname", p.Name)
	subject := "snapshot " + p.Name
	if p.Action == Create {
		if err := ValidSnapshot(p.Name); err != nil {
			return err
		}
		if i >= 0 {
			return fmt.Errorf("there is already a snapshot %s", p.Name)
		}
		if !m.Persistent {
			return errTransient
		}
		if slices.ContainsFunc(l, func(s Snapshot) bool { return s.Outside }) {
			return errors.New("the machine has snapshots of another program, kept in other files. Libvirt cannot reliably mix both kinds")
		}
		if err := insides(m); err != nil {
			return err
		}
		if strings.ContainsAny(p.Note, "\x00\n") || len(p.Note) > 500 {
			return errors.New("the note must be one line of at most 500 characters")
		}
		t.plan.Summary = fmt.Sprintf("Keep the state of %s as the snapshot %s", m.Name, p.Name)
		if m.Active() {
			t.change(subject, "create", "its disks and its memory. The machine stands still meanwhile")
			if err := c.roomInside(ctx, t, m); err != nil {
				return err
			}
		} else {
			t.change(subject, "create", "its disks")
		}
		if m.Next.NVRAM != "" && !m.Active() && m.Next.NVFormat != "qcow2" {
			t.warn("the settings of its UEFI firmware are not part of it, because their file has the old format (raw)")
		}
		if m.Next.TPM != "" {
			t.warn("what is in its TPM is not part of it. If the system stores keys there later, they are still there after a return")
		}
		t.warn("a snapshot is not a backup: it is in the same file as the disk and is lost with it")
		t.plan.Undo = "the snapshot is deleted again"
		x := elem("domainsnapshot").with(elem("name").put(p.Name))
		if p.Note != "" {
			x.with(elem("description").put(p.Note))
		}
		t.step("make the snapshot", func(ctx context.Context) error {
			_, err := c.run(ctx, call{args: []string{"snapshot-create", "--domain", m.UUID, "--xmlfile", input}, stdin: x.String(), limit: 30 * time.Minute, whole: true})
			return err
		}, func(ctx context.Context) error {
			if ok, err := has(ctx); err != nil || !ok {
				return err
			}
			return remove(ctx)
		})
		t.verify = func(ctx context.Context) error {
			l, err := c.snapshots(ctx, m.UUID)
			if err != nil {
				return err
			}
			i := slices.IndexFunc(l, func(s Snapshot) bool { return s.Name == p.Name })
			if i < 0 || l[i].Outside || l[i].Memory != m.Active() {
				return errors.New("the snapshot is not there as planned")
			}
			return c.until(ctx, m.UUID, patience, func(s string) bool { return s == m.State })
		}
		return nil
	}
	if i < 0 {
		return errors.New("this snapshot does not exist any more")
	}
	s := l[i]
	if s.Outside {
		return errors.New("another program made this snapshot, with the state in other files. DAST does not change such snapshots. Use the program that made it")
	}
	t.state(s.Name, fmt.Sprint(s.Created), s.def.canon())
	switch p.Action {
	case Revert:
		t.plan.Summary = fmt.Sprintf("Return %s to the snapshot %s", m.Name, s.Name)
		t.change("machine "+m.Name, "return", "to %s", time.Unix(s.Created, 0).Format("2006-01-02 15:04"))
		if m.Active() && !s.Memory {
			t.change("machine "+m.Name, "switch off", "the snapshot holds only the disks")
		} else if s.Memory {
			t.change("machine "+m.Name, "go on", "with the programs that ran at that time")
		}
		old := config(s.def)
		changed := Machine{Now: &old, Next: m.Next}
		if d := differs(changed); len(d) > 0 {
			t.warn("the settings of that time return as well: %s", strings.Join(d, ", "))
		}
		t.warn("its clock can be wrong afterwards until its system sets it again")
		if m.Next.TPM != "" {
			t.warn("what is in its TPM does not return. If the system changed its keys since then, a disk encrypted with the TPM may need its recovery key")
		}
		t.back(m, "change")
		t.destroys(m.Name, "everything that the machine stored after that moment is lost, unless another snapshot holds it")
		t.step("return to the snapshot", long("snapshot-revert", "--domain", m.UUID, "--snapshotname", s.Name), nil)
		want := Off
		if s.Memory {
			want = map[bool]string{true: Paused, false: Running}[s.State == "paused"]
		}
		t.expect(c, m.UUID, func(x Machine) error {
			if x.State != want {
				return fmt.Errorf("the machine is %s, not %s", x.State, want)
			}
			return nil
		})
	case Remove:
		t.plan.Summary = fmt.Sprintf("Delete the snapshot %s of %s", s.Name, m.Name)
		t.change(subject, "delete", "the present state of the machine stays")
		for _, x := range l {
			if x.Parent == s.Name {
				t.change("snapshot "+x.Name, "stays", "")
			}
		}
		t.destroys(s.Name, "the machine can no longer return to that moment")
		t.step("delete the snapshot", remove, nil)
		t.verify = func(ctx context.Context) error {
			if ok, err := has(ctx); err != nil || ok {
				return errors.Join(err, errors.New("the snapshot is still there"))
			}
			return nil
		}
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	return nil
}

// roomInside checks that the memory of a running machine fits next to the
// first disk, which is where it goes.
func (c client) roomInside(ctx context.Context, t *task, m Machine) error {
	for _, d := range m.Current().Disks {
		if !d.Writable() || d.Type != "file" {
			continue
		}
		free, err := c.space(path.Dir(d.Path))
		if err != nil {
			return err
		}
		return Pool{Name: path.Dir(d.Path), Available: free}.room(t, "the memory of the machine", m.Current().Memory, 0)
	}
	return nil
}

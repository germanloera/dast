package virt

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// IDParams names a machine. Names could mean another one by now, so only the
// UUID counts.
type IDParams struct {
	UUID string `json:"uuid"`
}

// find connects and reads one machine completely.
func find(ctx context.Context, env *operation.Env, uuid string) (c client, m Machine, err error) {
	if !uuidRE.MatchString(uuid) {
		return c, m, errors.New("the ID of the machine is not complete")
	}
	if c, err = connect(ctx, env); err != nil {
		return c, m, err
	}
	m, ok, err := c.again(ctx, uuid)
	if err == nil && !ok {
		err = errors.New("this machine does not exist any more")
	}
	return c, m, err
}

// again reads a machine that may be gone.
func (c client) again(ctx context.Context, uuid string) (Machine, bool, error) {
	l, err := c.machines(ctx)
	if err != nil {
		return Machine{}, false, err
	}
	m, ok := View{Machines: l}.Find(uuid)
	return m, ok, nil
}

// file is where libvirt keeps the definition.
func (m Machine) file() string { return path.Join(machineDir, m.def.value("name")+".xml") }

// secret tells whether the definition holds a password.
func (m Machine) secret() bool {
	return slices.ContainsFunc(m.def.all("devices/graphics"), func(n *node) bool { return n.get("passwd") != "" })
}

// back adds the file of the definition to a plan. One with a password gets no
// backup; libvirt itself then gets the old definition again.
func (t *task) back(m Machine, action string) {
	t.plan.Files = append(t.plan.Files, operation.FileChange{Path: m.file(), Action: action, Secret: m.secret()})
}

// before makes the undo check that the machine is as it was.
func (t *task) before(c client, m Machine) {
	t.state(stateOf(m))
	t.same = func(ctx context.Context) error {
		x, ok, err := c.again(ctx, m.UUID)
		if err == nil && !ok {
			err = errors.New("the machine is gone")
		}
		if err == nil && stateOf(x) != stateOf(m) {
			err = errors.New("the machine is not as it was before")
		}
		return err
	}
}

// expect makes verify look at the machine once more.
func (t *task) expect(c client, uuid string, f func(Machine) error) {
	t.verify = func(ctx context.Context) error {
		x, ok, err := c.again(ctx, uuid)
		if err == nil && !ok {
			err = errors.New("the machine is gone")
		}
		if err != nil {
			return err
		}
		return f(x)
	}
}

// until waits for a state of a machine.
func (c client) until(ctx context.Context, uuid string, limit time.Duration, f func(string) bool) error {
	for end := c.env.Now().Add(limit); ; time.Sleep(pause) {
		m, err := c.machine(ctx, uuid)
		if err == nil && f(m.State) {
			return nil
		}
		if c.env.Now().After(end) {
			return errors.Join(err, fmt.Errorf("after %s the machine is still %s", limit.Round(time.Second), orElse(m.State, "silent")))
		}
	}
}

// Actions for a machine. Start, Auto and Manual are shared with networks.
const (
	Shutdown = "shutdown"
	PowerOff = "off"
	Restart  = "restart"
	Pause    = "pause"
	Resume   = "resume"
	Forget   = "forget" // the saved memory
)

// ActionParams says what to do with a machine.
type ActionParams struct {
	UUID   string `json:"uuid"`
	Action string `json:"action"`
}

func act(ctx context.Context, env *operation.Env, t *task, p ActionParams) error {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	if m.Damaged != "" {
		return errors.New(m.Damaged)
	}
	t.before(c, m)
	subject := "machine " + m.Name
	state := func(want string) func(Machine) error {
		return func(x Machine) error {
			if x.State != want {
				return fmt.Errorf("the machine is %s", x.State)
			}
			return nil
		}
	}
	do := func(a ...string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := c.run(ctx, call{args: append(a, "--domain", m.UUID), limit: 3 * time.Minute})
			return err
		}
	}
	on, off := m.Active(), !m.Active()
	switch p.Action {
	case Start:
		switch {
		case m.State == Running:
			t.plan.Nothing = true
			return nil
		case on:
			return fmt.Errorf("the machine is %s, not switched off", m.State)
		}
		t.plan.Summary = "Start the machine " + m.Name
		if m.Saved {
			t.change(subject, "go on", "where it was when its memory was saved")
		} else {
			t.change(subject, "start", "%s, %s of memory", plural(m.Next.CPUs, "processor", "processors"), ui.Bytes(uint64(m.Next.Memory)))
		}
		if err := c.startable(ctx, env, t, m); err != nil {
			return err
		}
		t.plan.Undo = "the machine is switched off again"
		if m.Saved {
			t.plan.Undo, t.plan.NoUndo = "", "with the start the saved memory is used up"
		}
		t.step("start the machine", c.start(m.UUID), func(ctx context.Context) error {
			if x, ok, err := c.again(ctx, m.UUID); err != nil || !ok || !x.Active() {
				return err
			}
			return do("destroy")(ctx)
		})
		t.expect(c, m.UUID, state(Running))
		runs := t.verify
		t.verify = func(ctx context.Context) error {
			if err := runs(ctx); err != nil {
				return err
			}
			return c.steady(ctx, m.UUID)
		}
	case Shutdown:
		if t.plan.Nothing = off; off {
			return nil
		}
		if m.State != Running && m.State != Ending {
			return fmt.Errorf("the machine is %s, so it cannot react. Resume it first", m.State)
		}
		t.plan.Summary = "Shut down the machine " + m.Name
		t.change(subject, "shut down", "its system is asked to end, as with the power button. It has 2 minutes")
		t.warn("a system that is not ready or asks somebody does not react. DAST then says so and leaves it running")
		t.plan.NoUndo = "programs in the machine end"
		t.leaves(m)
		t.step("ask the system to end", do("shutdown"), nil)
		t.verify = func(ctx context.Context) error {
			return c.until(ctx, m.UUID, shutdownTime, func(s string) bool { return s == Off })
		}
	case PowerOff:
		if t.plan.Nothing = off; off {
			return nil
		}
		t.plan.Summary = "Switch off the machine " + m.Name + " at once"
		t.change(subject, "switch off", "like pulling the plug: its system is not asked")
		t.leaves(m)
		t.destroys(m.Name, "what its programs have not stored yet is lost, and files in it can be damaged")
		t.step("switch off the machine", do("destroy"), nil)
		t.verify = func(ctx context.Context) error {
			x, ok, err := c.again(ctx, m.UUID)
			if err == nil && ok && x.Active() {
				err = fmt.Errorf("the machine is %s", x.State)
			}
			return err
		}
	case Restart:
		if m.State != Running {
			return fmt.Errorf("the machine is %s, so it cannot restart", m.State)
		}
		t.plan.Summary = "Restart the system in the machine " + m.Name
		t.change(subject, "restart", "its system is asked to start again")
		if l := differs(m); len(l) > 0 {
			t.warn("changes that wait for the next start stay waiting: %s. They need the machine switched off and started again", strings.Join(l, ", "))
		}
		t.warn("DAST cannot see whether the system follows; look at its console or screen")
		t.plan.NoUndo = "programs in the machine end"
		t.step("ask the system to restart", do("reboot"), nil)
		t.expect(c, m.UUID, state(Running))
	case Pause, Resume:
		from, to, back := Running, Paused, "resume"
		if p.Action == Resume {
			from, to, back = Paused, Running, "suspend"
		}
		if t.plan.Nothing = m.State == to; t.plan.Nothing {
			return nil
		}
		if m.State != from {
			return fmt.Errorf("the machine is %s", m.State)
		}
		if p.Action == Pause {
			t.plan.Summary = "Pause the machine " + m.Name
			t.change(subject, "pause", "its programs stand still, its memory stays in use")
			t.warn("connections to it can break, and its clock stops")
		} else {
			t.plan.Summary = "Resume the machine " + m.Name
			t.change(subject, "go on", "")
		}
		t.plan.Undo = "the machine returns to its old state"
		t.step(p.Action+" the machine", do(map[bool]string{true: "suspend", false: "resume"}[p.Action == Pause]), func(ctx context.Context) error {
			if x, ok, err := c.again(ctx, m.UUID); err != nil || !ok || x.State != to {
				return err
			}
			return do(back)(ctx)
		})
		t.expect(c, m.UUID, state(to))
	case Auto, Manual:
		b := p.Action == Auto
		if t.plan.Nothing = m.Autostart == b; t.plan.Nothing {
			return nil
		}
		if !m.Persistent {
			return errTransient
		}
		t.plan.Summary = map[bool]string{true: "Start the machine " + m.Name + " with the computer", false: "Do not start the machine " + m.Name + " with the computer"}[b]
		t.change(subject, map[bool]string{true: "starts with the computer", false: "only by hand"}[b], "")
		t.plan.Undo = "the old setting returns"
		set := func(b bool) func(context.Context) error {
			if b {
				return do("autostart")
			}
			return do("autostart", "--disable")
		}
		t.step("set the start", set(b), set(!b))
		t.expect(c, m.UUID, func(x Machine) error {
			if x.Autostart != b {
				return errors.New("libvirt did not take over the setting")
			}
			return nil
		})
	case Forget:
		if t.plan.Nothing = !m.Saved; !m.Saved {
			return nil
		}
		t.plan.Summary = "Delete the saved memory of " + m.Name
		t.change(subject, "delete the saved memory", "its next start is like after a power failure")
		t.destroys(m.Name, "what its programs had not stored yet is lost")
		t.step("delete the saved memory", do("managedsave-remove"), nil)
		t.expect(c, m.UUID, func(x Machine) error {
			if x.Saved {
				return errors.New("the saved memory is still there")
			}
			return nil
		})
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	return nil
}

// shutdownTime is what a system gets to end.
var shutdownTime = 2 * time.Minute

var errTransient = errors.New("this machine exists only while it runs. Another program made it, and DAST does not change it")

// leaves warns about machines that do not outlive their end.
func (t *task) leaves(m Machine) {
	if !m.Persistent {
		t.warn("this machine exists only while it runs. Its settings are gone afterwards; its disks stay")
	}
}

func (c client) start(uuid string) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := c.run(ctx, call{args: []string{"start", "--domain", uuid}, limit: 5 * time.Minute, whole: true})
		return err
	}
}

// startable finds reasons why a machine would not start, before it is tried.
func (c client) startable(ctx context.Context, env *operation.Env, t *task, m Machine) error {
	h := lookHost(ctx, env)
	x := m.Next
	if x.Type == "kvm" && !h.KVM {
		return errors.New(h.Trouble())
	}
	taken, err := c.promised(ctx, m.UUID)
	if err != nil {
		return err
	}
	if err := enough(h, t, x.Memory, taken, x.Huge); err != nil {
		return err
	}
	for _, d := range x.Disks {
		if d.Missing {
			return fmt.Errorf("the file of the disk %s is missing: %s", d.Target, d.Path)
		}
		if d.Type == "file" && d.Path != "" {
			if err := reachable(ctx, env, d.Path); err != nil {
				return err
			}
		}
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return err
	}
	for _, n := range x.NICs {
		switch n.Type {
		case "network":
			i := slices.IndexFunc(nets, func(y Network) bool { return y.Name == n.Source })
			if i < 0 {
				return fmt.Errorf("the network %s does not exist. Give the machine another one", n.Source)
			}
			if !nets[i].Active {
				return fmt.Errorf("the network %s is switched off. Start it first", n.Source)
			}
		case "bridge":
			if !env.FS.Exists("/sys/class/net/" + n.Source) {
				return fmt.Errorf("the bridge %s does not exist", n.Source)
			}
		}
	}
	// A disk that another running machine writes to would be destroyed.
	u, err := c.uses(ctx)
	if err != nil {
		t.warn("DAST cannot check all disks for other users: %v", err)
	}
	ms, err := c.machines(ctx)
	if err != nil {
		return err
	}
	for _, d := range x.Disks {
		if !d.Writable() || d.Shared || d.Path == "" {
			continue
		}
		id, _ := identity(env.FS, d.Path)
		for _, y := range u.list {
			if y.uuid == m.UUID || !y.writes || y.path != path.Clean(d.Path) && (id == "" || y.id != id) {
				continue
			}
			if o, ok := (View{Machines: ms}).Find(y.uuid); !ok || o.Active() {
				return fmt.Errorf("the disk %s belongs to %s as well, which may be running. Two machines that write to one disk destroy it", d.Path, y.who)
			}
			t.warn("the disk %s belongs to %s as well. Never start both", d.Path, y.who)
		}
	}
	return nil
}

// promised is the memory of the machines that run, except one.
func (c client) promised(ctx context.Context, uuid string) (n int64, err error) {
	l, err := c.machines(ctx)
	for _, m := range l {
		if m.UUID != uuid && m.Now != nil {
			n += m.Now.Memory
		}
	}
	return n, err
}

// enough compares the memory of a machine with what is there. What is free at
// the moment is not looked at: it moves while somebody reads the plan.
func enough(h Host, t *task, memory, taken int64, huge bool) error {
	if huge {
		free := int64(0)
		for _, p := range h.Hugepages {
			free = max(free, p.Size*p.Free)
		}
		if memory > free {
			return fmt.Errorf("the machine wants %s in large pages, but only %s of them are free. They are set aside with the kernel setting vm.nr_hugepages", ui.Bytes(uint64(memory)), ui.Bytes(uint64(free)))
		}
		return nil
	}
	switch {
	case h.Memory > 0 && memory > h.Memory:
		return fmt.Errorf("the machine wants %s of memory, but this computer has only %s", ui.Bytes(uint64(memory)), ui.Bytes(uint64(h.Memory)))
	case h.Memory > 0 && memory+taken > h.Memory/10*9:
		t.warn("the machine wants %s of memory, and the machines that run have %s. This computer has only %s, so it can become very slow, or end programs", ui.Bytes(uint64(memory)), ui.Bytes(uint64(taken)), ui.Bytes(uint64(h.Memory)))
	}
	return nil
}

// differs names what is different now from the next start.
func differs(m Machine) (out []string) {
	if m.Now == nil {
		return nil
	}
	a, b := *m.Now, m.Next
	say := func(diff bool, what string) {
		if diff {
			out = append(out, what)
		}
	}
	say(a.CPUs != b.CPUs || a.MaxCPUs != b.MaxCPUs || a.Sockets != b.Sockets || a.Cores != b.Cores || a.Threads != b.Threads || !slices.Equal(a.Pins, b.Pins), "processors")
	say(a.Memory != b.Memory || a.Max != b.Max || a.Balloon != b.Balloon || a.Huge != b.Huge, "memory")
	disk := func(d Disk) string { return encode([]any{d.Target, d.Bus, d.Path, d.Pool, d.Volume}) }
	say(!sameSet(a.Disks, b.Disks, disk), "disks")
	say(!sameSet(a.NICs, b.NICs, func(n NIC) string { return encode([]any{n.MAC, n.Type, n.Source, n.VLAN, n.Model}) }), "network cards")
	say(a.Firmware != b.Firmware || a.TPM != b.TPM, "firmware")
	say(!slices.Equal(a.Boot, b.Boot) || !sameSet(a.Disks, b.Disks, func(d Disk) string { return encode([]any{d.Target, d.Boot}) }) && sameSet(a.Disks, b.Disks, disk), "start order")
	say(!sameSet(a.Displays, b.Displays, func(d Display) string { return encode([]any{d.Type, d.Listen, d.Password}) }), "screen")
	return out
}

// Waiting names what will change at the next start.
func (m Machine) Waiting() []string { return differs(m) }

func sameSet[T any](a, b []T, key func(T) string) bool {
	var x, y []string
	for _, v := range a {
		x = append(x, key(v))
	}
	for _, v := range b {
		y = append(y, key(v))
	}
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// --- details

// Details are what takes time to find out about one machine.
type Details struct {
	Machine   Machine    `json:"machine"`
	CPU       float64    `json:"cpu"` // percent of one processor
	Snapshots []Snapshot `json:"snapshots,omitempty"`
	// Chain lists for each disk the files it is based on.
	Chain map[string][]string `json:"chain,omitempty"`
	Notes []string            `json:"notes,omitempty"`
}

func details(ctx context.Context, env *operation.Env, p IDParams) (any, error) {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return nil, err
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range []*Config{&m.Next, m.Now} {
		if x == nil {
			continue
		}
		for j := range x.NICs {
			x.NICs[j].Addresses = leases(nets, x.NICs[j])
		}
	}
	d := Details{Machine: m, Chain: map[string][]string{}}
	if m.Use != nil {
		time.Sleep(pause)
		if now, err := c.machine(ctx, m.UUID); err == nil && now.Use != nil {
			d.CPU = float64(now.Use.CPU-m.Use.CPU) / float64(pause.Nanoseconds()) * 100
		}
	}
	for _, l := range [][]Disk{d.Machine.Next.Disks, d.Machine.Current().Disks} {
		for i := range l {
			if l[i].Path == "" || !path.IsAbs(l[i].Path) {
				continue
			}
			ch, err := c.chain(ctx, l[i].Path, l[i].Format)
			if err != nil {
				d.Notes = append(d.Notes, err.Error())
				continue
			}
			l[i].Size = ch[0].Size
			d.Chain[l[i].Target] = nil
			for _, b := range ch[1:] {
				d.Chain[l[i].Target] = append(d.Chain[l[i].Target], b.File)
			}
		}
	}
	if d.Snapshots, err = c.snapshots(ctx, m.UUID); err != nil {
		d.Notes = append(d.Notes, "snapshots: "+err.Error())
	}
	return d, nil
}

// --- rename

// RenameParams gives a machine another name.
type RenameParams struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

func rename(ctx context.Context, env *operation.Env, t *task, p RenameParams) error {
	if err := ValidName(p.Name); err != nil {
		return err
	}
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	old := m.def.value("name")
	switch {
	case old == p.Name:
		t.plan.Nothing = true
		return nil
	case m.Active():
		return errors.New("only a machine that is switched off can get another name")
	case m.Saved:
		return errors.New("the memory of the machine is saved under its old name. Start it and shut it down first")
	case m.Snapshots > 0:
		return errors.New("libvirt cannot rename a machine with snapshots. Delete them first")
	}
	if err := c.unused(ctx, p.Name); err != nil {
		return err
	}
	t.before(c, m)
	t.plan.Summary = fmt.Sprintf("Rename the machine %s to %s", m.Name, p.Name)
	t.change("machine "+m.Name, "new name", "%s", p.Name)
	t.warn("its disks and the name that its own system uses stay as they are")
	t.plan.Undo = "the old name returns"
	set := func(name string) func(context.Context) error {
		return func(ctx context.Context) error {
			return c.do(ctx, "domrename", "--domain", m.UUID, "--new-name", name)
		}
	}
	t.step("rename the machine", set(p.Name), func(ctx context.Context) error {
		if x, ok, err := c.again(ctx, m.UUID); err != nil || !ok || x.def.value("name") == old {
			return err
		}
		return set(old)(ctx)
	})
	t.expect(c, m.UUID, func(x Machine) error {
		if x.Name != p.Name || x.Autostart != m.Autostart {
			return errors.New("libvirt did not take over the name")
		}
		return nil
	})
	return nil
}

// unused tells whether a name for a machine is free.
func (c client) unused(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return fmt.Errorf("name: %w", err)
	}
	l, err := c.machines(ctx)
	if err != nil {
		return err
	}
	for _, m := range l {
		if strings.EqualFold(m.def.value("name"), name) {
			return fmt.Errorf("there is already a machine %s", m.Name)
		}
	}
	return nil
}

// --- delete

// DeleteParams removes a machine. Disks stay unless they are named.
type DeleteParams struct {
	UUID  string   `json:"uuid"`
	Disks []string `json:"disks,omitempty"` // paths
}

// remains names what else is lost with a machine.
func (c client) remains(ctx context.Context, m Machine) (out []string, err error) {
	if m.Saved {
		out = append(out, "its saved memory")
	}
	if p := m.Next.NVRAM; p != "" && c.env.FS.Exists(p) {
		out = append(out, "the settings of its UEFI firmware ("+p+")")
	}
	if c.env.FS.Exists(path.Join(tpmDir, m.UUID)) {
		out = append(out, "everything in its TPM. Disks whose encryption uses the TPM can then only be opened with their recovery key")
	}
	s, err := c.out(ctx, "checkpoint-list", "--domain", m.UUID, "--name")
	switch {
	case err != nil && strings.Contains(err.Error(), "unknown command"): // libvirt before 5.6
	case err != nil:
		return nil, fmt.Errorf("DAST cannot tell whether backup programs have checkpoints in the machine: %w", err)
	case len(lines(s)) > 0:
		out = append(out, plural(len(lines(s)), "checkpoint", "checkpoints")+" of backup programs")
	}
	return out, nil
}

func destroy(ctx context.Context, env *operation.Env, t *task, p DeleteParams) error {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	switch {
	case m.Active():
		return fmt.Errorf("the machine is %s. Switch it off first", m.State)
	case !m.Persistent:
		return errTransient
	}
	t.before(c, m)
	subject := "machine " + m.Name
	t.plan.Summary = "Delete the machine " + m.Name
	t.change(subject, "delete", "its settings")
	lost, err := c.remains(ctx, m)
	if err != nil {
		return err
	}
	for _, s := range lost {
		t.change(subject, "delete", "%s", s)
	}
	snaps, err := c.snapshots(ctx, m.UUID)
	if err != nil {
		return fmt.Errorf("DAST cannot tell which snapshots would be lost: %w", err)
	}
	outside := ""
	for _, s := range snaps {
		t.change("snapshot "+s.Name, "delete", "")
		if s.Outside {
			outside = s.Name
		}
	}
	if len(snaps) > 0 && len(p.Disks) == 0 {
		t.warn("the contents of the snapshots stay inside the disks and take up room there, but libvirt forgets them")
	}
	var files []string
	for _, d := range m.Next.Disks {
		if d.Seed {
			// The rest of the machine can go without it.
			if err := c.free(ctx, d.Path, m); err != nil {
				t.change(d.Path, "stays", "the data for its first start, with the password in scrambled form if there was one: %v", err)
				continue
			}
			files = append(files, d.Path)
			t.change(d.Path, "delete", "the data for its first start, with the password in scrambled form if there was one")
		}
	}
	for _, d := range p.Disks {
		i := slices.IndexFunc(m.Next.Disks, func(x Disk) bool { return x.Path == d && x.Writable() })
		if i < 0 {
			return fmt.Errorf("%s is not a disk of this machine", clean(d))
		}
		if outside != "" {
			return fmt.Errorf("another program made the snapshot %s, which is kept in other files that need the disks. DAST does not delete them. Delete only the machine", outside)
		}
		if err := c.free(ctx, d, m); err != nil {
			return err
		}
		x := m.Next.Disks[i]
		t.change(d, "delete", "the disk %s with everything on it", x.Target)
		files = append(files, d)
	}
	for _, d := range m.Next.Disks {
		if d.Writable() && !slices.Contains(p.Disks, d.Path) {
			t.change(orElse(d.Path, d.Pool+"/"+d.Volume), "stays", "the disk %s", d.Target)
		}
	}
	for _, f := range files {
		t.state(c.seen(f))
	}
	t.back(m, "delete")
	why := "what is listed as deleted is lost"
	if len(p.Disks) > 0 {
		why = "everything on " + strings.Join(p.Disks, ", ") + " is lost"
	}
	t.destroys(m.Name, why)
	args := []string{"undefine", "--domain", m.UUID, "--managed-save", "--snapshots-metadata", "--checkpoints-metadata", "--tpm"}
	if m.Next.NVRAM != "" {
		args = append(args, "--nvram")
	}
	t.step("delete the machine", func(ctx context.Context) error { return c.do(ctx, args...) }, nil)
	for _, f := range files {
		id, err := identity(env.FS, f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		t.step("delete "+f, func(ctx context.Context) error { return c.unlink(ctx, f, id) }, nil)
	}
	t.verify = func(ctx context.Context) error {
		if _, ok, err := c.again(ctx, m.UUID); err != nil || ok {
			return errors.Join(err, errors.New("the machine is still there"))
		}
		for _, f := range files {
			if err := gone(env.FS, f); err != nil {
				return err
			}
		}
		return nil
	}
	return nil
}

// unlink deletes a disk: through its pool, or as a file.
func (c client) unlink(ctx context.Context, p, id string) error {
	now, err := identity(c.env.FS, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if now != id {
		return fmt.Errorf("%s was replaced by another file and stays", p)
	}
	l, err := c.pools(ctx)
	if err != nil {
		return err
	}
	for _, x := range l {
		if !x.Active {
			continue
		}
		if err := c.do(ctx, "pool-refresh", "--pool", x.UUID); err != nil {
			return err
		}
		vols, err := c.volumes(ctx, x)
		if err != nil {
			return err
		}
		for _, v := range vols {
			if vid, err := identity(c.env.FS, v.Path); err == nil && vid == id {
				return c.do(ctx, "vol-delete", "--pool", x.UUID, "--vol", v.Name)
			}
		}
	}
	st, err := c.env.FS.Lstat(p)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file, so DAST does not delete it", p)
	}
	return os.Remove(c.env.FS.Host(p))
}

// --- the data for the first start

// dropSeed takes the cloud-init data from a machine and deletes them.
func dropSeed(ctx context.Context, env *operation.Env, t *task, p IDParams) error {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(m.Next.Disks, func(d Disk) bool { return d.Seed })
	if i < 0 {
		t.plan.Nothing = true
		return nil
	}
	d := m.Next.Disks[i]
	if err := c.free(ctx, d.Path, m); err != nil {
		return err
	}
	t.before(c, m)
	t.state(c.seen(d.Path))
	t.plan.Summary = "Remove the data for the first start of " + m.Name
	t.change("machine "+m.Name, "take away", "the disk %s", d.Target)
	t.change(d.Path, "delete", "")
	t.warn("do this only when the first start is complete and you can log in")
	t.plan.NoUndo = "the file is deleted"
	def := m.def.clone()
	unseed(def)
	if old := diskAt(m.live, d.Target); old != nil {
		t.step("take it from the running machine", func(ctx context.Context) error { return c.unplug(ctx, m.UUID, "disk", old) }, nil)
	}
	t.step("change the machine", c.redefine(m, def), nil)
	id, err := identity(env.FS, d.Path)
	if err == nil {
		t.step("delete "+d.Path, func(ctx context.Context) error { return c.unlink(ctx, d.Path, id) }, nil)
	}
	t.expect(c, m.UUID, func(x Machine) error {
		for _, l := range [][]Disk{x.Next.Disks, x.Current().Disks} {
			if slices.ContainsFunc(l, func(y Disk) bool { return y.Path == d.Path }) {
				return errors.New("the machine still has the data")
			}
		}
		return gone(env.FS, d.Path)
	})
	return nil
}

// redefine replaces a definition, unless somebody else changed it meanwhile.
func (c client) redefine(m Machine, def *node) func(context.Context) error {
	return func(ctx context.Context) error {
		now, err := c.xml(ctx, "dumpxml", "--inactive", "--security-info", "--domain", m.UUID)
		if err != nil {
			return err
		}
		if now.canon() != m.def.canon() {
			return errors.New("somebody else changed the machine meanwhile")
		}
		return c.feed(ctx, def.String(), "define", "--file", input)
	}
}

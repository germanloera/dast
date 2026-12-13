package storage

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
)

// Operations on volume groups, mirrors and filesystems that grow.
const (
	GroupID  = "storage.group"
	VolumeID = "storage.volume"
	RaidID   = "storage.raid"
	GrowID   = "storage.grow"
)

func cmd(name string, args ...string) execx.Cmd {
	return execx.Cmd{Name: name, Args: args, Timeout: 30 * time.Minute}
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)

// CheckName checks the name of a new group, volume or mirror.
func CheckName(s string) error {
	if !nameRE.MatchString(s) {
		return errors.New("a name has up to 32 small letters, digits and underscores")
	}
	return nil
}

// members checks that all devices can be overwritten.
func (b *base) members(paths []string) (out []*Node, err error) {
	for i, p := range paths {
		n := b.v.Find(p)
		switch {
		case n == nil:
			return nil, fmt.Errorf("%s does not exist any more", p)
		case slices.Contains(paths[:i], p):
			return nil, fmt.Errorf("%s is named twice", p)
		case n.Type != "disk" && n.Type != "part" && !strings.HasPrefix(n.Type, "raid"):
			return nil, fmt.Errorf("%s is neither a disk nor a partition", p)
		case n.Type == "disk" && len(n.Children) > 0:
			return nil, fmt.Errorf("%s has partitions; choose one of them, or make a new table first", p)
		}
		if err := b.v.MayChange(n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errors.New("choose at least one disk or partition")
	}
	return out, nil
}

// take makes devices ready for a new use.
func (s system) take(ctx context.Context, env *operation.Env, nodes []*Node) error {
	for _, n := range nodes {
		if err := alone(env.FS, n.Path); err != nil {
			return err
		}
	}
	for _, n := range nodes {
		if _, err := s.save(ctx, env, n); err != nil && n.Type == "disk" {
			return err
		}
		if err := s.do(ctx, "wipefs", "--all", "--quiet", n.Path); err != nil {
			return err
		}
	}
	return s.settle(ctx)
}

func pathsOf(l []*Node) (out []string) {
	for _, n := range l {
		out = append(out, n.Path)
	}
	return
}

// --- volume groups

// GroupParams makes a volume group, adds devices to it or deletes it.
type GroupParams struct {
	Action  string   `json:"action"` // Add makes one, Change adds devices, Delete
	Name    string   `json:"name"`
	Devices []string `json:"devices,omitempty"`
}

type group struct {
	base
	p     GroupParams
	nodes []*Node
	g     Group
}

func (*group) ID() string             { return GroupID }
func (*group) Level() operation.Level { return operation.Destructive }

func (o *group) Validate(ctx context.Context, env *operation.Env) (err error) {
	if _, err = o.read(ctx, env, ""); err != nil {
		return err
	}
	if err := o.v.need("lvm", "wipefs"); err != nil {
		return err
	}
	var ok bool
	o.g, ok = o.v.Group(o.p.Name)
	switch o.p.Action {
	case Add:
		if ok {
			return fmt.Errorf("the volume group %s exists already", o.p.Name)
		}
		if err := CheckName(o.p.Name); err != nil {
			return err
		}
		if env.FS.Exists("/dev/" + o.p.Name) {
			return fmt.Errorf("/dev/%s exists already; choose another name", o.p.Name)
		}
		o.nodes, err = o.members(o.p.Devices)
		return err
	case Change, Delete:
		if !ok {
			return fmt.Errorf("there is no volume group %s", o.p.Name)
		}
		if o.p.Action == Change {
			if o.g.Missing > 0 {
				return fmt.Errorf("devices of %s are missing; nothing is changed in this state", o.g.Name)
			}
			o.nodes, err = o.members(o.p.Devices)
			return err
		}
		if len(o.g.Volumes) > 0 {
			return fmt.Errorf("%s still has volumes; delete them first", o.g.Name)
		}
		if o.g.Missing > 0 {
			return fmt.Errorf("devices of %s are missing; nothing is changed in this state", o.g.Name)
		}
		return nil
	}
	return fmt.Errorf("unknown action %q", o.p.Action)
}

func (o *group) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Phrase: o.p.Name, Changes: o.v.gone(o.nodes...), NoUndo: "what was on the devices cannot be brought back"}
	var state []string
	for _, n := range o.nodes {
		state = append(state, o.v.state(n))
		p.Changes = append(p.Changes, operation.Change{Subject: o.v.identity(n), Action: "becomes part of " + o.p.Name})
	}
	p.State = operation.Fingerprint(append(state, fmt.Sprint(o.g))...)
	list := strings.Join(o.p.Devices, " ")
	switch o.p.Action {
	case Add:
		p.Summary, p.Commands = "Make the volume group "+o.p.Name, []string{"vgcreate " + o.p.Name + " " + list}
	case Change:
		p.Summary, p.Commands = "Add devices to the volume group "+o.p.Name, []string{"vgextend " + o.p.Name + " " + list}
	case Delete:
		p.Summary, p.Commands = "Delete the empty volume group "+o.p.Name, []string{"vgremove " + o.p.Name}
		p.Changes = []operation.Change{{Subject: strings.Join(o.g.Members, ", "), Action: "become free"}}
		p.NoUndo = "a group that is made again is a new one"
		return p, nil
	}
	p.Warnings = []string{lost}
	if len(o.nodes) > 1 || o.p.Action == Change {
		p.Warnings = append(p.Warnings, "a volume group is no protection: if one of its devices fails, volumes on it are lost")
	}
	return p, nil
}

func (o *group) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	if o.p.Action == Delete {
		if err := s.do(ctx, "lvm", "vgremove", "--yes", o.p.Name); err != nil {
			return err
		}
		return errors.Join(s.do(ctx, "lvm", append([]string{"pvremove", "--yes"}, o.g.Members...)...), s.settle(ctx))
	}
	if err := s.take(ctx, env, o.nodes); err != nil {
		return err
	}
	verb := "vgcreate"
	if o.p.Action == Change {
		verb = "vgextend"
	}
	return errors.Join(s.do(ctx, "lvm", append([]string{verb, "--yes", o.p.Name}, pathsOf(o.nodes)...)...), s.settle(ctx))
}

func (o *group) Verify(ctx context.Context, env *operation.Env) error {
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	g, ok := v.Group(o.p.Name)
	if o.p.Action == Delete {
		if ok {
			return errors.New("the group is still there")
		}
		return nil
	}
	for _, n := range o.nodes {
		if !ok || !slices.Contains(g.Members, n.Path) {
			return fmt.Errorf("%s is not part of %s", n.Path, o.p.Name)
		}
	}
	return nil
}

// --- volumes

// VolumeParams makes or deletes a logical volume. GrowID makes one larger.
type VolumeParams struct {
	Action string `json:"action"`
	Group  string `json:"group"`
	Name   string `json:"name"`
	Size   string `json:"size,omitempty"`
	FS     string `json:"fs,omitempty"` // made on the new volume
	Label  string `json:"label,omitempty"`
}

type volume struct {
	base
	p    VolumeParams
	g    Group
	n    *Node
	size uint64
	fs   Filesystem
	made bool // by this operation
}

func (*volume) ID() string { return VolumeID }
func (o *volume) Level() operation.Level {
	if o.p.Action == Add {
		return operation.Reversible
	}
	return operation.Destructive
}

func (o *volume) path() string { return "/dev/" + o.p.Group + "/" + o.p.Name }

// Mapped is the name that lsblk gives a volume. A dash in a name is doubled.
func Mapped(group, name string) string {
	d := strings.NewReplacer("-", "--")
	return "/dev/mapper/" + d.Replace(group) + "-" + d.Replace(name)
}

func (o *volume) Validate(ctx context.Context, env *operation.Env) (err error) {
	if _, err = o.read(ctx, env, ""); err != nil {
		return err
	}
	if err := o.v.need("lvm"); err != nil {
		return err
	}
	var ok bool
	if o.g, ok = o.v.Group(o.p.Group); !ok {
		return fmt.Errorf("there is no volume group %s", o.p.Group)
	}
	has := slices.ContainsFunc(o.g.Volumes, func(x Volume) bool { return x.Name == o.p.Name })
	switch o.p.Action {
	case Delete:
		if !has {
			return fmt.Errorf("there is no volume %s in %s", o.p.Name, o.g.Name)
		}
		for _, x := range o.g.Volumes {
			// LVM would delete these too. Snapshots in a pool stand alone.
			if x.In == o.p.Name || x.Origin == o.p.Name && x.In == "" {
				return fmt.Errorf("the volume %s depends on %s and would be lost too; delete it first", x.Name, o.p.Name)
			}
		}
		if slices.ContainsFunc(o.g.Volumes, func(x Volume) bool { return x.Name == o.p.Name && x.Pool }) {
			return fmt.Errorf("%s is a pool for other volumes, which DAST does not change", o.p.Name)
		}
		if o.n = o.v.Find(Mapped(o.g.Name, o.p.Name)); o.n == nil {
			return fmt.Errorf("the volume %s is switched off, so DAST cannot see what is on it. Switch it on first: lvchange -ay %s/%s", o.p.Name, o.g.Name, o.p.Name)
		}
		return o.v.MayChange(o.n)
	case Add:
		if has {
			return fmt.Errorf("the volume %s exists already", o.p.Name)
		}
		if err := CheckName(o.p.Name); err != nil {
			return err
		}
		if o.size, err = ParseSize(o.p.Size); err != nil {
			return err
		}
		if o.g.Free < max(o.size, o.g.Extent) {
			return fmt.Errorf("%s has only %s free", o.g.Name, Size(o.g.Free))
		}
		if o.p.FS == "" {
			return nil
		}
		if o.fs, err = filesystem(o.p.FS); err != nil {
			return err
		}
		return errors.Join(o.fs.check(o.p.Label), o.v.need(o.fs.Tool))
	}
	return fmt.Errorf("unknown action %q", o.p.Action)
}

func (o *volume) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{State: operation.Fingerprint(fmt.Sprint(o.g))}
	if o.p.Action == Delete {
		p.Summary, p.Phrase = "Delete the volume "+o.v.identity(o.n), o.p.Name
		p.State = operation.Fingerprint(p.State, o.v.state(o.n))
		p.Changes = o.v.gone(o.n)
		p.NoUndo, p.Warnings = "what was on it cannot be brought back", []string{"everything on this volume is lost for good"}
		p.Commands = []string{"lvremove " + o.path()}
		return p, nil
	}
	size := "everything that is free, " + Size(o.g.Free)
	if o.size > 0 {
		size = Size(o.size)
	}
	p.Summary = "Make the volume " + o.p.Name + " in " + o.g.Name
	p.Changes = []operation.Change{{Subject: o.path(), Action: "create", Detail: strings.TrimSuffix(size+", "+o.p.FS, ", ")}}
	p.Commands = []string{"lvcreate " + strings.Join(o.args(), " ")}
	if o.p.FS != "" {
		p.Commands = append(p.Commands, o.fs.Tool+" "+strings.Join(o.fs.args(o.p.Label, o.path()), " "))
	}
	p.Undo = "the new volume is deleted again"
	return p, nil
}

func (o *volume) args() []string {
	a := []string{"--yes", "--wipesignatures", "y", "--zero", "y", "--name", o.p.Name}
	if o.size == 0 {
		return append(a, "--extents", "100%FREE", o.g.Name)
	}
	return append(a, "--size", strconv.FormatUint(o.size, 10)+"b", o.g.Name)
}

func (o *volume) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	if o.p.Action == Delete {
		if err := alone(env.FS, o.n.Path); err != nil {
			return err
		}
		return errors.Join(s.do(ctx, "lvm", "lvremove", "--yes", o.p.Group+"/"+o.p.Name), s.settle(ctx))
	}
	if err := s.do(ctx, "lvm", append([]string{"lvcreate"}, o.args()...)...); err != nil {
		return err // lvcreate leaves nothing behind
	}
	o.made = true
	if err := s.settle(ctx); err != nil {
		return err
	}
	if o.p.FS != "" {
		if err := s.mkfs(ctx, o.fs, o.p.Label, o.path()); err != nil {
			return err
		}
	}
	return s.settle(ctx)
}

func (o *volume) exists(ctx context.Context, env *operation.Env) (Volume, bool, error) {
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return Volume{}, false, err
	}
	g, _ := v.Group(o.p.Group)
	for _, x := range g.Volumes {
		if x.Name == o.p.Name {
			return x, true, nil
		}
	}
	return Volume{}, false, nil
}

func (o *volume) Verify(ctx context.Context, env *operation.Env) error {
	x, ok, err := o.exists(ctx, env)
	switch {
	case err != nil:
		return err
	case ok == (o.p.Action == Delete):
		return fmt.Errorf("the volume %s is not as intended", o.p.Name)
	case !ok:
		return nil
	case !x.Active || x.Size < o.size:
		return fmt.Errorf("the volume has %s and is not ready", Size(x.Size))
	case o.p.FS != "":
		return of(env).made(ctx, o.path(), o.p.FS, o.p.Label)
	}
	return nil
}

func (o *volume) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	if !o.made {
		return nil // if there is one now, it belongs to somebody else
	}
	if _, ok, err := o.exists(ctx, env); err != nil || !ok {
		return err
	}
	return of(env).do(ctx, "lvm", "lvremove", "--yes", o.p.Group+"/"+o.p.Name)
}

// VerifyUndo implements operation.UndoVerifier.
func (o *volume) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if !o.made {
		return nil
	}
	if _, ok, err := o.exists(ctx, env); err != nil || ok {
		return errors.Join(err, errors.New("the new volume may still be there"))
	}
	return nil
}

// Result tells where the new volume is, with the name that lsblk gives it.
func (o *volume) Result() any { return Mapped(o.p.Group, o.p.Name) }

// --- mirrors

// Replace is the action of RaidParams that puts a new device in the place of
// another one.
const Replace = "replace"

// Release takes a device out that does not work or was replaced.
const Release = "release"

// RaidParams makes a mirror, replaces one of its devices or deletes it.
type RaidParams struct {
	Action  string   `json:"action"`
	Name    string   `json:"name"`
	Devices []string `json:"devices,omitempty"` // two for Add, one for Replace
	// Old is the device to replace, "" if it is gone already.
	Old string `json:"old,omitempty"`
}

type raid struct {
	base
	p     RaidParams
	nodes []*Node
	a     Array
	n     *Node
	old   Member
}

// confPath tells which names the arrays get at the start.
const confPath = "/etc/mdadm/mdadm.conf"

func (*raid) ID() string             { return RaidID }
func (*raid) Level() operation.Level { return operation.Destructive }

func (o *raid) Validate(ctx context.Context, env *operation.Env) (err error) {
	if _, err = o.read(ctx, env, ""); err != nil {
		return err
	}
	if err := o.v.need("mdadm", "wipefs"); err != nil {
		return err
	}
	if o.p.Action == Add {
		if err := CheckName(o.p.Name); err != nil {
			return err
		}
		if _, ok := o.v.Array(o.p.Name); ok || env.FS.Exists("/dev/md/"+o.p.Name) {
			return fmt.Errorf("the RAID %s exists already", o.p.Name)
		}
		if len(o.p.Devices) != 2 {
			return errors.New("a mirror needs two devices")
		}
		if o.nodes, err = o.members(o.p.Devices); err != nil {
			return err
		}
		if a, b := o.v.DiskOf(o.nodes[0].Path), o.v.DiskOf(o.nodes[1].Path); a == b {
			return errors.New("both devices are on the same disk, so the mirror would protect nothing")
		}
		return nil
	}
	var ok bool
	if o.a, ok = o.v.Array(o.p.Name); !ok {
		return fmt.Errorf("there is no RAID %s", o.p.Name)
	}
	o.n = o.v.Find(o.a.Dev)
	switch o.p.Action {
	case Delete:
		if o.n == nil {
			return fmt.Errorf("the device of %s was not found", o.a.Name)
		}
		// The members belong to it, which does not count here.
		v := o.v
		v.Arrays = nil
		if p := o.v.System(o.n); p != "" {
			return fmt.Errorf("%s holds %s of the running system", o.a.Name, p)
		}
		return v.Free(o.n)
	case Release:
		for _, m := range o.a.Members {
			if m.Path == o.p.Old && (m.State == Gone || strings.Contains(m.State, "faulty")) {
				return nil
			}
		}
		return fmt.Errorf("%s is not a failed or replaced device of %s", o.p.Old, o.a.Name)
	case Replace:
		if o.a.Level != "raid1" {
			return fmt.Errorf("%s is a %s; DAST replaces devices only in mirrors", o.a.Name, o.a.Level)
		}
		if len(o.p.Devices) != 1 {
			return errors.New("choose one new device")
		}
		if o.nodes, err = o.members(o.p.Devices); err != nil {
			return err
		}
		good, need := 0, o.a.Size
		for _, m := range o.a.Members {
			need = max(need, o.a.Size+m.Offset)
			if m.Path == o.p.Old {
				o.old = m
			} else if strings.Contains(m.State, "in_sync") {
				good++
			}
		}
		switch {
		case o.p.Old != "" && o.old.Path == "":
			return fmt.Errorf("%s is not part of %s", o.p.Old, o.a.Name)
		case o.p.Old == "" && o.a.Missing == 0:
			return fmt.Errorf("%s has all its devices; say which one to replace", o.a.Name)
		case o.p.Old != "" && strings.Contains(o.old.State, "in_sync") && o.a.Missing > 0:
			return fmt.Errorf("%s lacks a device already. Give it a new one first, and replace the working one after that", o.a.Name)
		case good == 0 && !strings.Contains(o.old.State, "in_sync"):
			return fmt.Errorf("no device of %s has complete data, so nothing could be copied", o.a.Name)
		case o.a.Action != "" && o.a.Action != "check":
			return fmt.Errorf("%s is busy (%s, %d%%); wait until that is done", o.a.Name, o.a.Action, o.a.Percent)
		case o.nodes[0].Size < need:
			return fmt.Errorf("%s is too small: %s more are needed", o.nodes[0].Path, Size(need-o.nodes[0].Size))
		}
		return nil
	}
	return fmt.Errorf("unknown action %q", o.p.Action)
}

func (o *raid) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Phrase: o.p.Name, Changes: o.v.gone(o.nodes...), NoUndo: "what was on the devices cannot be brought back", Warnings: []string{lost}}
	state := []string{fmt.Sprint(o.a.Members, o.a.Missing)}
	for _, n := range o.nodes {
		state = append(state, o.v.state(n))
		p.Changes = append(p.Changes, operation.Change{Subject: o.v.identity(n), Action: "becomes part of " + o.p.Name})
	}
	if o.p.Action == Add || o.p.Action == Delete {
		p.Files = []operation.FileChange{touched(env.FS, confPath)}
	}
	switch o.p.Action {
	case Add:
		size := min(o.nodes[0].Size, o.nodes[1].Size)
		p.Summary = fmt.Sprintf("Make the mirror %s (RAID 1) with %s", o.p.Name, Size(size))
		p.Commands = []string{"mdadm --create /dev/md/" + o.p.Name + " --level=1 --raid-devices=2 " + strings.Join(o.p.Devices, " ")}
		p.Warnings = append(p.Warnings, "a mirror protects against the failure of one disk, not against deleting or changing files by mistake. It does not replace a backup")
	case Replace:
		p.Summary = "Put " + o.p.Devices[0] + " into the mirror " + o.a.Name
		p.Changes = append(p.Changes, operation.Change{Subject: o.a.Name, Action: "copy everything", Detail: "in the background; the mirror can be used meanwhile"})
		if o.p.Old != "" {
			p.Summary += " in place of " + o.p.Old
			p.Changes = append(p.Changes, operation.Change{Subject: o.p.Old, Action: "take out"})
		}
		p.Warnings = append(p.Warnings, "until the copy is complete, the failure of the other disk means the loss of all data")
	case Release:
		p.Summary = "Take " + o.p.Old + " out of " + o.a.Name
		p.Changes = []operation.Change{{Subject: o.p.Old, Action: "take out", Detail: "its copy of the data is given up"}}
		p.NoUndo, p.Warnings = "the copy on this device is old and not used any more", nil
		p.Commands = []string{"mdadm " + o.a.Path + " --remove " + o.p.Old}
	case Delete:
		p.Summary = "Delete the RAID " + o.a.Name + ", " + Size(o.a.Size)
		p.Changes = o.v.gone(o.n)
		for _, m := range o.a.Members {
			if m.State == Gone {
				p.Warnings = append(p.Warnings, m.Path+" is not connected, so its copy of the data stays on it. If it comes back, the RAID appears again with this disk alone")
				continue
			}
			p.Changes = append(p.Changes, operation.Change{Subject: m.Path, Action: "becomes free"})
		}
		state = append(state, o.v.state(o.n))
		p.Commands = []string{"mdadm --stop " + o.a.Path, "mdadm --zero-superblock"}
	}
	p.State = operation.Fingerprint(state...)
	return p, nil
}

func (o *raid) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	switch o.p.Action {
	case Add:
		if err := s.take(ctx, env, o.nodes); err != nil {
			return err
		}
		dev := "/dev/md/" + o.p.Name
		if err := s.do(ctx, "mdadm", append([]string{"--create", dev, "--run", "--level=1", "--raid-devices=2", "--metadata=1.2", "--bitmap=internal"}, pathsOf(o.nodes)...)...); err != nil {
			return err
		}
		o.done = append(o.done, "mirror "+dev)
		if err := s.settle(ctx); err != nil {
			return err
		}
		out, err := s.out(ctx, "mdadm", "--detail", "--brief", dev)
		if err != nil {
			return err
		}
		m := uuidRE.FindString(out)
		if m == "" {
			return errors.New("mdadm does not tell the identity of the new mirror")
		}
		return s.conf(ctx, env, func(l []string) []string { return append(l, "ARRAY "+dev+" metadata=1.2 "+m) })
	case Replace:
		return o.replace(ctx, env)
	case Release:
		if err := s.drop(ctx, o.a, o.p.Old); err != nil {
			return err
		}
		// With its marks a start could take it for the good half. A disk that
		// is broken cannot be written, and then this does not matter.
		if err := s.do(ctx, "mdadm", "--zero-superblock", o.p.Old); err != nil {
			env.Log.Warn("the marks on the old device stay", "path", o.p.Old, "error", err)
		}
		return s.settle(ctx)
	}
	if err := alone(env.FS, o.n.Path); err != nil {
		return err
	}
	if err := s.do(ctx, "wipefs", "--all", "--quiet", o.n.Path); err != nil {
		return err
	}
	out, err := s.out(ctx, "mdadm", "--detail", "--brief", o.a.Path)
	if err != nil {
		return err
	}
	if err := s.do(ctx, "mdadm", "--stop", o.a.Path); err != nil {
		return err
	}
	var errs []error
	for _, m := range o.a.Members {
		if m.State == Gone {
			continue
		}
		if err := s.do(ctx, "mdadm", "--zero-superblock", m.Path); err != nil {
			if strings.Contains(m.State, "faulty") { // a broken disk cannot be written
				env.Log.Warn("the marks on a failed device stay", "path", m.Path, "error", err)
				continue
			}
			errs = append(errs, err)
		}
	}
	m := uuidRE.FindString(out)
	return errors.Join(errors.Join(errs...), s.settle(ctx), s.conf(ctx, env, func(l []string) []string {
		return slices.DeleteFunc(l, func(x string) bool { return strings.HasPrefix(x, "ARRAY ") && m != "" && strings.Contains(x, m) })
	}))
}

var uuidRE = regexp.MustCompile(`UUID=[0-9a-f:]{35}`)

// conf changes the list of arrays and gives it to the early start, which
// would otherwise choose names of its own.
func (s system) conf(ctx context.Context, env *operation.Env, f func([]string) []string) error {
	old, err := s.fs.ReadFile(confPath)
	if err = notExist(err); err != nil {
		return err
	}
	var l []string
	if len(old) > 0 {
		l = strings.Split(strings.TrimSuffix(string(old), "\n"), "\n")
	}
	m := fsx.Meta{Mode: 0o644}
	if x, err := s.fs.MetaOf(confPath); err == nil {
		m = x
	}
	if err := s.fs.MkdirAll(path.Dir(confPath), 0o755); err != nil {
		return err
	}
	if err := s.fs.WriteAtomic(confPath, []byte(strings.Join(f(l), "\n")+"\n"), m); err != nil {
		return err
	}
	if _, err := s.run.Look("update-initramfs"); err != nil {
		return nil
	}
	_, err = s.run.Run(ctx, execx.Cmd{Name: "update-initramfs", Args: []string{"-u"}, Timeout: 15 * time.Minute, Progress: env.Progress})
	return err
}

// replace adds the new device first where that is possible, so that the
// mirror never has less protection than before.
func (o *raid) replace(ctx context.Context, env *operation.Env) error {
	s, fresh := of(env), o.nodes[0].Path
	if err := s.take(ctx, env, o.nodes); err != nil {
		return err
	}
	if o.p.Old == "" {
		return errors.Join(s.do(ctx, "mdadm", o.a.Path, "--add", fresh), s.settle(ctx))
	}
	if strings.Contains(o.old.State, "in_sync") {
		// The kernel copies and takes the old one out when that is done.
		if err := s.do(ctx, "mdadm", o.a.Path, "--add-spare", fresh); err != nil {
			return err
		}
		return errors.Join(s.do(ctx, "mdadm", o.a.Path, "--replace", o.p.Old, "--with", fresh), s.settle(ctx))
	}
	if err := s.do(ctx, "mdadm", o.a.Path, "--add", fresh); err != nil {
		return err
	}
	return errors.Join(s.drop(ctx, o.a, o.p.Old), s.settle(ctx))
}

// drop takes a device out that does not work.
func (s system) drop(ctx context.Context, a Array, old string) error {
	for _, m := range a.Members {
		if m.Path == old && m.State == Gone {
			// There is no name any more that mdadm could open.
			return errors.Join(s.do(ctx, "mdadm", a.Path, "--fail", "detached"), s.do(ctx, "mdadm", a.Path, "--remove", "detached"))
		}
	}
	return s.do(ctx, "mdadm", a.Path, "--remove", old)
}

func (o *raid) Verify(ctx context.Context, env *operation.Env) error {
	v, err := Read(ctx, env.Run, env.FS)
	if err != nil {
		return err
	}
	a, ok := v.Array(o.p.Name)
	if o.p.Action == Delete {
		if ok {
			return errors.New("the RAID is still there")
		}
		return nil
	}
	if !ok || a.Level != "raid1" {
		return fmt.Errorf("the mirror %s is not there", o.p.Name)
	}
	if o.p.Action == Release && slices.ContainsFunc(a.Members, func(m Member) bool { return m.Path == o.p.Old }) {
		return fmt.Errorf("%s is still part of %s", o.p.Old, o.p.Name)
	}
	for _, n := range o.nodes {
		i := slices.IndexFunc(a.Members, func(m Member) bool { return m.Path == n.Path })
		if i < 0 || strings.Contains(a.Members[i].State, "faulty") {
			return fmt.Errorf("%s is not a working part of %s", n.Path, o.p.Name)
		}
	}
	return nil
}

// --- growing

// GrowParams makes a filesystem as large as its device. Size also makes the
// device larger first: a volume by this size or by all that is free, a
// partition by all that follows it.
type GrowParams struct {
	Path string `json:"path"`
	Size string `json:"size,omitempty"`
}

type grow struct {
	base
	p      GrowParams
	n      *Node
	g      Group
	volume string
	size   uint64
}

func (*grow) ID() string             { return GrowID }
func (*grow) Level() operation.Level { return operation.Reversible }

func (o *grow) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.n, err = o.read(ctx, env, o.p.Path); err != nil {
		return err
	}
	if !growable(o.n.FS) {
		return fmt.Errorf("DAST enlarges ext4, XFS and Btrfs, and %s has %s", o.n.Path, orNone(o.n.FS))
	}
	if o.n.FS == "btrfs" {
		several := false
		o.v.Walk(func(x *Node, _ []*Node) { several = several || x != o.n && x.FS == "btrfs" && x.UUID == o.n.UUID })
		if several {
			return fmt.Errorf("the Btrfs on %s is on several devices; DAST enlarges only those on one", o.n.Path)
		}
	}
	if o.p.Size == "" {
		return nil
	}
	if o.size, err = ParseSize(o.p.Size); err != nil {
		return err
	}
	switch o.n.Type {
	case "lvm":
		for _, g := range o.v.Groups {
			for _, x := range g.Volumes {
				if Mapped(g.Name, x.Name) == o.n.Path {
					o.g, o.volume = g, g.Name+"/"+x.Name
				}
			}
		}
		if o.volume == "" {
			return fmt.Errorf("the volume group of %s was not found", o.n.Path)
		}
		if o.g.Free < max(o.size, o.g.Extent) {
			return fmt.Errorf("%s has only %s free", o.g.Name, Size(o.g.Free))
		}
		return nil
	case "part":
		if o.size != 0 {
			return errors.New("a partition grows into all free space that follows it; write all")
		}
		d := o.v.DiskOf(o.n.Path)
		// The entry in /etc/fstab stays right, because the UUID does.
		for _, n := range d.Children {
			if len(n.Mounts) > 0 {
				return fmt.Errorf("the disk %s is in use at %s. DAST changes partitions only on disks that are not in use", d.Path, n.Mounts[0])
			}
		}
		if p := o.v.System(d); p != "" {
			return fmt.Errorf("%s holds %s of the running system", d.Path, p)
		}
		if why := o.v.active(d); why != "" {
			return errors.New(why)
		}
		return o.v.need("sfdisk")
	}
	return fmt.Errorf("%s cannot be made larger itself", o.n.Path)
}

func orNone(s string) string {
	if s == "" {
		return "no filesystem"
	}
	return s
}

func growable(fs string) bool {
	return slices.Contains([]string{"ext2", "ext3", "ext4", "xfs", "btrfs"}, fs)
}

func (o *grow) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Make the filesystem on " + o.v.identity(o.n) + " larger", NoUndo: "DAST does not make filesystems smaller. The data on it stays as it is",
		State: operation.Fingerprint(o.v.state(o.n), fmt.Sprint(o.g))}
	switch {
	case o.volume != "" && o.size > 0:
		p.Changes = append(p.Changes, operation.Change{Subject: o.volume, Action: "enlarge", Detail: "by " + Size(o.size)})
	case o.volume != "":
		p.Changes = append(p.Changes, operation.Change{Subject: o.volume, Action: "enlarge", Detail: "by everything that is free, " + Size(o.g.Free)})
	case o.p.Size != "":
		p.Changes = append(p.Changes, operation.Change{Subject: o.n.Path, Action: "enlarge", Detail: "into the free space that follows it"})
		p.Artifacts = []string{tableDir + " (the partition table as it is now)"}
	}
	p.Changes = append(p.Changes, operation.Change{Subject: o.n.FS, Action: "enlarge", Detail: "to the size of its device"})
	if len(o.n.Mounts) == 0 {
		p.Warnings = []string{"the filesystem is checked first or mounted for a moment"}
	}
	return p, nil
}

func (o *grow) Apply(ctx context.Context, env *operation.Env) error {
	s := of(env)
	switch {
	case o.volume != "":
		a := []string{"lvextend", "--extents", "+100%FREE", o.volume}
		if o.size > 0 {
			a = []string{"lvextend", "--size", "+" + strconv.FormatUint(o.size, 10) + "b", o.volume}
		}
		if err := s.do(ctx, "lvm", a...); err != nil {
			return err
		}
		o.done = append(o.done, "volume "+o.volume+" enlarged")
	case o.p.Size != "":
		d := o.v.DiskOf(o.n.Path)
		if err := alone(env.FS, d.Path); err != nil {
			return err
		}
		if _, err := s.save(ctx, env, d); err != nil {
			return err
		}
		// No signatures are wiped: the filesystem stays.
		if _, err := s.run.Run(ctx, execx.Cmd{Name: "sfdisk", Args: []string{"--quiet", "--wipe", "never", "--wipe-partitions", "never", "-N", strconv.Itoa(o.n.PartN), d.Path}, Stdin: []byte(", +\n"), Timeout: 2 * time.Minute}); err != nil {
			return err
		}
		o.done = append(o.done, "partition "+o.n.Path+" enlarged")
	}
	if err := s.settle(ctx); err != nil {
		return err
	}
	at := ""
	if len(o.n.Mounts) > 0 {
		at = o.n.Mounts[0]
	}
	if strings.HasPrefix(o.n.FS, "ext") {
		if at == "" {
			// Status 1 means that small faults were corrected.
			if err := s.do(ctx, "e2fsck", "-f", "-p", o.n.Path); err != nil {
				var x *execx.ExitError
				if !errors.As(err, &x) || x.Code != 1 {
					return err
				}
			}
		}
		return s.do(ctx, "resize2fs", o.n.Path)
	}
	if at == "" {
		at = "/run/dast-grow"
		if err := s.fs.MkdirAll(at, 0o700); err != nil {
			return err
		}
		defer func() { _ = s.fs.Remove(at) }() // an empty directory does no harm
		if err := s.do(ctx, "mount", o.n.Path, at); err != nil {
			return err
		}
		defer func() {
			if err := s.do(ctx, "umount", at); err != nil {
				env.Log.Warn("a filesystem stayed mounted", "path", at, "error", err)
			}
		}()
	}
	if o.n.FS == "xfs" {
		return s.do(ctx, "xfs_growfs", at)
	}
	return s.do(ctx, "btrfs", "filesystem", "resize", "max", at)
}

func (o *grow) Verify(ctx context.Context, env *operation.Env) error {
	n, err := o.read(ctx, env, o.n.Path)
	if err != nil {
		return err
	}
	if o.p.Size != "" && n.Size <= o.n.Size {
		return fmt.Errorf("%s still has %s", n.Path, Size(n.Size))
	}
	if n.UUID != o.n.UUID || n.FS != o.n.FS {
		return fmt.Errorf("%s does not have the same filesystem as before", n.Path)
	}
	// What a filesystem reports is a little less than its device has.
	if n.FSSize > 0 && n.FSSize < n.Size/100*85 {
		return fmt.Errorf("the filesystem has %s of %s", Size(n.FSSize), Size(n.Size))
	}
	return nil
}

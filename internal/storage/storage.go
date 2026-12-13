// Package storage shows disks with everything on them and changes what is not
// in use: partitions, filesystems, mounts, volume groups and mirrors.
package storage

import (
	"context"
	"encoding/json"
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

// Node is a block device: a disk, a partition or something built from them.
type Node struct {
	Name   string `json:"name"`
	KName  string `json:"kname"` // name in the kernel, such as dm-0
	Path   string `json:"path"`
	Type   string `json:"type"` // disk, part, raid1, lvm, crypt, rom, loop ...
	Size   uint64 `json:"size"`
	Model  string `json:"model,omitempty"`
	Serial string `json:"serial,omitempty"`
	Bus    string `json:"bus,omitempty"` // sata, nvme, usb ...
	Spins  bool   `json:"spins,omitempty"`
	// Removable is set for memory sticks and the like.
	Removable bool   `json:"removable,omitempty"`
	ReadOnly  bool   `json:"read_only,omitempty"`
	Table     string `json:"table,omitempty"` // gpt or dos
	PartName  string `json:"part_name,omitempty"`
	PartUUID  string `json:"part_uuid,omitempty"`
	PartType  string `json:"part_type,omitempty"`
	PartN     int    `json:"part_n,omitempty"`
	FS        string `json:"fs,omitempty"`
	Label     string `json:"label,omitempty"`
	UUID      string `json:"uuid,omitempty"`
	FSSize    uint64 `json:"fs_size,omitempty"` // only while mounted
	Avail     uint64 `json:"avail,omitempty"`
	// Mounts are the places where it is mounted; swap areas say [SWAP].
	Mounts []string `json:"mounts,omitempty"`
	// Fstab are the places that /etc/fstab names for it.
	Fstab []string `json:"fstab,omitempty"`
	// Group is the volume group it belongs to as a physical volume.
	Group    string  `json:"group,omitempty"`
	Children []*Node `json:"children,omitempty"`
}

// Group is a volume group of LVM.
type Group struct {
	Name    string   `json:"name"`
	Size    uint64   `json:"size"`
	Free    uint64   `json:"free"`
	Extent  uint64   `json:"extent"`
	Members []string `json:"members"` // paths
	Volumes []Volume `json:"volumes,omitempty"`
	// Missing is the number of members that are not there.
	Missing int `json:"missing,omitempty"`
}

// Volume is a logical volume.
type Volume struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Size   uint64 `json:"size"`
	Active bool   `json:"active"`
	// Pool is set if it is no volume to store files on, but holds others.
	Pool bool `json:"pool,omitempty"`
	// In is the pool that holds it, Origin the volume it is a snapshot of.
	In     string `json:"in,omitempty"`
	Origin string `json:"origin,omitempty"`
}

// Array is a RAID of the kernel.
type Array struct {
	Name    string   `json:"name"` // md0 or the name below /dev/md
	Path    string   `json:"path"`
	Dev     string   `json:"dev"` // the name that the kernel uses
	Level   string   `json:"level"`
	State   string   `json:"state"`
	Disks   int      `json:"disks"` // how many it should have
	Missing int      `json:"missing"`
	Size    uint64   `json:"size"`
	Members []Member `json:"members"`
	// Action is what the kernel does with it now, such as recover.
	Action  string `json:"action,omitempty"`
	Percent int    `json:"percent,omitempty"`
	UUID    string `json:"uuid,omitempty"`
}

// Gone is the state of a member that was unplugged or died.
const Gone = "gone"

// Member is a device of an Array.
type Member struct {
	Path  string `json:"path"`
	State string `json:"state"` // in_sync, faulty, spare ...
	// Offset is the space in front of the data.
	Offset uint64 `json:"offset,omitempty"`
}

// View is everything that stores data.
type View struct {
	Disks  []*Node `json:"disks"`
	Groups []Group `json:"groups,omitempty"`
	// Hidden is set if LVM is there, but its groups could not be read.
	Hidden bool    `json:"hidden,omitempty"`
	Arrays []Array `json:"arrays,omitempty"`
	Fstab  []Entry `json:"fstab"`
	// Tools lists the programs of Tools that are installed.
	Tools []string `json:"tools"`
	Notes []string `json:"notes,omitempty"`
}

// Tools maps the programs that DAST may need to their packages.
var Tools = map[string]string{
	"sfdisk": "fdisk", "wipefs": "util-linux", "mkfs.ext4": "e2fsprogs", "mkfs.xfs": "xfsprogs", "mkfs.btrfs": "btrfs-progs",
	"mkfs.vfat": "dosfstools", "mkfs.exfat": "exfatprogs", "mkfs.ntfs": "ntfs-3g", "lvm": "lvm2", "mdadm": "mdadm", "smartctl": "smartmontools",
}

// Has reports whether a program is installed.
func (v View) Has(tool string) bool { return slices.Contains(v.Tools, tool) }

type system struct {
	fs  fsx.FS
	run execx.Runner
}

func of(env *operation.Env) system { return system{env.FS, env.Run} }

// out runs a program that reads, with messages in English.
func (s system) out(ctx context.Context, name string, args ...string) (string, error) {
	r, err := s.run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: time.Minute})
	return r.Stdout, err
}

// do runs a program that changes something.
func (s system) do(ctx context.Context, name string, args ...string) error {
	_, err := s.run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: 30 * time.Minute})
	return err
}

// maybe is a string or number that can be null in the output of lsblk.
type raw struct {
	Name, KName, Path, Type                                                             string
	Size, FSSize, FSAvail                                                               json.Number
	Model, Serial, Tran, PTType, PartTypeName, PartLabel, PartUUID, FSType, Label, UUID *string
	Rota, RM, RO                                                                        bool
	Mountpoints                                                                         []*string
	Children                                                                            []raw
}

const columns = "NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,RM,RO,TRAN,PTTYPE,PARTTYPENAME,PARTLABEL,PARTUUID,FSTYPE,LABEL,UUID,FSSIZE,FSAVAIL,MOUNTPOINTS"

// Read examines all block devices.
func Read(ctx context.Context, run execx.Runner, f fsx.FS) (View, error) {
	s := system{f, run}
	var v View
	out, err := s.out(ctx, "lsblk", "--json", "--bytes", "--tree", "-o", columns)
	if err != nil {
		return v, err
	}
	if v.Disks, err = s.parse(out); err != nil {
		return v, err
	}
	if v.Fstab, err = ReadFstab(f); err != nil {
		v.Notes = append(v.Notes, "/etc/fstab: "+err.Error())
	}
	for t := range Tools {
		if _, err := run.Look(t); err == nil {
			v.Tools = append(v.Tools, t)
		}
	}
	slices.Sort(v.Tools)
	v.Walk(func(n *Node, _ []*Node) {
		for _, e := range v.Fstab {
			if n.named(s.real(e.Spec)) {
				n.Fstab = append(n.Fstab, e.Target)
			}
		}
	})
	if v.Has("lvm") {
		if v.Groups, err = s.groups(ctx); err != nil {
			v.Hidden, v.Notes = true, append(v.Notes, "LVM: "+err.Error())
		}
	}
	for _, g := range v.Groups {
		for _, p := range g.Members {
			if n := v.Find(p); n != nil {
				n.Group = g.Name
			}
		}
	}
	v.Arrays = s.arrays()
	for _, a := range v.Arrays {
		for i, m := range a.Members { // the kernel calls a volume dm-0
			v.Walk(func(n *Node, _ []*Node) {
				if "/dev/"+n.KName == m.Path {
					a.Members[i].Path = n.Path
				}
			})
			if v.Find(a.Members[i].Path) == nil {
				a.Members[i].State = Gone // the kernel notices only when it writes
			}
		}
	}
	return v, nil
}

func (s system) parse(out string) ([]*Node, error) {
	var top struct{ Blockdevices []raw }
	d := json.NewDecoder(strings.NewReader(out))
	d.UseNumber()
	if err := d.Decode(&top); err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	num := func(n json.Number) uint64 { u, _ := strconv.ParseUint(n.String(), 10, 64); return u }
	known := map[string]*Node{} // a mirror is listed below each of its disks
	var conv func(r raw) *Node
	conv = func(r raw) *Node {
		if n, ok := known[r.Path]; ok {
			return n
		}
		n := &Node{Name: r.Name, KName: r.KName, Path: r.Path, Type: r.Type, Size: num(r.Size), Model: str(r.Model), Serial: str(r.Serial),
			Bus: str(r.Tran), Spins: r.Rota, Removable: r.RM || str(r.Tran) == "usb", ReadOnly: r.RO, Table: str(r.PTType), PartName: str(r.PartLabel), PartUUID: str(r.PartUUID), PartType: str(r.PartTypeName),
			FS: str(r.FSType), Label: str(r.Label), UUID: str(r.UUID), FSSize: num(r.FSSize), Avail: num(r.FSAvail)}
		n.PartN, _ = strconv.Atoi(s.fs.ReadString("/sys/class/block/" + n.KName + "/partition"))
		for _, m := range r.Mountpoints {
			if m != nil {
				n.Mounts = append(n.Mounts, *m)
			}
		}
		known[r.Path] = n
		for _, c := range r.Children {
			n.Children = append(n.Children, conv(c))
		}
		return n
	}
	var l []*Node
	for _, r := range top.Blockdevices {
		// Images that snap packages mount are no disks of the computer.
		if r.Type == "loop" || r.Type == "rom" || strings.HasPrefix(r.KName, "zram") || strings.HasPrefix(r.KName, "ram") || num(r.Size) == 0 || strings.HasPrefix(r.KName, "fd") {
			continue
		}
		l = append(l, conv(r))
	}
	return l, nil
}

// real follows a link such as /dev/disk/by-id/... to the device.
func (s system) real(spec string) string {
	if strings.HasPrefix(spec, "/dev/") {
		if l, err := s.fs.Readlink(spec); err == nil {
			return path.Join("/dev", path.Base(l))
		}
	}
	return spec
}

// named reports whether spec, as in /etc/fstab, means this device.
func (n *Node) named(spec string) bool {
	if k, v, ok := strings.Cut(spec, "="); ok {
		v = strings.Trim(v, `"`)
		switch k {
		case "UUID":
			return n.UUID != "" && strings.EqualFold(v, n.UUID)
		case "LABEL":
			return n.Label != "" && v == n.Label
		case "PARTUUID":
			return n.PartUUID != "" && strings.EqualFold(v, n.PartUUID)
		case "PARTLABEL":
			return n.PartName != "" && v == n.PartName
		}
		return false
	}
	return spec == n.Path || spec == "/dev/"+n.KName || n.UUID != "" && spec == "/dev/disk/by-uuid/"+n.UUID
}

// Walk calls f for every device once, with the devices it is built on.
func (v View) Walk(f func(n *Node, above []*Node)) {
	seen := map[*Node]bool{}
	var walk func(n *Node, above []*Node)
	walk = func(n *Node, above []*Node) {
		if seen[n] {
			return
		}
		seen[n] = true
		f(n, above)
		for _, c := range n.Children {
			walk(c, append(slices.Clone(above), n))
		}
	}
	for _, d := range v.Disks {
		walk(d, nil)
	}
}

// Find returns the device with a path, or nil.
func (v View) Find(p string) (found *Node) {
	v.Walk(func(n *Node, _ []*Node) {
		if n.Path == p || "/dev/"+n.KName == p {
			found = n
		}
	})
	return
}

// DiskOf returns the disk that a partition is on, or the device itself.
func (v View) DiskOf(p string) (disk *Node) {
	v.Walk(func(n *Node, above []*Node) {
		if n.Path != p {
			return
		}
		disk = n
		if n.Type == "part" && len(above) > 0 {
			disk = above[len(above)-1]
		}
	})
	return
}

// Uses returns why a device must not be overwritten, or nothing. It looks at
// everything that is built on it.
func (v View) Uses(n *Node) (why []string) {
	add := func(format string, a ...any) {
		if s := fmt.Sprintf(format, a...); !slices.Contains(why, s) {
			why = append(why, s)
		}
	}
	if n.ReadOnly {
		add("%s can only be read", n.Path)
	}
	var walk func(x *Node)
	walk = func(x *Node) {
		for _, m := range x.Mounts {
			if m == "[SWAP]" {
				add("%s is in use as swap space", x.Path)
			} else {
				add("%s is in use at %s", x.Path, m)
			}
		}
		for _, t := range x.Fstab {
			add("/etc/fstab uses %s for %s", x.Path, t)
		}
		if x.Group != "" {
			add("%s belongs to the volume group %s", x.Path, x.Group)
		} else if x.FS == "LVM2_member" && v.Hidden {
			add("%s belongs to LVM, which could not be read", x.Path)
		}
		if x.FS == "zfs_member" {
			add("%s belongs to ZFS, which DAST does not change", x.Path)
		}
		// One Btrfs can be on several devices, but only one shows the mount.
		if x.FS == "btrfs" && len(x.Mounts) == 0 && x.UUID != "" {
			v.Walk(func(o *Node, _ []*Node) {
				if o != x && o.UUID == x.UUID && len(o.Mounts) > 0 {
					add("%s is part of the filesystem at %s", x.Path, o.Mounts[0])
				}
			})
		}
		for _, a := range v.Arrays {
			for _, m := range a.Members {
				if m.Path == x.Path {
					add("%s belongs to the RAID %s", x.Path, a.Name)
				}
			}
		}
		for _, c := range x.Children {
			if c.Type != "part" {
				add("%s is built on %s", c.Path, x.Path)
			}
			walk(c)
		}
	}
	walk(n)
	return
}

// System returns the place of the running system that is on this disk, or "".
func (v View) System(n *Node) (place string) {
	var walk func(x *Node)
	walk = func(x *Node) {
		for _, m := range x.Mounts {
			if slices.Contains([]string{"/", "/boot", "/boot/efi", "/usr", "/var", "/home"}, m) && (place == "" || len(m) < len(place)) {
				place = m
			}
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(n)
	return
}

// Free returns why a device may not be changed as an error.
func (v View) Free(n *Node) error {
	if p := v.System(n); p != "" {
		return fmt.Errorf("%s holds %s of the running system. DAST never changes such a disk", n.Path, p)
	}
	if why := v.Uses(n); len(why) > 0 {
		return fmt.Errorf("%s. DAST changes only what is not in use", strings.Join(why, "; "))
	}
	return nil
}

// Content describes what is on a device now, for a person who is asked
// whether it may be lost.
func (v View) Content(n *Node) (out []string) {
	var walk func(x *Node)
	walk = func(x *Node) {
		s := x.Path + ", " + Size(x.Size)
		if x.FS != "" {
			s += ", " + x.FS
		}
		if x.Label != "" {
			s += ` "` + x.Label + `"`
		}
		if x.Table != "" && x.Type != "part" {
			s += fmt.Sprintf(", partition table %s with %d partitions", x.Table, len(x.Children))
		}
		if x.FS != "" || x.Table != "" || x != n {
			out = append(out, s)
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(n)
	return
}

// state fingerprints everything about a device that a plan depends on.
func (v View) state(n *Node) string {
	b, _ := json.Marshal(n)
	var m []map[string]any
	_ = json.Unmarshal([]byte("["+string(b)+"]"), &m)
	// Free space changes all the time.
	var strip func(x map[string]any)
	strip = func(x map[string]any) {
		delete(x, "avail")
		if l, ok := x["children"].([]any); ok {
			for _, c := range l {
				strip(c.(map[string]any))
			}
		}
	}
	strip(m[0])
	b, _ = json.Marshal(m)
	return string(b)
}

// --- LVM

func (s system) report(ctx context.Context, cmd, key, fields string) ([]map[string]string, error) {
	out, err := s.out(ctx, "lvm", cmd, "--reportformat", "json", "--units", "b", "--nosuffix", "-o", fields)
	if err != nil {
		return nil, err
	}
	var r struct {
		Report []map[string][]map[string]string
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		return nil, fmt.Errorf("%s: %w", cmd, err)
	}
	var l []map[string]string
	for _, x := range r.Report {
		l = append(l, x[key]...)
	}
	return l, nil
}

func (s system) groups(ctx context.Context) ([]Group, error) {
	num := func(v string) uint64 { n, _ := strconv.ParseUint(v, 10, 64); return n }
	vgs, err := s.report(ctx, "vgs", "vg", "vg_name,vg_size,vg_free,vg_extent_size,vg_missing_pv_count")
	if err != nil {
		return nil, err
	}
	pvs, err := s.report(ctx, "pvs", "pv", "pv_name,vg_name")
	if err != nil {
		return nil, err
	}
	lvs, err := s.report(ctx, "lvs", "lv", "lv_name,vg_name,lv_size,lv_path,lv_active,lv_layout,pool_lv,origin")
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, x := range vgs {
		g := Group{Name: x["vg_name"], Size: num(x["vg_size"]), Free: num(x["vg_free"]), Extent: num(x["vg_extent_size"]), Missing: int(num(x["vg_missing_pv_count"]))}
		for _, p := range pvs {
			if p["vg_name"] == g.Name {
				g.Members = append(g.Members, p["pv_name"])
			}
		}
		for _, l := range lvs {
			if l["vg_name"] == g.Name {
				g.Volumes = append(g.Volumes, Volume{Name: l["lv_name"], Path: l["lv_path"], Size: num(l["lv_size"]), Active: l["lv_active"] != "",
					Pool: strings.Contains(l["lv_layout"], "pool"), In: l["pool_lv"], Origin: l["origin"]})
			}
		}
		out = append(out, g)
	}
	return out, nil
}

// --- RAID

// arrays reads what the kernel says about its RAIDs.
func (s system) arrays() (out []Array) {
	num := func(p string) int { n, _ := strconv.Atoi(s.fs.ReadString(p)); return n }
	names := map[string]string{} // kernel name -> name below /dev/md
	for _, p := range s.fs.Glob("/dev/md/*") {
		if l, err := s.fs.Readlink(p); err == nil {
			names[path.Base(l)] = path.Base(p)
		}
	}
	for _, d := range s.fs.Glob("/sys/block/md*/md") {
		k := path.Base(path.Dir(d))
		a := Array{Name: k, Path: "/dev/" + k, Dev: "/dev/" + k, Level: s.fs.ReadString(d + "/level"), State: s.fs.ReadString(d + "/array_state"), Disks: num(d + "/raid_disks"),
			Missing: num(d + "/degraded"), Size: uint64(num("/sys/block/"+k+"/size")) * 512, UUID: s.fs.ReadString(d + "/uuid")}
		if a.Level == "" || a.State == "clear" {
			continue
		}
		if n := names[k]; n != "" {
			a.Name, a.Path = n, "/dev/md/"+n
		}
		if x := s.fs.ReadString(d + "/sync_action"); x != "idle" {
			a.Action = x
			var done, all uint64
			if _, err := fmt.Sscanf(s.fs.ReadString(d+"/sync_completed"), "%d / %d", &done, &all); err == nil && all > 0 {
				a.Percent = int(done * 100 / all)
			}
		}
		for _, m := range s.fs.Glob(d + "/dev-*") {
			a.Members = append(a.Members, Member{Path: "/dev/" + strings.TrimPrefix(path.Base(m), "dev-"), State: s.fs.ReadString(m + "/state"), Offset: uint64(num(m+"/offset")) * 512})
		}
		out = append(out, a)
	}
	return
}

// Array returns a RAID by its path or name.
func (v View) Array(name string) (Array, bool) {
	for _, a := range v.Arrays {
		if a.Path == name || a.Name == name || a.Dev == name {
			return a, true
		}
	}
	return Array{}, false
}

// Group returns a volume group.
func (v View) Group(name string) (Group, bool) {
	for _, g := range v.Groups {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// --- sizes

// Size writes a size as disks are sold and partitions are made: with binary
// units.
func Size(n uint64) string {
	f, i := float64(n), 0
	for f >= 1024 && i < 5 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %ciB", f, " KMGTP"[i])
}

var sizeRE = regexp.MustCompile(`^([0-9]+)(?:[.,]([0-9]))? ?([MGT])(?:I?B)?$`)

// ParseSize reads a size such as 500M, 20G or 1.5T. "all" means everything
// that is free and gives 0.
func ParseSize(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, "all") {
		return 0, nil
	}
	m := sizeRE.FindStringSubmatch(strings.ToUpper(s))
	if m == nil {
		return 0, errors.New("write a size such as 500M, 20G or 1.5T, or all for everything that is free")
	}
	unit := map[string]uint64{"M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m[3]]
	n, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		return 0, errors.New("this size is too large")
	}
	out := n * unit
	if m[2] != "" {
		t, _ := strconv.ParseUint(m[2], 10, 8)
		out += t * unit / 10
	}
	if out < 1<<20 {
		return 0, errors.New("the size must be at least 1M")
	}
	return out, nil
}

package virt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/storage"
	"github.com/germanloera/dast/internal/ui"
)

// Pool is a place for disks.
type Pool struct {
	UUID   string `json:"uuid"`
	Name   string `json:"name"`
	Type   string `json:"type"` // dir, fs, logical ...
	Path   string `json:"path,omitempty"`
	Source string `json:"source,omitempty"` // device or volume group
	Active bool   `json:"active,omitempty"`
	// Sizes are -1 if unknown.
	Capacity   int64 `json:"capacity"`
	Available  int64 `json:"available"`
	Autostart  bool  `json:"autostart,omitempty"`
	Persistent bool  `json:"persistent,omitempty"`

	def *node
}

// Usable tells whether DAST can put disks there.
func (p Pool) Usable() bool {
	return p.Active && slices.Contains([]string{DirPool, FSPool, LVMPool}, p.Type)
}

// Types of pools that DAST makes.
const (
	DirPool = "dir"
	FSPool  = "fs"
	LVMPool = "logical"
)

// Volume is a disk in a pool.
type Volume struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Format  string `json:"format,omitempty"`
	Size    int64  `json:"size"`
	Used    int64  `json:"used"`
	Backing string `json:"backing,omitempty"`
	// Users are machines that need it, also through another volume.
	Users []string `json:"users,omitempty"`
	// Trouble says why it cannot be read.
	Trouble string `json:"trouble,omitempty"`
}

func pool(n *node) Pool {
	p := Pool{def: n, UUID: n.value("uuid"), Name: n.value("name"), Type: clean(n.get("type")), Path: n.value("target/path"),
		Capacity: size(n.at("capacity")), Available: size(n.at("available")), Persistent: true}
	if p.Type == LVMPool {
		p.Source = n.value("source/name")
	} else {
		p.Source = n.at("source/device").get("path")
	}
	return p
}

func (c client) pools(ctx context.Context) (out []Pool, err error) {
	all, err := c.set(ctx, "pool-list", "--all", "--uuid")
	if err != nil {
		return nil, err
	}
	flags := map[string]map[string]bool{}
	for k, a := range map[string][]string{"on": {"pool-list", "--uuid"}, "auto": {"pool-list", "--all", "--uuid", "--autostart"}, "stays": {"pool-list", "--all", "--uuid", "--persistent"}} {
		if flags[k], err = c.set(ctx, a...); err != nil {
			return nil, err
		}
	}
	for id := range all {
		n, err := c.xml(ctx, "pool-dumpxml", "--pool", id)
		if missing(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		p := pool(n)
		p.Active, p.Autostart, p.Persistent = flags["on"][id], flags["auto"][id], flags["stays"][id]
		if !p.Active {
			p.Capacity, p.Available = -1, -1
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Pool) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Pool returns a pool by its UUID.
func (v View) Pool(uuid string) (Pool, bool) {
	i := slices.IndexFunc(v.Pools, func(p Pool) bool { return p.UUID == uuid })
	if i < 0 {
		return Pool{}, false
	}
	return v.Pools[i], true
}

// poolNamed finds a pool where disks can be put. Its sizes are fresh.
func (c client) poolNamed(ctx context.Context, name string) (Pool, error) {
	l, err := c.pools(ctx)
	if err != nil {
		return Pool{}, err
	}
	i := slices.IndexFunc(l, func(p Pool) bool { return p.Name == name })
	switch {
	case i < 0:
		return Pool{}, fmt.Errorf("there is no storage pool %q", cut(clean(name), 60))
	case !l[i].Active:
		return Pool{}, fmt.Errorf("the storage pool %s is switched off", l[i].Name)
	case !l[i].Usable():
		return Pool{}, fmt.Errorf("DAST cannot make disks in the pool %s of the type %s", l[i].Name, l[i].Type)
	}
	if err := c.do(ctx, "pool-refresh", "--pool", l[i].UUID); err != nil {
		return Pool{}, err
	}
	n, err := c.xml(ctx, "pool-dumpxml", "--pool", l[i].UUID)
	if err != nil {
		return Pool{}, err
	}
	p := pool(n)
	p.Active = true
	return p, nil
}

// volumeLine splits a line "name   path". Both may hold spaces, but the path
// ends with the name.
func volumeLine(l string) (name, file string, ok bool) {
	l = strings.TrimRight(l, " ")
	for i := 1; i < len(l); i++ {
		if l[i] != '/' || l[i-1] != ' ' {
			continue
		}
		name, file = strings.TrimSpace(l[:i]), l[i:]
		if name != "" && strings.HasSuffix(file, "/"+name) {
			return name, file, true
		}
	}
	return "", "", false
}

func (c client) volumes(ctx context.Context, p Pool) (out []Volume, err error) {
	s, err := c.out(ctx, "vol-list", "--pool", p.UUID)
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		name, file, ok := volumeLine(l)
		if !ok {
			return nil, fmt.Errorf("libvirt lists a disk that DAST does not understand: %q", cut(clean(l), 200))
		}
		v := Volume{Name: name, Path: file, Size: -1, Used: -1}
		n, err := c.xml(ctx, "vol-dumpxml", "--pool", p.UUID, "--vol", name)
		if err != nil {
			v.Trouble = err.Error()
		} else {
			v.Format, v.Size, v.Used, v.Backing = clean(n.at("target/format").get("type")), size(n.at("capacity")), size(n.at("allocation")), n.value("backingStore/path")
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b Volume) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// PoolParams names a pool.
type PoolParams struct {
	UUID string `json:"uuid"`
}

// poolDetails lists the volumes with their users.
func poolDetails(ctx context.Context, env *operation.Env, p PoolParams) (any, error) {
	c, err := connect(ctx, env)
	if err != nil {
		return nil, err
	}
	l, err := c.pools(ctx)
	if err != nil {
		return nil, err
	}
	x, ok := View{Pools: l}.Pool(p.UUID)
	switch {
	case !ok:
		return nil, errors.New("this storage pool does not exist any more")
	case !x.Active:
		return nil, errors.New("the storage pool is switched off")
	}
	// Files can come and go without libvirt.
	if err := c.do(ctx, "pool-refresh", "--pool", x.UUID); err != nil {
		return nil, err
	}
	vols, err := c.volumes(ctx, x)
	if err != nil {
		return nil, err
	}
	uses, uerr := c.uses(ctx)
	for i := range vols {
		vols[i].Users = uses.of(env.FS, vols[i].Path, "")
		if uerr != nil {
			vols[i].Users = append(vols[i].Users, "perhaps others, which DAST cannot tell")
		}
	}
	return vols, nil
}

// --- who uses a file

// use is a file or device that something needs.
type use struct {
	who, uuid, path string
	// id is the inode or the number of the device, so that links and second
	// names are noticed.
	id string
	// writes is set if the machine changes the file.
	writes bool
}

type uses struct {
	list []use
	fs   fsx.FS
}

// identity tells whether two paths are the same file or the same device.
func identity(f fsx.FS, p string) (string, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(f.Host(p), &st); err != nil {
		return "", err
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFBLK {
		return fmt.Sprintf("device %d", st.Rdev), nil
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
}

func allocated(st fs.FileInfo) int64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Blocks * 512
	}
	return st.Size()
}

// add notes a file and everything that it is based on. A file that cannot be
// examined is an error: it might need others.
func (u *uses) add(ctx context.Context, c client, who, uuid, p, format string, writes bool) error {
	id, err := identity(u.fs, p)
	if errors.Is(err, fs.ErrNotExist) {
		u.list = append(u.list, use{who, uuid, path.Clean(p), "", writes})
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	u.list = append(u.list, use{who, uuid, path.Clean(p), id, writes})
	chain, err := c.chain(ctx, p, format)
	if err != nil {
		return err
	}
	for _, b := range chain[1:] {
		x := use{who: who, uuid: uuid, path: path.Clean(b.File)}
		x.id, _ = identity(u.fs, b.File)
		u.list = append(u.list, x)
	}
	return nil
}

// uses collects what all machines need, including those that are switched off,
// those of single users, and what snapshots point to.
func (c client) uses(ctx context.Context) (u uses, err error) {
	u.fs = c.env.FS
	ms, err := c.machines(ctx)
	if err != nil {
		return u, err
	}
	var errs []error
	note := func(who, uuid string, n *node) {
		for _, d := range config(n).Disks {
			p := d.Path
			if d.Type == "volume" && d.Volume != "" {
				s, err := c.out(ctx, "vol-path", "--pool", d.Pool, "--vol", d.Volume)
				if err != nil {
					errs = append(errs, fmt.Errorf("the disk %s of %s: %w", d.Target, who, err))
					continue
				}
				p = strings.TrimSpace(s)
			}
			if path.IsAbs(p) {
				errs = append(errs, u.add(ctx, c, who, uuid, p, d.Format, d.Writable()))
			}
		}
		for _, x := range []string{"os/nvram", "os/loader", "os/kernel", "os/initrd"} {
			if p := n.value(x); path.IsAbs(p) {
				id, _ := identity(u.fs, p)
				u.list = append(u.list, use{who, uuid, path.Clean(p), id, x == "os/nvram"})
			}
		}
	}
	for _, m := range ms {
		note(m.Name, m.UUID, m.def)
		if m.live != nil {
			note(m.Name, m.UUID, m.live)
		}
		if m.Snapshots == 0 {
			continue
		}
		l, err := c.snapshots(ctx, m.UUID)
		errs = append(errs, err)
		for _, s := range l {
			for _, f := range s.files {
				errs = append(errs, u.add(ctx, c, "the snapshot "+s.Name+" of "+m.Name, m.UUID, f, "", false))
			}
		}
	}
	l, err := session(c.env)
	errs = append(errs, err)
	for _, o := range l {
		note(clean(o.def.value("name"))+" of the user "+o.user, "", o.def)
	}
	return u, errors.Join(errs...)
}

// of names who needs a file. The machine with the UUID except is left out.
func (u uses) of(f fsx.FS, p, except string) (out []string) {
	id, _ := identity(f, p)
	for _, x := range u.list {
		if (x.path == path.Clean(p) || id != "" && x.id == id) && (except == "" || x.uuid != except) {
			out = addOnce(out, clean(x.who))
		}
	}
	return
}

// open finds running programs that have a file open, such as a QEMU that
// somebody started by hand.
func openBy(f fsx.FS, p string) (out []string) {
	id, err := identity(f, p)
	if err != nil {
		return nil
	}
	for _, l := range f.Glob("/proc/[0-9]*/fd/*") {
		if x, err := identity(f, l); err == nil && x == id {
			out = addOnce(out, clean(f.ReadString(path.Join(path.Dir(path.Dir(l)), "comm"))))
		}
	}
	return
}

// --- files of disks

// image is what qemu-img says about a file.
type image struct {
	File     string `json:"filename"`
	Format   string `json:"format"`
	Size     int64  `json:"virtual-size"`
	Used     int64  `json:"actual-size"`
	Backing  string `json:"full-backing-filename"`
	Specific struct {
		Data struct {
			File string `json:"data-file"`
		} `json:"data"`
	} `json:"format-specific"`
	Snapshots []struct {
		Name string `json:"name"`
	} `json:"snapshots"`
	Encrypted bool `json:"encrypted"`
}

func (c client) img(ctx context.Context, args ...string) (string, error) {
	r, err := c.env.Run.Run(ctx, execx.Cmd{Name: "qemu-img", Args: args, Timeout: time.Minute})
	if err != nil {
		var e *execx.ExitError
		if errors.As(err, &e) {
			err = errors.New(strings.ReplaceAll(cut(clean(strings.TrimSpace(e.Stderr)), 500), "qemu-img: ", ""))
		}
		return "", err
	}
	return r.Stdout, nil
}

// chain examines a disk and what it is based on. With a format, the beginning
// of the disk, which a machine can write, is not trusted to tell one.
func (c client) chain(ctx context.Context, p, format string) (out []image, err error) {
	a := []string{"info", "-U", "--backing-chain", "--output=json"}
	if slices.Contains([]string{"raw", "qcow2", "qed", "vmdk", "vdi", "vpc", "vhdx"}, format) {
		a = append(a, "-f", format)
	}
	s, err := c.img(ctx, append(a, "--", p)...)
	if err == nil {
		err = json.Unmarshal([]byte(s), &out)
	}
	if err == nil && len(out) == 0 {
		err = errors.New("no answer")
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be examined: %w", p, err)
	}
	for i := range out {
		if f := out[i].Specific.Data.File; f != "" {
			return nil, fmt.Errorf("%s keeps its data in another file (%s), which DAST does not handle", p, f)
		}
	}
	return out, nil
}

// copyDisk copies what a disk holds into an existing volume. Both formats are
// named, so that the content of a raw disk cannot pretend to be something else.
func (c client) copyDisk(ctx context.Context, from, format, to, toFormat string) error {
	_, err := c.env.Run.Run(ctx, execx.Cmd{Name: "qemu-img", Args: []string{"convert", "-p", "-n", "-f", format, "-O", toFormat, "--", from, to}, Transaction: true, Progress: c.env.Progress})
	var e *execx.ExitError
	if errors.As(err, &e) {
		return fmt.Errorf("copying failed: %s", cut(clean(strings.TrimSpace(e.Stderr)), 500))
	}
	return err
}

// sameDisk compares what two disks hold.
func (c client) sameDisk(ctx context.Context, a, af, b, bf string) error {
	r, err := c.env.Run.Run(ctx, execx.Cmd{Name: "qemu-img", Args: []string{"compare", "-p", "-f", af, "-F", bf, "--", a, b}, Transaction: true, Progress: c.env.Progress})
	var e *execx.ExitError
	if errors.As(err, &e) {
		return fmt.Errorf("the copy differs from the original: %s", cut(clean(strings.TrimSpace(r.Stdout+e.Stderr)), 300))
	}
	return err
}

// made is a volume that this run has made.
type made struct {
	pool Pool
	name string
	path string
	id   string
}

// newVolume makes an empty disk. It fails if the name is taken, so what it
// returns belongs to this run.
func (c client) newVolume(ctx context.Context, p Pool, name, format string, bytes int64) (made, error) {
	m := made{pool: p, name: name}
	a := []string{"vol-create-as", "--pool", p.UUID, "--name", name, "--capacity", strconv.FormatInt(bytes, 10) + "B", "--format", format}
	if p.Type == LVMPool {
		a = a[:len(a)-2] // the volume itself is the disk
	}
	if _, err := c.run(ctx, call{args: a, limit: 10 * time.Minute, whole: true}); err != nil {
		// Nobody can tell whose disk it is if there is one now.
		if _, perr := c.out(context.WithoutCancel(ctx), "vol-path", "--pool", p.UUID, "--vol", name); perr == nil {
			err = fmt.Errorf("%w. There is a disk %s in the pool %s now, perhaps an unfinished one. Look at it before you delete it", err, name, p.Name)
		}
		return m, err
	}
	s, err := c.out(ctx, "vol-path", "--pool", p.UUID, "--vol", name)
	if err == nil {
		m.path = strings.TrimSpace(s)
		m.id, err = identity(c.env.FS, m.path)
	}
	if err != nil {
		return m, errors.Join(err, c.do(context.WithoutCancel(ctx), "vol-delete", "--pool", p.UUID, "--vol", name))
	}
	return m, nil
}

// remove deletes a volume of this run, and only that one.
func (c client) remove(ctx context.Context, m made) error {
	if m.path == "" {
		return nil // it was never made
	}
	id, err := identity(c.env.FS, m.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if id != m.id {
		return fmt.Errorf("%s was replaced by somebody else and stays", m.path)
	}
	_ = c.do(ctx, "pool-refresh", "--pool", m.pool.UUID)
	if err := c.do(ctx, "vol-delete", "--pool", m.pool.UUID, "--vol", m.name); err != nil {
		return err
	}
	if _, err := identity(c.env.FS, m.path); err == nil {
		return fmt.Errorf("%s is still there", m.path)
	}
	return nil
}

// taken tells whether a name is in use in a pool.
func (c client) taken(ctx context.Context, p Pool, name string) error {
	if err := ValidName(name); err != nil {
		return fmt.Errorf("name of the disk: %w", err)
	}
	if _, err := c.out(ctx, "vol-path", "--pool", p.UUID, "--vol", name); err == nil {
		return fmt.Errorf("there is already a disk %s in the pool %s", name, p.Name)
	} else if !missing(err) {
		return err
	}
	if p.Path != "" && p.Type != LVMPool {
		if _, err := c.env.FS.Lstat(path.Join(p.Path, name)); err == nil {
			return fmt.Errorf("there is already a file %s", path.Join(p.Path, name))
		}
	}
	return nil
}

// space is what is free in a directory.
func (c client) space(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(c.env.FS.Host(dir), &st); err != nil {
		return 0, fmt.Errorf("%s: %w", dir, err)
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// room compares what is wanted with what is free. A growing disk may promise
// more than there is, which is usual but risky.
func (p Pool) room(t *task, what string, now, later int64) error {
	if now > p.Available {
		return fmt.Errorf("%s needs %s, but only %s are free in the pool %s", what, ui.Bytes(uint64(now)), ui.Bytes(uint64(max(0, p.Available))), p.Name)
	}
	if later > now {
		// What is free moves while somebody reads the plan, so it decides nothing here.
		t.warn("%s can grow to %s. When the pool %s is full before that, the machine stops", what, ui.Bytes(uint64(later)), p.Name)
	}
	return nil
}

// --- may QEMU read it?

// qemuUser is the account that runs the machines.
func qemuUser(f fsx.FS) string {
	for _, l := range strings.Split(f.ReadString("/etc/libvirt/qemu.conf"), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "user" {
			return strings.TrimPrefix(strings.Trim(strings.TrimSpace(v), `"`), "+")
		}
	}
	return "libvirt-qemu"
}

// reachable makes sure that QEMU gets to a file. Libvirt lends it the file
// itself, but not the directories above. The kernel answers, so access lists
// count as well.
func reachable(ctx context.Context, env *operation.Env, p string) error {
	real, err := filepath.EvalSymlinks(env.FS.Host(p))
	if err != nil {
		return err
	}
	u := qemuUser(env.FS)
	if u == "root" || u == "0" {
		return nil
	}
	dir := filepath.Dir(real)
	_, err = env.Run.Run(ctx, execx.Cmd{Name: "setpriv", Args: []string{"--reuid", u, "--regid", u, "--init-groups", "--", "/usr/bin/test", "-x", dir}})
	var e *execx.ExitError
	if errors.As(err, &e) && e.Code == 1 {
		return fmt.Errorf("QEMU runs as the user %s, who may not enter %s. Copy the file into a storage pool (Storage, Copy a file into the pool), or let others enter the directory", u, dir)
	}
	return err
}

// real follows links. What cannot be followed stays.
func real(f fsx.FS, p string) string {
	host, err := filepath.EvalSymlinks(f.Host(p))
	if err != nil {
		return path.Clean(p)
	}
	return path.Join("/", strings.TrimPrefix(host, strings.TrimSuffix(f.Host("/"), "/")))
}

// source checks a file that a machine will use and returns its real path. The
// answer also tells what is in it.
func (c client) source(ctx context.Context, p string) (string, image, error) {
	var i image
	if !path.IsAbs(p) || strings.ContainsAny(p, "\n\x00") || len(p) > 1000 {
		return "", i, fmt.Errorf("%q is not a full path", cut(clean(p), 100))
	}
	if _, err := c.env.FS.Stat(p); err != nil {
		return "", i, fmt.Errorf("%s cannot be used: %w", clean(p), errors.Unwrap(err))
	}
	real := real(c.env.FS, p)
	st, err := c.env.FS.Stat(real)
	if err != nil {
		return "", i, err
	}
	if !st.Mode().IsRegular() && st.Mode()&fs.ModeDevice == 0 || st.Mode()&fs.ModeCharDevice != 0 {
		return "", i, fmt.Errorf("%s is neither a file nor a disk", p)
	}
	for _, d := range []string{"/etc", "/boot", "/proc", "/sys", "/run", "/root", "/usr/bin", "/usr/sbin", "/usr/lib", "/var/lib/dast", "/var/lib/dpkg"} {
		if strings.HasPrefix(real, d+"/") {
			return "", i, fmt.Errorf("%s is in a system directory and not used for machines", real)
		}
	}
	l, err := c.chain(ctx, real, "")
	if err != nil {
		return "", i, err
	}
	if l[0].Encrypted {
		return "", i, fmt.Errorf("%s is encrypted, which DAST does not handle", p)
	}
	return real, l[0], nil
}

// seen binds a plan to a file, so that it cannot be swapped afterwards.
func (c client) seen(p string) string {
	id, err := identity(c.env.FS, p)
	if err != nil {
		return err.Error()
	}
	st, err := c.env.FS.Stat(p)
	if err != nil || st.Mode()&fs.ModeDevice != 0 {
		return p + " " + id
	}
	return fmt.Sprintf("%s %s %d %d", p, id, st.Size(), st.ModTime().UnixNano())
}

// --- changes of pools

// PoolChange describes a change of a pool.
type PoolChange struct {
	Action string `json:"action"`
	UUID   string `json:"uuid,omitempty"`
	// The others count only for Create.
	Name   string `json:"name,omitempty"`
	Type   string `json:"type,omitempty"`
	Path   string `json:"path,omitempty"`
	Source string `json:"source,omitempty"`
}

func changePool(ctx context.Context, env *operation.Env, t *task, p PoolChange) error {
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	l, err := c.pools(ctx)
	if err != nil {
		return err
	}
	if p.Action == Create {
		return makePool(ctx, env, t, c, l, p)
	}
	x, ok := View{Pools: l}.Pool(p.UUID)
	if !ok {
		return errors.New("this storage pool does not exist any more")
	}
	if !x.Persistent {
		return errors.New("this pool exists only while it runs. DAST did not make it and does not change it")
	}
	ms, err := c.machines(ctx)
	if err != nil {
		return err
	}
	// Sizes move by themselves.
	fixed := func(x Pool) string {
		n := x.def.clone()
		for _, s := range []string{"capacity", "allocation", "available"} {
			n.drop(s, nil)
		}
		if t := n.at("target"); t != nil {
			t.drop("permissions", nil)
		}
		return fmt.Sprint(x.Active, x.Autostart, n.canon())
	}
	t.state(fixed(x))
	read := func(ctx context.Context) (Pool, bool, error) {
		l, err := c.pools(ctx)
		y, ok := View{Pools: l}.Pool(x.UUID)
		return y, ok, err
	}
	t.same = func(ctx context.Context) error {
		y, ok, err := read(ctx)
		if err == nil && (!ok || y.Active != x.Active || y.Autostart != x.Autostart || y.Path != x.Path || y.Source != x.Source) {
			err = errors.New("the pool is not as it was before")
		}
		return err
	}
	want := func(f func(Pool) bool) {
		t.verify = func(ctx context.Context) error {
			y, ok, err := read(ctx)
			if err == nil && (!ok || !f(y)) {
				err = errors.New("the pool does not have the wanted state")
			}
			return err
		}
	}
	on := func(ctx context.Context) error { return c.do(ctx, "pool-start", "--pool", x.UUID) }
	off := func(ctx context.Context) error { return c.do(ctx, "pool-destroy", "--pool", x.UUID) }
	auto := func(b bool) func(context.Context) error {
		return func(ctx context.Context) error {
			a := []string{"pool-autostart", "--pool", x.UUID}
			if !b {
				a = append(a, "--disable")
			}
			return c.do(ctx, a...)
		}
	}
	stopped := func(undoable bool) error {
		if l := x.users(ms); len(l) > 0 {
			return fmt.Errorf("these running machines have disks there: %s. Switch them off first", strings.Join(l, ", "))
		}
		switch x.Type {
		case FSPool:
			t.change(x.Path, "unmount", "%s", x.Source)
		case LVMPool:
			t.warn("libvirt switches off the whole volume group %s. This fails if one of its volumes is in use", x.Source)
		}
		t.step("stop the pool", off, func(ctx context.Context) error {
			if y, _, err := read(ctx); err != nil || y.Active {
				return err
			}
			return on(ctx)
		})
		return nil
	}
	subject := "storage pool " + x.Name
	t.plan.Undo = "the pool returns to its old state"
	switch p.Action {
	case Start:
		if t.plan.Nothing = x.Active; x.Active {
			return nil
		}
		t.plan.Summary = "Start the storage pool " + x.Name
		t.change(subject, "start", "%s", x.Path)
		t.step("start the pool", on, func(ctx context.Context) error {
			if y, _, err := read(ctx); err != nil || !y.Active {
				return err
			}
			return off(ctx)
		})
		want(func(y Pool) bool { return y.Active })
	case Stop:
		if t.plan.Nothing = !x.Active; !x.Active {
			return nil
		}
		if x.Type == LVMPool {
			if err := idle(ctx, env, x.Source); err != nil {
				return err
			}
		}
		t.plan.Summary = "Switch off the storage pool " + x.Name
		t.change(subject, "stop", "its disks stay, but machines with disks there may not start")
		if err := stopped(true); err != nil {
			return err
		}
		want(func(y Pool) bool { return !y.Active })
	case Auto, Manual:
		b := p.Action == Auto
		if t.plan.Nothing = x.Autostart == b; t.plan.Nothing {
			return nil
		}
		t.plan.Summary = map[bool]string{true: "Start the storage pool " + x.Name + " with the computer", false: "Do not start the storage pool " + x.Name + " with the computer"}[b]
		t.change(subject, map[bool]string{true: "starts with the computer", false: "only by hand"}[b], "")
		t.step("set the start", auto(b), auto(!b))
		want(func(y Pool) bool { return y.Autostart == b })
	case Remove:
		if x.Active && x.Type == LVMPool {
			if err := idle(ctx, env, x.Source); err != nil {
				return err
			}
		}
		t.plan.Summary = "Remove the storage pool " + x.Name + " from the list"
		t.change(subject, "remove", "all disks in %s stay", orElse(x.Path, x.Source))
		t.plan.Files = []operation.FileChange{{Path: path.Join(poolDir, x.Name+".xml"), Action: "delete"}}
		t.plan.Undo = "the pool is added again as it was"
		if x.Active {
			if err := stopped(true); err != nil {
				return err
			}
		}
		text := x.def.String()
		t.step("remove the definition", func(ctx context.Context) error { return c.do(ctx, "pool-undefine", "--pool", x.UUID) }, func(ctx context.Context) error {
			if _, ok, err := read(ctx); err != nil || ok {
				return err
			}
			err := c.feed(ctx, text, "pool-define", "--file", input)
			if err == nil && x.Autostart {
				err = auto(true)(ctx)
			}
			return err
		})
		t.verify = func(ctx context.Context) error {
			if _, ok, err := read(ctx); err != nil || ok {
				return errors.Join(err, errors.New("the pool is still there"))
			}
			return nil
		}
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	return nil
}

// users lists running machines with disks in the pool.
func (p Pool) users(l []Machine) (out []string) {
	for _, m := range l {
		if m.Now == nil {
			continue
		}
		for _, d := range m.Now.Disks {
			if d.Pool == p.Name || p.Path != "" && strings.HasPrefix(d.Path, strings.TrimSuffix(p.Path, "/")+"/") {
				out = addOnce(out, m.Name)
			}
		}
	}
	return
}

// idle refuses to switch off a volume group with volumes in use.
func idle(ctx context.Context, env *operation.Env, group string) error {
	v, err := storage.Read(ctx, env.Run, env.FS)
	if err != nil {
		return fmt.Errorf("DAST cannot tell what uses the volume group %s: %w", group, err)
	}
	var busy []string
	v.Walk(func(n *storage.Node, _ []*storage.Node) {
		if n.Type == "lvm" && strings.HasPrefix(n.Path, "/dev/mapper/"+strings.ReplaceAll(group, "-", "--")+"-") && (len(n.Mounts) > 0 || len(n.Children) > 0) {
			busy = append(busy, n.Path)
		}
	})
	if len(busy) > 0 {
		return fmt.Errorf("volumes of %s are in use: %s", group, strings.Join(busy, ", "))
	}
	return nil
}

func makePool(ctx context.Context, env *operation.Env, t *task, c client, l []Pool, p PoolChange) error {
	if err := ValidName(p.Name); err != nil {
		return fmt.Errorf("name: %w", err)
	}
	if p.UUID != "" {
		return errors.New("a new pool gets its UUID from DAST")
	}
	for _, x := range l {
		if x.Name == p.Name {
			return fmt.Errorf("there is already a storage pool %s", p.Name)
		}
	}
	id := newUUID()
	n := elem("pool", "type", p.Type).with(elem("name").put(p.Name), elem("uuid").put(id))
	t.plan.Summary = "Make the storage pool " + p.Name
	t.state(p.Name)
	mkdir := ""
	switch p.Type {
	case DirPool, FSPool:
		dir, err := placeFor(env.FS, p.Path)
		if err != nil {
			return err
		}
		for _, x := range l {
			if a, b := strings.TrimSuffix(x.Path, "/")+"/", dir+"/"; x.Type != LVMPool && x.Path != "" && (strings.HasPrefix(a, b) || strings.HasPrefix(b, a)) {
				return fmt.Errorf("%s belongs to the storage pool %s already", x.Path, x.Name)
			}
		}
		if !env.FS.Exists(dir) {
			mkdir = dir
			t.change(dir, "create", "a directory that only root can look into")
		} else if p.Type == FSPool {
			if e, err := env.FS.ReadDir(dir); err != nil || len(e) > 0 {
				return errors.Join(err, fmt.Errorf("%s must be empty, because a disk is mounted there", dir))
			}
		}
		if p.Type == FSPool {
			src, err := unused(ctx, env, p.Source)
			if err != nil {
				return err
			}
			n.with(elem("source").with(elem("device", "path", src)))
			t.change(src, "mount", "at %s; what is on it stays", dir)
			t.state(src)
		} else if p.Source != "" {
			return errors.New("a directory needs no device")
		}
		n.with(elem("target").with(elem("path").put(dir)))
		t.change("storage pool "+p.Name, "create", "for disks in %s", dir)
	case LVMPool:
		if p.Path != "" {
			return errors.New("the place of a volume group is always /dev/NAME")
		}
		if h := lookHost(ctx, env); !h.LVM {
			return errors.New("libvirt cannot use volume groups here. Install the part for LVM first (Install more)")
		}
		v, err := storage.Read(ctx, env.Run, env.FS)
		if err != nil {
			return err
		}
		g, ok := v.Group(p.Source)
		if !ok {
			return fmt.Errorf("there is no volume group %q. Make one under Storage Management", cut(clean(p.Source), 60))
		}
		n.with(elem("source").with(elem("name").put(g.Name), elem("format", "type", "lvm2")), elem("target").with(elem("path").put("/dev/"+g.Name)))
		t.change("storage pool "+p.Name, "create", "each disk becomes a volume in %s", g.Name)
		t.state(g.Name)
		for _, x := range l {
			if x.Type == LVMPool && x.Source == g.Name {
				return fmt.Errorf("%s belongs to the storage pool %s already", g.Name, x.Name)
			}
		}
		if len(g.Volumes) > 0 {
			t.warn("%s has volumes already, which appear as disks in the pool", g.Name)
		}
	default:
		return fmt.Errorf("DAST makes pools of the types dir, fs and logical, not %q", cut(clean(p.Type), 20))
	}
	t.change("storage pool "+p.Name, "start", "now and with the computer")
	t.plan.Artifacts = []string{path.Join(poolDir, p.Name+".xml")}
	t.plan.Undo = "the pool is removed again"
	there := func(ctx context.Context) (Pool, bool, error) {
		l, err := c.pools(ctx)
		x, ok := View{Pools: l}.Pool(id)
		return x, ok, err
	}
	if mkdir != "" {
		var top string // the first directory that is missing
		for top = mkdir; !env.FS.Exists(path.Dir(top)); top = path.Dir(top) {
		}
		t.step("make the directory", func(context.Context) error { return env.FS.MkdirAll(mkdir, 0o711) }, func(context.Context) error {
			for d := mkdir; ; d = path.Dir(d) {
				if err := env.FS.Remove(d); err != nil {
					return err // not empty, so somebody else uses it
				}
				if d == top {
					return nil
				}
			}
		})
	}
	t.step("define the pool", func(ctx context.Context) error { return c.feed(ctx, n.String(), "pool-define", "--file", input) }, func(ctx context.Context) error {
		x, ok, err := there(ctx)
		if err != nil || !ok {
			return err
		}
		if x.Active {
			err = c.do(ctx, "pool-destroy", "--pool", id)
		}
		return errors.Join(err, c.do(ctx, "pool-undefine", "--pool", id))
	})
	t.step("start the pool", func(ctx context.Context) error { return c.do(ctx, "pool-start", "--pool", id) }, nil)
	t.step("start it with the computer", func(ctx context.Context) error { return c.do(ctx, "pool-autostart", "--pool", id) }, nil)
	t.verify = func(ctx context.Context) error {
		x, ok, err := there(ctx)
		if err == nil && (!ok || !x.Active || !x.Autostart) {
			err = errors.New("the pool does not run")
		}
		return err
	}
	t.same = func(ctx context.Context) error {
		if _, ok, err := there(ctx); err != nil || ok {
			return errors.Join(err, errors.New("the pool is still there"))
		}
		return nil
	}
	return nil
}

// placeFor checks a directory for disks.
func placeFor(f fsx.FS, p string) (string, error) {
	p = path.Clean(p)
	if !path.IsAbs(p) || strings.ContainsAny(p, "\n\x00") || len(p) > 500 {
		return "", errors.New("enter the full path of a directory, such as /srv/machines")
	}
	have := p
	for ; !f.Exists(have); have = path.Dir(have) {
		if _, err := f.Lstat(have); err == nil {
			return "", fmt.Errorf("the link %s leads nowhere", have)
		}
	}
	real := path.Join(real(f, have), strings.TrimPrefix(p, have))
	for _, d := range []string{"/etc", "/boot", "/proc", "/sys", "/dev", "/run", "/usr", "/bin", "/sbin", "/lib", "/root", "/tmp", "/var/tmp", "/var/lib/dast", "/var/lib/dpkg", "/var/lib/docker", "/var/log"} {
		if real == d || strings.HasPrefix(real, d+"/") {
			return "", fmt.Errorf("%s is not a place for disks", real)
		}
	}
	if slices.Contains([]string{"/", "/home", "/var", "/var/lib", "/srv", "/opt", "/mnt", "/media", "/var/lib/libvirt"}, real) {
		return "", fmt.Errorf("use a directory of its own, such as %s/machines", strings.TrimSuffix(real, "/"))
	}
	if err := f.CheckTrusted(have); err != nil {
		return "", err
	}
	return real, nil
}

// unused checks a device with a filesystem that a pool will mount.
func unused(ctx context.Context, env *operation.Env, dev string) (string, error) {
	v, err := storage.Read(ctx, env.Run, env.FS)
	if err != nil {
		return "", err
	}
	n := v.Find(dev)
	switch {
	case n == nil:
		return "", fmt.Errorf("there is no disk or partition %q", cut(clean(dev), 60))
	case n.FS == "" || n.Type == "disk" && len(n.Children) > 0:
		return "", fmt.Errorf("%s has no filesystem. Format it under Storage Management first", n.Path)
	}
	if l := v.Uses(n); len(l) > 0 {
		return "", fmt.Errorf("%s is in use: %s", n.Path, strings.Join(l, ", "))
	}
	if n.UUID == "" {
		return "", fmt.Errorf("the filesystem on %s has no UUID, so it could not be found again reliably", n.Path)
	}
	return "/dev/disk/by-uuid/" + n.UUID, nil
}

// --- changes of volumes

// VolumeParams describes a change of a disk that belongs to no machine yet.
type VolumeParams struct {
	Action string `json:"action"` // create, remove, grow or import
	Pool   string `json:"pool"`   // UUID
	Name   string `json:"name"`
	Size   int64  `json:"size,omitempty"`
	Format string `json:"format,omitempty"`
	From   string `json:"from,omitempty"` // file to copy
}

// More actions of volumes.
const (
	Grow   = "grow"
	Import = "import"
)

// validSize checks the size of a disk.
func validSize(n int64) error {
	if n < 1<<20 || n > 64<<40 || n%512 != 0 {
		return errors.New("the size of a disk must be from 1 MiB to 64 TiB")
	}
	return nil
}

// formatFor returns the format that a pool can keep.
func formatFor(p Pool, want string) (string, error) {
	switch {
	case p.Type == LVMPool && (want == "" || want == "raw"):
		return "raw", nil
	case p.Type == LVMPool:
		return "", fmt.Errorf("disks in %s are volumes of LVM, which have no format of their own (raw)", p.Name)
	case want == "qcow2" || want == "raw":
		return want, nil
	}
	return "", fmt.Errorf("a disk has the format qcow2 or raw, not %q", cut(clean(want), 20))
}

func changeVolume(ctx context.Context, env *operation.Env, t *task, p VolumeParams) error {
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	l, err := c.pools(ctx)
	if err != nil {
		return err
	}
	x, ok := View{Pools: l}.Pool(p.Pool)
	if !ok {
		return errors.New("this storage pool does not exist any more")
	}
	if x, err = c.poolNamed(ctx, x.Name); err != nil {
		return err
	}
	var new made
	switch p.Action {
	case Create:
		f, err := formatFor(x, p.Format)
		if err == nil {
			err = validSize(p.Size)
		}
		if err == nil {
			err = c.taken(ctx, x, p.Name)
		}
		if err == nil {
			err = x.room(t, "the disk", map[bool]int64{true: p.Size}[f == "raw"], p.Size)
		}
		if err != nil {
			return err
		}
		t.plan.Summary = "Make the disk " + p.Name
		t.change("disk "+p.Name, "create", "%s, %s, in the pool %s", ui.Bytes(uint64(p.Size)), f, x.Name)
		t.plan.Undo = "the disk is deleted again"
		t.step("make the disk", func(ctx context.Context) (err error) { new, err = c.newVolume(ctx, x, p.Name, f, p.Size); return }, func(ctx context.Context) error { return c.remove(ctx, new) })
		t.verify = func(ctx context.Context) error { return c.holds(ctx, new.path, f, p.Size) }
	case Import:
		real, i, err := c.source(ctx, p.From)
		if err != nil {
			return err
		}
		if i.Backing != "" {
			return fmt.Errorf("%s needs the file %s. DAST does not copy such a disk, because its content depends on a file chosen by whoever made it", p.From, i.Backing)
		}
		f := p.Format
		if f == "" && x.Type != LVMPool {
			if f = "raw"; i.Format != "raw" {
				f = "qcow2"
			}
		}
		if f, err = formatFor(x, f); err == nil {
			err = c.taken(ctx, x, p.Name)
		}
		if err == nil {
			err = x.room(t, "the copy", map[bool]int64{true: i.Size, false: i.Used}[f == "raw"], i.Size)
		}
		if err != nil {
			return err
		}
		t.plan.Summary = "Copy " + p.From + " into the pool " + x.Name
		t.change("disk "+p.Name, "create", "%s, %s, a copy of %s (%s)", ui.Bytes(uint64(i.Size)), f, real, i.Format)
		t.state(c.seen(real))
		t.plan.Undo = "the copy is deleted again"
		bytes := (i.Size + 511) / 512 * 512
		t.step("make the disk", func(ctx context.Context) (err error) { new, err = c.newVolume(ctx, x, p.Name, f, bytes); return }, func(ctx context.Context) error { return c.remove(ctx, new) })
		t.step("copy the content", func(ctx context.Context) error { return c.copyDisk(ctx, real, i.Format, new.path, f) }, nil)
		t.verify = func(ctx context.Context) error {
			if err := c.sameDisk(ctx, real, i.Format, new.path, f); err != nil {
				return err
			}
			return c.do(ctx, "pool-refresh", "--pool", x.UUID)
		}
	case Grow, Remove:
		l, err := c.volumes(ctx, x)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(l, func(v Volume) bool { return v.Name == p.Name })
		if i < 0 {
			return errors.New("this disk does not exist any more")
		}
		v := l[i]
		if err := c.free(ctx, v.Path, Machine{}); err != nil {
			return err
		}
		t.state(c.seen(v.Path))
		if p.Action == Grow {
			return c.growVolume(ctx, t, x, v, p.Size)
		}
		t.plan.Summary = "Delete the disk " + v.Name
		t.change("disk "+v.Name, "delete", "%s with everything on it, %s", v.Path, ui.Bytes(uint64(max(0, v.Size))))
		if i, err := c.chain(ctx, v.Path, v.Format); err == nil && len(i[0].Snapshots) > 0 {
			t.change("disk "+v.Name, "delete", "also %s in it", plural(len(i[0].Snapshots), "snapshot", "snapshots"))
		}
		t.destroys(v.Name, "what is on the disk is lost")
		id, err := identity(env.FS, v.Path)
		if err != nil {
			return err
		}
		t.step("delete "+v.Path, func(ctx context.Context) error { return c.remove(ctx, made{x, v.Name, v.Path, id}) }, nil)
		t.verify = func(context.Context) error { return gone(env.FS, v.Path) }
		return nil
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	t.same = func(ctx context.Context) error { return c.taken(ctx, x, p.Name) }
	return nil
}

func gone(f fsx.FS, p string) error {
	if _, err := f.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(err, fmt.Errorf("%s is still there", p))
	}
	return nil
}

// holds checks format and size of a disk.
func (c client) holds(ctx context.Context, p, format string, bytes int64) error {
	l, err := c.chain(ctx, p, format)
	if err != nil {
		return err
	}
	// Volumes of LVM grow in steps of some MiB.
	if l[0].Format != format || l[0].Size < bytes || l[0].Size > bytes+64<<20 {
		return fmt.Errorf("%s is %s with %s, not %s with %s", p, l[0].Format, ui.Bytes(uint64(l[0].Size)), format, ui.Bytes(uint64(bytes)))
	}
	return nil
}

// free refuses a disk that anything else needs. One machine may have it; only
// if that one runs, its QEMU and not some other program has the disk open.
func (c client) free(ctx context.Context, p string, except Machine) error {
	u, err := c.uses(ctx)
	if l := u.of(c.env.FS, p, except.UUID); len(l) > 0 {
		return fmt.Errorf("%s is used by %s", p, strings.Join(l, ", "))
	}
	if err != nil {
		return fmt.Errorf("DAST cannot tell whether something else uses %s: %w", p, err)
	}
	if err := c.foundation(ctx, p); err != nil {
		return err
	}
	if l := openBy(c.env.FS, p); len(l) > 0 && (except.UUID == "" || !except.Active()) {
		return fmt.Errorf("%s is open in %s", p, strings.Join(l, ", "))
	}
	if st, err := c.env.FS.Stat(p); err == nil && st.Mode()&fs.ModeDevice != 0 {
		v, err := storage.Read(ctx, c.env.Run, c.env.FS)
		if err != nil {
			return err
		}
		n := v.Find(real(c.env.FS, p))
		if n == nil {
			return fmt.Errorf("%s is not among the disks of this computer", p)
		}
		return v.Free(n)
	}
	return nil
}

// foundation refuses a disk that another disk in a pool is based on, even if
// no machine uses that one.
func (c client) foundation(ctx context.Context, p string) error {
	id, _ := identity(c.env.FS, p)
	l, err := c.pools(ctx)
	if err != nil {
		return err
	}
	for _, x := range l {
		if !x.Active {
			continue
		}
		vols, err := c.volumes(ctx, x)
		if err != nil {
			return fmt.Errorf("DAST cannot tell which disks in %s depend on others: %w", x.Name, err)
		}
		for _, v := range vols {
			if v.Trouble != "" {
				return fmt.Errorf("DAST cannot tell whether %s depends on another disk: %s", v.Path, v.Trouble)
			}
			if v.Backing == "" {
				continue
			}
			b, _ := identity(c.env.FS, v.Backing)
			if path.Clean(v.Backing) == path.Clean(p) || id != "" && b == id {
				return fmt.Errorf("the disk %s is based on %s and would be useless without it", v.Path, p)
			}
		}
	}
	return nil
}

// growVolume makes a disk larger that no running machine uses.
func (c client) growVolume(ctx context.Context, t *task, x Pool, v Volume, bytes int64) error {
	if err := validSize(bytes); err != nil {
		return err
	}
	if bytes <= v.Size {
		return fmt.Errorf("%s has %s already. DAST only makes disks larger, because a smaller one would lose data", v.Name, ui.Bytes(uint64(max(0, v.Size))))
	}
	extra := bytes - v.Size
	if err := x.room(t, "the new part", map[bool]int64{true: extra}[v.Format != "qcow2"], extra); err != nil {
		return err
	}
	if i, err := c.chain(ctx, v.Path, v.Format); err != nil {
		return err
	} else if len(i[0].Snapshots) > 0 {
		return fmt.Errorf("%s has snapshots, which keep the old size. Delete them first", v.Name)
	}
	t.plan.Summary = "Enlarge the disk " + v.Name
	t.change("disk "+v.Name, "enlarge", "from %s to %s", ui.Bytes(uint64(v.Size)), ui.Bytes(uint64(bytes)))
	t.warn("the system in the machine has to enlarge its partition and filesystem itself")
	t.plan.NoUndo = "making a disk smaller again could destroy data"
	if x.Type == LVMPool {
		t.step("enlarge "+v.Path, func(ctx context.Context) error { return c.extend(ctx, x, v, bytes) }, nil)
	} else {
		a := []string{"vol-resize", "--pool", x.UUID, "--vol", v.Name, "--capacity", strconv.FormatInt(bytes, 10) + "B"}
		if v.Format == "raw" {
			a = append(a, "--allocate")
		}
		t.step("enlarge "+v.Path, func(ctx context.Context) error { return c.do(ctx, a...) }, nil)
	}
	t.verify = func(ctx context.Context) error {
		return c.holds(ctx, v.Path, orElse(map[bool]string{true: "raw"}[x.Type == LVMPool], v.Format), bytes)
	}
	return nil
}

// extend enlarges a logical volume, which libvirt cannot do itself.
func (c client) extend(ctx context.Context, p Pool, v Volume, bytes int64) error {
	if _, err := c.env.Run.Run(ctx, execx.Cmd{Name: "lvextend", Args: []string{"--size", strconv.FormatInt(bytes, 10) + "b", "--", p.Source + "/" + v.Name}}); err != nil {
		return err
	}
	return c.do(ctx, "pool-refresh", "--pool", p.UUID)
}

func chmod(f fsx.FS, p string, mode fs.FileMode) error { return os.Chmod(f.Host(p), mode) }

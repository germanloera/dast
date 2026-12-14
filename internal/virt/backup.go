package virt

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// BackupDir is the usual place for backups of machines.
const BackupDir = "/var/backups/machines"

const manifestName = "backup.json"

// Saved describes a backup. It is stored next to the files.
type Saved struct {
	Dir    string    `json:"dir,omitempty"` // not stored, because it can move
	Format int       `json:"format"`
	Name   string    `json:"name"`
	UUID   string    `json:"uuid"`
	Time   time.Time `json:"time"`
	Host   string    `json:"host,omitempty"`
	// Live is set if the machine was running. Frozen tells that its system
	// had finished writing, so that its files are whole.
	Live   bool `json:"live,omitempty"`
	Frozen bool `json:"frozen,omitempty"`
	// Files are all files with their sums. The definition is machine.xml.
	Files []SavedFile `json:"files"`
	Disks []SavedDisk `json:"disks,omitempty"`
	NVRAM string      `json:"nvram,omitempty"`
	// NVFormat is raw or qcow2.
	NVFormat string   `json:"nvram_format,omitempty"`
	TPM      []string `json:"tpm,omitempty"`
	// Damaged says why a backup cannot be read.
	Damaged string `json:"damaged,omitempty"`
}

// SavedFile is a file of a backup.
type SavedFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Sum  string `json:"sha256"`
}

// SavedDisk is a disk in a backup.
type SavedDisk struct {
	Target string `json:"target"`
	File   string `json:"file"`
	Size   int64  `json:"size"`   // that the machine sees
	Format string `json:"format"` // it had before; the backup is always qcow2
}

// Total is the size of all files.
func (s Saved) Total() (n int64) {
	for _, f := range s.Files {
		n += f.Size
	}
	return
}

// BackupParams saves a machine.
type BackupParams struct {
	UUID string `json:"uuid"`
	Dir  string `json:"dir,omitempty"`
}

// sumOf reads a file that is not followed through links.
func sumOf(f fsx.FS, p string) (SavedFile, error) {
	h, err := os.OpenFile(f.Host(p), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return SavedFile{}, err
	}
	defer h.Close()
	if st, err := h.Stat(); err != nil || !st.Mode().IsRegular() {
		return SavedFile{}, errors.Join(err, fmt.Errorf("%s is not a file", p))
	}
	s := sha256.New()
	n, err := io.Copy(s, h)
	return SavedFile{Name: path.Base(p), Size: n, Sum: hex.EncodeToString(s.Sum(nil))}, err
}

// store writes a new file for root only.
func store(f fsx.FS, p string, r io.Reader) error {
	h, err := os.OpenFile(f.Host(p), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(h, r)
	return errors.Join(err, h.Sync(), h.Close())
}

func copyFile(f fsx.FS, from, to string) error {
	h, err := os.OpenFile(f.Host(from), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer h.Close()
	if st, err := h.Stat(); err != nil || !st.Mode().IsRegular() {
		return errors.Join(err, fmt.Errorf("%s is not a file", from))
	}
	return store(f, to, h)
}

// tpmFiles lists the state of an imitated TPM, which lies in directories for
// each version.
func tpmFiles(f fsx.FS, uuid string) (out []string) {
	for _, p := range f.Glob(path.Join(tpmDir, uuid) + "/*/*") {
		if st, err := f.Lstat(p); err == nil && st.Mode().IsRegular() && !strings.HasPrefix(path.Base(p), ".") {
			out = append(out, strings.TrimPrefix(p, path.Join(tpmDir, uuid)+"/"))
		}
	}
	return
}

func backup(ctx context.Context, env *operation.Env, t *task, p BackupParams) error {
	c, m, err := find(ctx, env, p.UUID)
	if err != nil {
		return err
	}
	switch {
	case !m.Persistent:
		return errTransient
	case m.Saved:
		return errors.New("the memory of the machine is saved, and its disks are in the middle of their work. Start it first")
	case m.State != Off && m.State != Crashed && m.State != Running && m.State != Paused:
		return fmt.Errorf("the machine is %s", m.State)
	}
	if p.Dir == "" {
		p.Dir = BackupDir
	}
	top, err := placeFor(env.FS, p.Dir)
	if err != nil {
		return err
	}
	live := m.Active()
	src := m
	if live {
		src.Next = *m.Now // the disks that it writes to at the moment
	}
	images, err := c.plainDisks(ctx, src)
	if err != nil {
		return err
	}
	var disks []Disk
	need := int64(0)
	for _, d := range src.Next.Disks {
		i, ok := images[d.Target]
		if !ok {
			continue
		}
		disks = append(disks, d)
		need += max(i.Used, 0)
		if d.Shared {
			return fmt.Errorf("the disk %s is shared with other machines. DAST cannot save it as one moment", d.Target)
		}
	}
	have := top
	for !env.FS.Exists(have) {
		have = path.Dir(have)
	}
	free, err := c.space(have)
	if err != nil {
		return err
	}
	if need > free {
		return fmt.Errorf("the disks take %s, but only %s are free in %s", ui.Bytes(uint64(need)), ui.Bytes(uint64(free)), have)
	}
	name := m.def.value("name")
	if strings.ContainsAny(name, "/\x00") || strings.HasPrefix(name, ".") {
		return errors.New("the name of the machine cannot be the name of a directory. Rename it first")
	}
	// The use of a running machine changes all the time, so the state holds
	// only what the backup depends on.
	t.state(m.UUID, fmt.Sprint(live), m.def.canon(), top)
	t.plan.Summary = "Save the machine " + m.Name
	t.change("backup", "create", "in %s, under the name and the time", top)
	for _, d := range disks {
		t.change("disk "+d.Target, "copy", "%s", d.Path)
	}
	t.change("machine "+m.Name, "stays as it is", "%s", m.State)
	if live {
		t.warn("the machine goes on during the backup. If the guest agent runs in it, its files are whole; otherwise the backup is like the disks after a power failure")
		t.warn("its memory is not saved")
	}
	if len(images) == 0 {
		t.warn("the machine has no disk that could be saved")
	}
	if m.Snapshots > 0 {
		t.warn("the snapshots are not saved, only the present state")
	}
	if m.secret() {
		t.warn("the password of its screen is not saved")
	}
	for _, d := range m.Next.Disks {
		if d.Device == "cdrom" && d.Path != "" && !d.Seed {
			t.warn("the CD %s is not saved", d.Path)
		}
	}
	if len(m.Next.Passed) > 0 {
		t.warn("not saved: %s", strings.Join(m.Next.Passed, ", "))
	}
	t.warn("the backup is on this computer. Copy it to another one, for example under File Transfer")
	t.plan.Artifacts = []string{path.Join(top, name+"-DATE")}
	t.plan.Undo = "the files of the backup are deleted again"

	s := Saved{Format: 1, Name: name, UUID: m.UUID, Live: live}
	dir := ""
	var tops []string // directories that this run made above it
	for d := top; !env.FS.Exists(d); d = path.Dir(d) {
		tops = append(tops, d)
	}
	t.step("make the directory", func(context.Context) error {
		if err := env.FS.MkdirAll(top, 0o711); err != nil {
			return err
		}
		s.Time = env.Now().Truncate(time.Second)
		x := path.Join(top, name+"-"+s.Time.Format("20060102-150405"))
		// QEMU has to get through, but nobody may look around.
		if err := os.Mkdir(env.FS.Host(x), 0o711); err != nil {
			return err
		}
		dir = x
		return chmod(env.FS, x, 0o711)
	}, func(context.Context) error {
		if dir == "" {
			return nil
		}
		l, err := env.FS.ReadDir(dir)
		for _, f := range l {
			err = errors.Join(err, env.FS.Remove(path.Join(dir, f.Name())))
		}
		err = errors.Join(err, env.FS.Remove(dir))
		for _, d := range tops {
			_ = env.FS.Remove(d) // it stays if somebody else uses it already
		}
		return err
	})
	for _, d := range disks {
		s.Disks = append(s.Disks, SavedDisk{Target: d.Target, File: d.Target + ".qcow2", Size: images[d.Target].Size, Format: images[d.Target].Format})
	}
	if live && len(disks) > 0 {
		t.step("save the disks while the machine runs", func(ctx context.Context) (err error) {
			s.Frozen, err = c.push(ctx, m, disks, dir)
			return err
		}, func(ctx context.Context) error {
			_ = c.do(ctx, "domjobabort", "--domain", m.UUID) // usually there is none any more
			return nil
		})
	}
	if !live {
		for _, d := range disks {
			t.step("save the disk "+d.Target, func(ctx context.Context) error {
				to := path.Join(dir, d.Target+".qcow2")
				if _, err := c.img(ctx, "create", "-q", "-f", "qcow2", "--", to, fmt.Sprint(images[d.Target].Size)); err != nil {
					return err
				}
				if err := c.copyDisk(ctx, d.Path, images[d.Target].Format, to, "qcow2"); err != nil {
					return err
				}
				return c.sameDisk(ctx, d.Path, images[d.Target].Format, to, "qcow2")
			}, nil)
		}
	}
	t.step("save the settings", func(ctx context.Context) error {
		def := m.def.clone()
		fresh(def)
		for _, g := range def.all("devices/graphics") {
			g.unset("passwd")
		}
		if err := store(env.FS, path.Join(dir, "machine.xml"), strings.NewReader(def.String()+"\n")); err != nil {
			return err
		}
		if v := m.Next.NVRAM; v != "" && env.FS.Exists(v) {
			s.NVRAM, s.NVFormat = "nvram."+m.Next.NVFormat, m.Next.NVFormat
			if _, err := c.copyVars(ctx, v, m.Next.NVFormat, path.Join(dir, s.NVRAM)); err != nil {
				return err
			}
		}
		for _, f := range tpmFiles(env.FS, m.UUID) {
			to := "tpm-" + strings.ReplaceAll(f, "/", "-")
			if err := copyFile(env.FS, path.Join(tpmDir, m.UUID, f), path.Join(dir, to)); err != nil {
				return err
			}
			s.TPM = append(s.TPM, f)
		}
		return nil
	}, nil)
	t.step("calculate the checksums", func(ctx context.Context) error {
		l, err := env.FS.ReadDir(dir)
		if err != nil {
			return err
		}
		s.Files = nil
		for _, f := range l {
			p := path.Join(dir, f.Name())
			// QEMU got the files for the time of the copy.
			if err := errors.Join(os.Lchown(env.FS.Host(p), 0, 0), chmod(env.FS, p, 0o600), syncFile(env.FS, p)); err != nil {
				return err
			}
			x, err := sumOf(env.FS, p)
			if err != nil {
				return err
			}
			s.Files = append(s.Files, x)
		}
		b, err := json.MarshalIndent(s, "", " ")
		if err != nil {
			return err
		}
		if err := store(env.FS, path.Join(dir, manifestName), strings.NewReader(string(b)+"\n")); err != nil {
			return err
		}
		t.out = Saved{Dir: dir, Name: s.Name, UUID: s.UUID, Time: s.Time, Live: s.Live, Frozen: s.Frozen, Files: s.Files, Disks: s.Disks}
		return chmod(env.FS, dir, 0o700)
	}, nil)
	t.verify = func(ctx context.Context) error {
		x, err := readSaved(env.FS, dir)
		if err != nil {
			return err
		}
		return c.sound(ctx, env.FS, x)
	}
	t.same = func(context.Context) error {
		if dir == "" {
			return nil
		}
		return gone(env.FS, dir)
	}
	return nil
}

func syncFile(f fsx.FS, p string) error {
	h, err := os.OpenFile(f.Host(p), os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer h.Close()
	return h.Sync()
}

// push lets QEMU copy the disks as they are at one moment.
func (c client) push(ctx context.Context, m Machine, disks []Disk, dir string) (frozen bool, err error) {
	l := elem("disks")
	for _, d := range m.Now.Disks {
		x := elem("disk", "name", d.Target, "backup", "no")
		if slices.ContainsFunc(disks, func(y Disk) bool { return y.Target == d.Target }) {
			x = elem("disk", "name", d.Target, "backup", "yes", "type", "file").with(elem("driver", "type", "qcow2"), elem("target", "file", path.Join(dir, d.Target+".qcow2")))
		}
		l.with(x)
	}
	job := elem("domainbackup", "mode", "push").with(l)
	tried := m.Now.Agent && m.State == Running
	if tried {
		_, ferr := c.run(ctx, call{args: []string{"domfsfreeze", "--domain", m.UUID}, limit: 30 * time.Second})
		frozen = ferr == nil
		// Without an agent nothing can be frozen. Any other failure may have
		// come after a part of the filesystems, or before a late answer.
		tried = ferr == nil || !strings.Contains(ferr.Error(), "agent is not connected")
	}
	err = c.feed(ctx, job.String(), "backup-begin", "--domain", m.UUID, "--backupxml", input)
	// The moment is fixed when the job has begun, so the machine can go on.
	if tried {
		if terr := c.thaw(ctx, m.UUID); terr != nil {
			err = errors.Join(err, fmt.Errorf("the system in the machine may still wait for its disks. Try \"virsh -c %s domfsthaw %s\", or restart the machine: %w", system, m.Name, terr))
		}
	}
	if err != nil {
		return frozen, err
	}
	// The job ends by itself. Its result is there once.
	var last time.Time
	for ; ; time.Sleep(pause) {
		s, err := c.out(ctx, "domjobinfo", "--domain", m.UUID)
		if err != nil {
			return frozen, err
		}
		kind := field(s, "Job type")
		if kind == "None" || kind == "" {
			break
		}
		if env := c.env; env.Progress != nil && env.Now().Sub(last) > 5*time.Second {
			last = env.Now()
			fmt.Fprintf(env.Progress, "%s of %s\n", clean(field(s, "File processed")), clean(field(s, "File total")))
		}
	}
	s, err := c.out(ctx, "domjobinfo", "--domain", m.UUID, "--completed")
	if err != nil {
		return frozen, err
	}
	if k := field(s, "Job type"); k != "Completed" {
		return frozen, fmt.Errorf("QEMU could not finish the copy (%s): %s", orElse(clean(k), "no result"), orElse(clean(field(s, "Error message")), "often the disk is full"))
	}
	return frozen, nil
}

// thaw lets the filesystems of a machine go on, also if nobody waits for the
// backup any more. It does no harm if they were not frozen.
func (c client) thaw(ctx context.Context, uuid string) (err error) {
	ctx = context.WithoutCancel(ctx)
	for i := range 5 {
		if i > 0 {
			time.Sleep(time.Duration(i) * pause)
		}
		if _, err = c.run(ctx, call{args: []string{"domfsthaw", "--domain", uuid}, limit: 30 * time.Second}); err == nil {
			return nil
		}
	}
	return err
}

// field finds "Name:   value" in output for people.
func field(s, name string) string {
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// readSaved reads the description of a backup. Names in it stay in its
// directory.
func readSaved(f fsx.FS, dir string) (s Saved, err error) {
	if err := f.CheckTrusted(dir); err != nil {
		return s, err
	}
	b, err := f.ReadFile(path.Join(dir, manifestName))
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("the description of the backup is damaged: %w", err)
	}
	s.Dir = dir
	if s.Format != 1 {
		return s, errors.New("the backup was made by another version of DAST")
	}
	simple := func(n string) bool {
		return n != "" && n == path.Base(n) && n != "." && n != ".." && !strings.ContainsAny(n, "\x00\n")
	}
	have := map[string]bool{}
	for _, x := range s.Files {
		if !simple(x.Name) {
			return s, errors.New("the backup names a file outside its directory")
		}
		have[x.Name] = true
	}
	ok := have["machine.xml"] && (s.NVRAM == "" || have[s.NVRAM]) && (s.NVRAM == "" || s.NVFormat == "raw" || s.NVFormat == "qcow2")
	for _, d := range s.Disks {
		ok = ok && have[d.File]
	}
	for _, t := range s.TPM {
		a, b := path.Split(t)
		ok = ok && simple(path.Clean(a)) && simple(b) && have["tpm-"+strings.ReplaceAll(t, "/", "-")]
	}
	if !ok {
		return s, errors.New("the description of the backup is not complete")
	}
	return s, nil
}

// sound checks the files of a backup against their sums.
func (c client) sound(ctx context.Context, f fsx.FS, s Saved) error {
	for _, x := range s.Files {
		got, err := sumOf(f, path.Join(s.Dir, x.Name))
		if err != nil {
			return err
		}
		if got != x {
			return fmt.Errorf("%s in the backup is damaged: its checksum is wrong", clean(x.Name))
		}
	}
	for _, d := range s.Disks {
		l, err := c.chain(ctx, path.Join(s.Dir, d.File), "qcow2")
		if err != nil {
			return err
		}
		if len(l) != 1 || l[0].Backing != "" || l[0].Size != d.Size {
			return fmt.Errorf("the disk %s in the backup is not as described", clean(d.File))
		}
		if _, err := c.img(ctx, "check", "-q", "-f", "qcow2", "--", path.Join(s.Dir, d.File)); err != nil {
			return err
		}
	}
	return nil
}

// BackupsParams names the directory with backups.
type BackupsParams struct {
	Dir string `json:"dir,omitempty"`
}

func listBackups(_ context.Context, env *operation.Env, p BackupsParams) (any, error) {
	if p.Dir == "" {
		p.Dir = BackupDir
	}
	var out []Saved
	l, err := env.FS.ReadDir(p.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range l {
		d := path.Join(p.Dir, e.Name())
		if !e.IsDir() || !env.FS.Exists(path.Join(d, manifestName)) {
			continue
		}
		s, err := readSaved(env.FS, d)
		if err != nil {
			s = Saved{Dir: d, Name: clean(e.Name()), Damaged: err.Error()}
		}
		s.Name = clean(s.Name)
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Saved) int { return cmp.Or(b.Time.Compare(a.Time), strings.Compare(a.Dir, b.Dir)) })
	return out, nil
}

// RestoreParams brings a machine back from a backup, or deletes the backup.
type RestoreParams struct {
	Dir    string `json:"dir"`
	Remove bool   `json:"remove,omitempty"`
	// Name of the machine, and the pool for all its disks.
	Name string `json:"name,omitempty"`
	Pool string `json:"pool,omitempty"`
	// Same keeps UUID and network addresses, so that it is the same machine
	// again. That works only if the old one is gone.
	Same bool `json:"same,omitempty"`
}

func restore(ctx context.Context, env *operation.Env, t *task, p RestoreParams) error {
	s, err := readSaved(env.FS, path.Clean(p.Dir))
	if p.Remove && err == nil {
		t.plan.Summary = "Delete a backup of " + clean(s.Name)
		for _, f := range s.Files {
			t.change(path.Join(s.Dir, f.Name), "delete", "%s", ui.Bytes(uint64(f.Size)))
			t.state(f.Sum)
		}
		t.destroys(s.Name, "the machine cannot be brought back from it any more")
		t.step("delete the files", func(context.Context) error {
			var errs []error
			// The description goes first, so that half a backup is none.
			errs = append(errs, env.FS.Remove(path.Join(s.Dir, manifestName)))
			for _, f := range s.Files {
				errs = append(errs, env.FS.Remove(path.Join(s.Dir, f.Name)))
			}
			return errors.Join(append(errs, env.FS.Remove(s.Dir))...)
		}, nil)
		t.verify = func(context.Context) error { return gone(env.FS, s.Dir) }
		return nil
	}
	if err != nil {
		return err
	}
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if !p.Same {
		if err := c.unused(ctx, p.Name); err != nil {
			return err
		}
	}
	if err := c.sound(ctx, env.FS, s); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	b, err := env.FS.ReadFile(path.Join(s.Dir, "machine.xml"))
	if err != nil {
		return err
	}
	def, err := parseXML(string(b))
	if err != nil {
		return err
	}
	if def.name != "domain" || def.at("os") == nil || def.at("devices") == nil {
		return errors.New("the backup does not hold the definition of a machine")
	}
	fresh(def)
	ms, err := c.machines(ctx)
	if err != nil {
		return err
	}
	id := s.UUID
	if p.Same {
		if !uuidRE.MatchString(id) || def.value("uuid") != id {
			return errors.New("the backup does not know the ID of the machine")
		}
		old := config(def)
		for _, m := range ms {
			if m.UUID == id {
				return fmt.Errorf("the machine itself is still there (%s). Delete it first, or restore a copy with an identity of its own", m.Name)
			}
			for _, n := range m.Next.NICs {
				if slices.ContainsFunc(old.NICs, func(x NIC) bool { return strings.EqualFold(x.MAC, n.MAC) }) {
					return fmt.Errorf("the machine %s has the network address of the old one (%s). Restore a copy with an identity of its own", m.Name, n.MAC)
				}
			}
		}
		if err := c.unused(ctx, p.Name); err != nil {
			return err
		}
		def.need("name").put(p.Name)
	} else {
		id = newUUID()
		renew(def, p.Name, id)
	}
	x, err := c.poolNamed(ctx, p.Pool)
	if err != nil {
		return err
	}
	t.plan.Summary = fmt.Sprintf("Bring back %s as %s", clean(s.Name), p.Name)
	t.change("machine "+p.Name, "create", "as it was on %s", s.Time.Local().Format("2006-01-02 15:04"))
	if p.Same {
		t.change("machine "+p.Name, "identity", "the old UUID and network addresses")
	} else {
		t.change("machine "+p.Name, "identity", "a new UUID and new network addresses")
		t.warn("if the old machine still runs, both have the same name, SSH host keys and fixed addresses inside")
	}
	for _, f := range s.Files {
		t.state(f.Sum)
	}
	// Disks that are not in the backup cannot come back.
	saved := map[string]bool{}
	for _, d := range s.Disks {
		saved[d.Target] = true
	}
	for _, d := range config(def).Disks {
		if d.Writable() && !saved[d.Target] {
			return fmt.Errorf("the backup has no copy of the disk %s", d.Target)
		}
		if d.Device == "cdrom" && d.Path != "" && !env.FS.Exists(d.Path) {
			t.warn("the CD %s is not there any more. The drive stays empty", d.Path)
			diskAt(def, d.Target).drop("source", nil)
		}
	}
	pools := map[string]*Pool{p.Pool: &x}
	for i, d := range s.Disks {
		n := diskAt(def, d.Target)
		if n == nil {
			return fmt.Errorf("the definition in the backup has no disk %s", clean(d.Target))
		}
		format := "qcow2"
		if x.Type == LVMPool || d.Format == "raw" {
			format = "raw"
		}
		name := p.Name
		if i > 0 {
			name += fmt.Sprintf("-%d", i+1)
		}
		from := path.Join(s.Dir, d.File)
		var at made
		if err := c.newDisk(ctx, t, pools, DiskParams{Pool: p.Pool, Name: name + suffix(x, format), Format: format, Size: (d.Size + 511) / 512 * 512}, func(y made, f string) {
			at = y
			relocate(n, y.path, f, c.isBlock(y.path))
		}); err != nil {
			return err
		}
		t.step("copy the disk "+d.Target, func(ctx context.Context) error {
			if err := c.copyDisk(ctx, from, "qcow2", at.path, format); err != nil {
				return err
			}
			return c.sameDisk(ctx, from, "qcow2", at.path, format)
		}, nil)
	}
	if s.NVRAM != "" && def.at("os/nvram") != nil {
		vars := strings.TrimSuffix(c.varsName(p.Name), ".qcow2") + map[bool]string{true: ".qcow2", false: ".fd"}[s.NVFormat == "qcow2"]
		def.at("os/nvram").put(vars)
		t.plan.Artifacts = append(t.plan.Artifacts, vars)
		made := ""
		t.step("bring back the UEFI settings", func(ctx context.Context) (err error) {
			made, err = c.copyVars(ctx, path.Join(s.Dir, s.NVRAM), s.NVFormat, vars)
			return
		}, func(context.Context) error {
			return unmake(env.FS, vars, made)
		})
	} else {
		def.at("os").drop("nvram", nil)
	}
	if l := def.value("os/loader"); l != "" && !env.FS.Exists(l) {
		return fmt.Errorf("the firmware %s is missing. Install it first (Install more)", clean(l))
	}
	if len(s.TPM) > 0 {
		t.change("TPM", "bring back", "with all keys in it")
		to := path.Join(tpmDir, id)
		if env.FS.Exists(to) {
			return fmt.Errorf("%s is there already", to)
		}
		t.step("bring back the TPM", func(context.Context) error {
			// The TPM runs as a user of its own, who has to get through. Libvirt
			// gives the files to it.
			if err := env.FS.MkdirAll(to, 0o711); err != nil {
				return err
			}
			for _, f := range s.TPM {
				if err := env.FS.MkdirAll(path.Dir(path.Join(to, f)), 0o700); err != nil {
					return err
				}
				if err := copyFile(env.FS, path.Join(s.Dir, "tpm-"+strings.ReplaceAll(f, "/", "-")), path.Join(to, f)); err != nil {
					return err
				}
			}
			return nil
		}, func(context.Context) error {
			// The directory carries the new UUID or was not there before.
			return os.RemoveAll(env.FS.Host(to))
		})
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return err
	}
	for _, n := range config(def).NICs {
		if n.Type == "network" && !slices.ContainsFunc(nets, func(y Network) bool { return y.Name == n.Source }) {
			t.warn("there is no network %s here. Give the machine another one before it starts", n.Source)
		}
		if n.Type == "bridge" && !env.FS.Exists("/sys/class/net/"+n.Source) {
			t.warn("there is no bridge %s here. Give the machine another network before it starts", n.Source)
		}
	}
	t.warn("the machine stays switched off")
	t.plan.Artifacts = append(t.plan.Artifacts, path.Join(machineDir, p.Name+".xml"))
	t.plan.Undo = "everything that was brought back is deleted again. The backup stays"
	t.settle(c, id, def)
	t.out = IDParams{id}
	return nil
}

package virt

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// lab imitates libvirt. Its lists come in another order each time, and what
// moves by itself on a real computer moves here as well.
type lab struct {
	t     *testing.T
	dir   string
	on    string // the UUID of the machine that runs
	calls []string
	// before can answer a call instead of the lab.
	before func(ctx context.Context, args string) (handled bool, err error)
}

const (
	labWeb = "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1a001"
	labUp  = "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1a002"
	labDB  = "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1a003"
	labOld = "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1a004" // without snapshots
)

// Two names differ only in their case.
var labNames = map[string]string{labWeb: "web", labUp: "Web", labDB: "db", labOld: "old"}

func newLab(t *testing.T) (*lab, *operation.Env) {
	t.Helper()
	l := &lab{t: t, dir: t.TempDir(), on: labWeb}
	for _, d := range []string{"/p", "/run/systemd/system", "/sys/class/net/br0", "/proc", "/etc/libvirt/qemu", "/var/backups", "/dev", "/sys/module", "/usr/bin", "/var/lib/dpkg", "/sys/devices/system/cpu"} {
		if err := os.MkdirAll(l.dir+d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"/p/web.qcow2", "/p/web-seed.iso", "/p/Web.qcow2", "/p/Web-seed.iso", "/p/db.qcow2", "/p/db-seed.iso", "/p/old.qcow2", "/p/old-seed.iso", "/p/free.qcow2", "/dev/kvm", "/usr/bin/qemu-system-x86_64", "/var/lib/dpkg/status"} {
		l.write(f, "x")
	}
	l.write("/sys/devices/system/cpu/online", "0-3\n")
	l.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\n")
	return l, &operation.Env{Run: l, FS: fsx.New(l.dir), Now: time.Now}
}

func (l *lab) write(p, s string) {
	l.t.Helper()
	if err := os.WriteFile(l.dir+p, []byte(s), 0o644); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) xml(uuid string) string {
	n := labNames[uuid]
	s := strings.NewReplacer("<name>web<", "<name>"+n+"<", labWeb, uuid, "/p/web", "/p/"+n, "52:54:00:00:00:0", "52:54:00:00:0"+uuid[len(uuid)-1:]+":0").Replace(definition)
	return strings.Replace(s, "<serial", "<channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0' state='connected'/></channel><serial", 1)
}

func shuffled(s ...string) string {
	rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	return strings.Join(s, "\n") + "\n"
}

func (*lab) Look(name string) (string, error) {
	if name == "docker" || name == "nmcli" || name == "netplan" {
		return "", &execx.ErrMissingTool{Name: name}
	}
	return "/usr/bin/" + name, nil
}

func (l *lab) Run(ctx context.Context, c execx.Cmd) (r execx.Result, err error) {
	if err := ctx.Err(); err != nil {
		return r, err
	}
	a := strings.TrimPrefix(strings.Join(c.Args, " "), "-q -c "+system+" ")
	after := func(name string) string {
		if i := slices.Index(c.Args, name); i >= 0 {
			return c.Args[i+1]
		}
		return ""
	}
	l.calls = append(l.calls, c.Name+" "+a)
	if l.before != nil {
		if done, err := l.before(ctx, a); done || err != nil {
			return r, err
		}
	}
	moves := rand.Int64N(1 << 30)
	switch c.Name {
	case "systemctl":
		return units{"libvirtd.service": "active", "libvirtd.socket": "active"}.Run(ctx, c)
	case "dpkg-query":
		r.Stdout = "base-files\tamd64\t13\tii \tyes\tno\trequired\t1\tBase\n"
	case "dpkg":
		r.Stdout = "amd64\n"
	case "uname":
		r.Stdout = "x86_64\n"
	case "ip":
		r.Stdout = "[]"
	case "setpriv", "systemd-detect-virt":
	case "qemu-img":
		r.Stdout = fmt.Sprintf(`[{"filename":%q,"format":"qcow2","virtual-size":10737418240,"actual-size":%d}]`, c.Args[len(c.Args)-1], moves)
	case "virsh":
		l.write("/proc/meminfo", fmt.Sprintf("MemTotal: 2000000 kB\nMemAvailable: %d kB\n", rand.Int64N(2000000)))
		switch strings.Fields(a)[0] {
		case "--version":
			r.Stdout = "11.3.0\n"
		case "list":
			switch {
			case strings.HasSuffix(a, "--persistent"), strings.HasSuffix(a, "--uuid"):
				r.Stdout = shuffled(labWeb, labUp, labDB, labOld)
			case strings.HasSuffix(a, "--autostart"):
				r.Stdout = shuffled(labWeb, labDB, labUp)
			case strings.HasSuffix(a, "--with-snapshot"):
				r.Stdout = shuffled(labUp, labDB)
			}
		case "domcapabilities":
			r.Stdout = "<domainCapabilities><machine>pc-q35-10.0</machine></domainCapabilities>"
		case "domstats":
			r.Stdout = map[bool]string{true: "state.state=1\n", false: "state.state=5\n"}[after("--domain") == l.on] +
				fmt.Sprintf("cpu.time=%d\nballoon.current=524288\nblock.count=1\nblock.0.name=vda\nblock.0.capacity=10737418240\nblock.0.physical=%d\n", moves, moves)
		case "dumpxml":
			r.Stdout = l.xml(after("--domain"))
		case "snapshot-list":
			r.Stdout = shuffled("one", "two", "three")
		case "snapshot-dumpxml":
			r.Stdout = "<domainsnapshot><name>" + after("--snapshotname") + "</name><state>shutoff</state><creationTime>5</creationTime><memory snapshot='no'/>" + l.xml(after("--domain")) + "</domainsnapshot>"
		case "net-list", "pool-list":
			r.Stdout = shuffled("6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1b001", "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1b002")
		case "net-dumpxml":
			id := after("--network")
			n := id[len(id)-1:]
			r.Stdout = "<network><name>" + map[string]string{"1": "default", "2": "other"}[n] + "</name><uuid>" + id + "</uuid><forward mode='nat'/><bridge name='virbr" + n + "'/><ip address='192.168.12" + n + ".1' netmask='255.255.255.0'><dhcp><range start='192.168.12" + n + ".100' end='192.168.12" + n + ".200'/></dhcp></ip></network>"
		case "pool-dumpxml":
			id := after("--pool")
			n := id[len(id)-1:]
			r.Stdout = fmt.Sprintf("<pool type='dir'><name>%s</name><uuid>%s</uuid><capacity>107374182400</capacity><available>%d</available><target><path>%s</path></target></pool>",
				map[string]string{"1": "images", "2": "empty"}[n], id, 1<<33+rand.Int64N(1<<33), map[string]string{"1": "/p", "2": "/empty"}[n])
		case "vol-list":
			if strings.HasSuffix(a, "1") {
				r.Stdout = shuffled(" web.qcow2  /p/web.qcow2", " Web.qcow2  /p/Web.qcow2", " db.qcow2  /p/db.qcow2", " free.qcow2  /p/free.qcow2")
			}
		case "vol-path":
			return r, &execx.ExitError{Code: 1, Stderr: "error: failed to get vol"}
		case "vol-dumpxml":
			r.Stdout = fmt.Sprintf("<volume><name>%s</name><capacity>10737418240</capacity><allocation>%d</allocation><target><path>/p/%[1]s</path><format type='qcow2'/></target></volume>", after("--vol"), moves)
		}
	default:
		return r, &execx.ErrMissingTool{Name: c.Name}
	}
	return r, nil
}

// A plan that is made again has to be the same, or a person could never
// confirm it.
func TestPlansStayTheSame(t *testing.T) {
	l, env := newLab(t)
	const net, pool = "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1b002", "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1b002"
	tiny := CreateParams{Name: "new", CPU: CPUParams{Count: 1}, Memory: MemoryParams{Size: 1800 << 20, Balloon: true}, Firmware: BIOS, Serial: true, Start: true, Screen: ScreenParams{Type: "none"},
		Disks: []DiskParams{{Pool: "images", Name: "new.qcow2", Size: 12 << 30, Format: "qcow2"}, {Pool: "images", Name: "new-2.qcow2", From: "/p/free.qcow2", Format: "qcow2"}}, NICs: []NICParams{{Network: "default"}, {Network: "other"}}}
	for _, c := range []struct {
		id     string
		params any
		want   string // in the plan, so that the case is the one meant here
	}{
		{CreateID, tiny, "can become very slow"},
		{ActionID, ActionParams{UUID: labDB, Action: Start}, ""},
		{ActionID, ActionParams{UUID: labWeb, Action: PowerOff}, ""},
		{ActionID, ActionParams{UUID: labWeb, Action: Manual}, ""},
		{RenameID, RenameParams{UUID: labOld, Name: "db-2"}, ""},
		{DeleteID, DeleteParams{UUID: labDB}, "snapshot two"},
		{EditID, EditParams{UUID: labWeb, Memory: &MemoryParams{Size: 600 << 20}, CPU: &CPUParams{Count: 1}}, ""},
		{DiskID, DiskChange{UUID: labDB, Action: Add, Disk: DiskParams{Pool: "images", Name: "more.qcow2", Size: 12 << 30, Format: "qcow2"}}, "can grow"},
		{DiskID, DiskChange{UUID: labOld, Action: Grow, Target: "vda", Size: 11 << 30}, ""},
		{NICID, NICChange{UUID: labWeb, Action: Add, NIC: NICParams{Network: "other", MAC: "52:54:00:00:00:99"}}, ""},
		{SnapshotID, SnapshotParams{UUID: labDB, Action: Create, Name: "four"}, ""},
		{SnapshotID, SnapshotParams{UUID: labDB, Action: Remove, Name: "two"}, ""},
		{BackupID, BackupParams{UUID: labWeb}, "goes on"},
		{CloneID, CloneParams{UUID: labDB, Name: "copy", Pool: "images"}, ""},
		{PoolID, PoolChange{Action: Remove, UUID: pool}, ""},
		{VolumeID, VolumeParams{Action: Create, Pool: pool1, Name: "v.qcow2", Size: 12 << 30, Format: "qcow2"}, "can grow"},
		{VolumeID, VolumeParams{Action: Remove, Pool: pool1, Name: "free.qcow2"}, ""},
		{ServiceID, ServiceParams{Action: "stop"}, "web"},
		{ServiceID, ServiceParams{Action: "disable"}, "db, Web, web"},
		{NetworkID, NetworkParams{Action: Manual, UUID: net}, ""},
		{HostID, HostParams{UUID: net, MAC: "52:54:00:00:00:99", IP: "192.168.122.9"}, ""},
	} {
		b, err := json.Marshal(c.params)
		if err != nil {
			t.Fatal(err)
		}
		first := operation.Plan{}
		for i := range 12 {
			op, err := Registry()[c.id](b)
			if err != nil {
				t.Fatalf("%s: %v", c.id, err)
			}
			p, err := operation.Prepare(context.Background(), env, op)
			if err != nil {
				t.Errorf("%s %s: %v\n%s", c.id, b, err, strings.Join(l.calls[max(0, len(l.calls)-3):], "\n"))
				break
			}
			if s := fmt.Sprintf("%+v", p); !strings.Contains(s, c.want) {
				t.Errorf("%s: no %q in %s", c.id, c.want, s)
				break
			}
			if i == 0 {
				first = p
			} else if p.Digest() != first.Digest() {
				t.Errorf("%s %s changes:\n%+v\n%+v", c.id, b, first, p)
				break
			}
		}
	}
}

const pool1 = "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1b001"

func TestBusyNamesTheSame(t *testing.T) {

	used := []docker.Range{}
	for _, n := range []string{"c", "a", "b"} {
		used = append(used, docker.Range{Prefix: mustPrefix("192.168.122.0/25"), What: "the Docker network " + n})
	}
	for range 10 {
		rand.Shuffle(len(used), func(i, j int) { used[i], used[j] = used[j], used[i] })
		if err := busy(used, mustPrefix("192.168.122.0/24"), ""); err == nil || !strings.Contains(err.Error(), "network a ") {
			t.Fatal(err)
		}
	}
}

// What was frozen for a backup goes on, whatever happens.
func TestThaw(t *testing.T) {
	old := pause
	pause = time.Millisecond
	defer func() { pause = old }()
	push := func(before func(cancel func(), n map[string]int, args string) error) (map[string]int, bool, error) {
		l, env := newLab(t)
		c := client{env}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		m, ok, err := c.again(ctx, labWeb)
		if err != nil || !ok || !m.Now.Agent {
			t.Fatalf("%+v %v", m, err)
		}
		n := map[string]int{}
		l.before = func(_ context.Context, a string) (bool, error) {
			k := strings.Fields(a)[0]
			n[k]++
			return false, before(cancel, n, k)
		}
		frozen, err := c.push(ctx, m, m.Next.Disks[:1], "/backup")
		return n, frozen, err
	}
	broken := &execx.ExitError{Code: 1, Stderr: "error: something"}

	// The person gives up right after the freeze.
	n, _, err := push(func(cancel func(), _ map[string]int, k string) error {
		if k == "domfsfreeze" {
			cancel()
		}
		return nil
	})
	if n["domfsthaw"] != 1 || err == nil || strings.Contains(err.Error(), "may still wait") {
		t.Errorf("cancelled: %v %v", n, err)
	}
	// The freeze says that it failed.
	n, frozen, _ := push(func(_ func(), _ map[string]int, k string) error {
		if k == "domfsfreeze" {
			return broken
		}
		return nil
	})
	if n["domfsthaw"] != 1 || frozen {
		t.Errorf("half a freeze: %v %v", n, frozen)
	}
	// The agent answers only to the third question.
	n, _, err = push(func(_ func(), n map[string]int, k string) error {
		if k == "domfsthaw" && n[k] < 3 {
			return broken
		}
		return nil
	})
	if n["domfsthaw"] != 3 || err != nil && strings.Contains(err.Error(), "may still wait") {
		t.Errorf("late: %v %v", n, err)
	}
	// It never answers, which the person has to know.
	n, _, err = push(func(_ func(), _ map[string]int, k string) error {
		if k == "domfsthaw" {
			return broken
		}
		return nil
	})
	if n["domfsthaw"] != 5 || err == nil || !strings.Contains(err.Error(), "may still wait") {
		t.Errorf("silent: %v %v", n, err)
	}
	// Without an agent nothing was frozen.
	n, _, err = push(func(_ func(), _ map[string]int, k string) error {
		if strings.HasPrefix(k, "domfs") {
			return &execx.ExitError{Code: 1, Stderr: "error: Guest agent is not responding: QEMU guest agent is not connected"}
		}
		return nil
	})
	if n["domfsthaw"] != 0 || err != nil && strings.Contains(err.Error(), "may still wait") {
		t.Errorf("no agent: %v %v", n, err)
	}
}

func plans(env *operation.Env, id string, params any) (string, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	op, err := Registry()[id](b)
	if err != nil {
		return "", err
	}
	p, err := operation.Prepare(context.Background(), env, op)
	return fmt.Sprintf("%+v", p), err
}

func TestDeleteChecks(t *testing.T) {
	l, env := newLab(t)
	disk, seed := DeleteParams{UUID: labDB, Disks: []string{"/p/db.qcow2"}}, DeleteParams{UUID: labDB}
	if s, err := plans(env, DeleteID, disk); err != nil || !strings.Contains(s, "{Subject:/p/db-seed.iso Action:delete") {
		t.Fatalf("%s %v", s, err)
	}

	// Another program has the disk open, although the machine is off.
	if err := os.MkdirAll(l.dir+"/proc/77/fd", 0o755); err != nil {
		t.Fatal(err)
	}
	l.write("/proc/77/comm", "qemu-nbd\n")
	open := func(p string) {
		t.Helper()
		_ = os.Remove(l.dir + "/proc/77/fd/3")
		if err := os.Symlink(l.dir+p, l.dir+"/proc/77/fd/3"); err != nil {
			t.Fatal(err)
		}
	}
	open("/p/free.qcow2")
	if _, err := plans(env, VolumeID, VolumeParams{Action: Remove, Pool: pool1, Name: "free.qcow2"}); err == nil || !strings.Contains(err.Error(), "open in qemu-nbd") {
		t.Errorf("open disk without a machine: %v", err)
	}
	open("/p/old.qcow2")
	if _, err := plans(env, DiskID, DiskChange{UUID: labOld, Action: Move, Target: "vda", Disk: DiskParams{Pool: "images", Name: "x.qcow2", Format: "qcow2"}}); err == nil || !strings.Contains(err.Error(), "open in qemu-nbd") {
		t.Errorf("move of an open disk: %v", err)
	}
	open("/p/db.qcow2")
	if _, err := plans(env, DeleteID, disk); err == nil || !strings.Contains(err.Error(), "open in qemu-nbd") {
		t.Errorf("open disk: %v", err)
	}
	// The QEMU of a running machine has its own disk open.
	open("/p/web-seed.iso")
	if _, err := plans(env, SeedID, IDParams{UUID: labWeb}); err != nil {
		t.Errorf("seed of a running machine: %v", err)
	}

	// The data for the first start stay if somebody else needs them.
	open("/p/db-seed.iso")
	if s, err := plans(env, DeleteID, seed); err != nil || !strings.Contains(s, "{Subject:/p/db-seed.iso Action:stays") {
		t.Errorf("open seed: %s %v", s, err)
	}
	open("/dev/kvm")
	if err := os.Remove(l.dir + "/p/Web-seed.iso"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(l.dir+"/p/db-seed.iso", l.dir+"/p/Web-seed.iso"); err != nil {
		t.Fatal(err)
	}
	if s, err := plans(env, DeleteID, seed); err != nil || !strings.Contains(s, "{Subject:/p/db-seed.iso Action:stays") || !strings.Contains(s, "used by Web") {
		t.Errorf("shared seed: %s %v", s, err)
	}

	// Checkpoints that cannot be read are not "none".
	stderr := "error: something"
	l.before = func(_ context.Context, a string) (bool, error) {
		if strings.HasPrefix(a, "checkpoint-list") {
			return true, &execx.ExitError{Code: 1, Stderr: stderr}
		}
		return false, nil
	}
	if _, err := plans(env, DeleteID, seed); err == nil || !strings.Contains(err.Error(), "checkpoints") {
		t.Errorf("checkpoints: %v", err)
	}
	stderr = "error: unknown command: 'checkpoint-list'"
	if _, err := plans(env, DeleteID, seed); err != nil {
		t.Errorf("old libvirt: %v", err)
	}
}

func TestSnapshotUsersThatCannotTell(t *testing.T) {
	l, env := newLab(t)
	c := client{env}
	ms, err := c.machines(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	l.before = func(_ context.Context, a string) (bool, error) {
		if strings.HasPrefix(a, "snapshot-dumpxml") && strings.Contains(a, labDB) {
			return true, errors.New("broken")
		}
		return false, nil
	}
	all := func(Config) bool { return true }
	if known, unknown := snapshotUsers(context.Background(), c, ms, all); !slices.Equal(known, []string{"Web"}) || !slices.Equal(unknown, []string{"db"}) {
		t.Errorf("%v %v", known, unknown)
	}
}

// there runs the scripts for the other computer here, with a small virsh.
type there struct {
	dir string
	// lost loses the connection with a script that contains this, after it ran.
	lost, dead string
	gone       bool
}

func (h *there) RunFrom(ctx context.Context, script string, in io.Reader) (string, error) {
	if h.gone || h.dead != "" && strings.Contains(script, h.dead) {
		h.gone = true
		return "", errors.New("the connection is closed")
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.Env, cmd.Stdin = []string{"PATH=" + h.dir + "/bin:/usr/bin:/bin", "LAB=" + h.dir}, in
	out, err := cmd.Output()
	if h.lost != "" && strings.Contains(script, h.lost) {
		return "", errors.New("the connection broke")
	}
	return string(out), err
}

const labVirsh = `#!/bin/sh
shift 3
case "$1" in
define) cat > "$LAB/defined";;
list) [ ! -e "$LAB/defined" ] || echo ` + labDB + `;;
undefine) [ ! -e "$LAB/stuck" ] && [ "$2" = ` + labDB + ` ] && rm "$LAB/defined";;
dumpxml) cat "$LAB/defined";;
esac
`

func TestCarry(t *testing.T) {
	for _, c := range []struct {
		name, lost, dead string
		stuck            bool
		want             string // in the error
		defined, files   bool   // what is left there
	}{
		{"all is well", "", "", false, "", true, true},
		{"the answer to define is lost", "define /dev/stdin", "", false, "connection broke", false, false},
		{"define never ran", "", "define /dev/stdin", false, "the machine web, ", false, true},
		{"the machine cannot be removed", "define /dev/stdin", "", true, "the machine first", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &there{dir: t.TempDir(), lost: c.lost, dead: c.dead}
			for _, d := range []string{"/bin", "/pool"} {
				if err := os.Mkdir(h.dir+d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(h.dir+"/bin/virsh", []byte(labVirsh), 0o755); err != nil {
				t.Fatal(err)
			}
			if c.stuck {
				if err := os.WriteFile(h.dir+"/stuck", nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			d := domain(t)
			d.at("uuid").put(labDB)
			d.at("devices").drop("interface", nil)
			x := Parcel{Name: "web", UUID: labDB, Definition: d.String(), Next: config(d), Disks: []Load{{Target: "vda", Format: "raw", Size: 5}}}
			p := &Place{c: h}
			err := p.Carry(context.Background(), x, Route{Name: "web", Pool: Pool{Name: "p", Path: h.dir + "/pool"}}, func(_ SendParams, w io.Writer) (Sent, error) {
				return zipped(w, "hello")
			}, func(string) {}, func() error { return nil })
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v", err)
			}
			if c.files && err != nil && !strings.Contains(err.Error(), "/pool/web.img") {
				t.Errorf("the disk is left without a word: %v", err)
			}
			files, _ := filepath.Glob(h.dir + "/pool/*")
			if _, err := os.Stat(h.dir + "/defined"); (err == nil) != c.defined || len(files) > 0 != c.files {
				t.Errorf("left: defined %v, files %v", err == nil, files)
			}
		})
	}
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func zipped(w io.Writer, s string) (Sent, error) {
	z := gzip.NewWriter(w)
	_, err := io.WriteString(z, s)
	sum := sha256.Sum256([]byte(s))
	return Sent{Bytes: int64(len(s)), Sum: hex.EncodeToString(sum[:])}, errors.Join(err, z.Close())
}

func TestNewVolumeAfterFaults(t *testing.T) {
	l, env := newLab(t)
	c := client{env}
	p := Pool{Name: "images", UUID: pool1, Type: DirPool, Path: "/p"}
	there := false
	l.before = func(_ context.Context, a string) (bool, error) {
		switch strings.Fields(a)[0] {
		case "vol-create-as":
			return true, &execx.ExitError{Code: 1, Stderr: "error: too late"}
		case "vol-path":
			return there, nil
		}
		return false, nil
	}
	if _, err := c.newVolume(context.Background(), p, "n", "raw", 1); err == nil || strings.Contains(err.Error(), "unfinished") {
		t.Error(err)
	}
	there = true
	if _, err := c.newVolume(context.Background(), p, "n", "raw", 1); err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Error(err)
	}
	// The person gives up when the disk was just made.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l.before = func(_ context.Context, a string) (bool, error) {
		if strings.HasPrefix(a, "vol-create-as") {
			cancel()
		}
		return false, nil
	}
	l.calls = nil
	if _, err := c.newVolume(ctx, p, "n", "raw", 1); err == nil || !strings.HasPrefix(l.calls[len(l.calls)-1], "virsh vol-delete") {
		t.Errorf("%v %v", err, l.calls)
	}
	// Volumes say so if their users are not known.
	l.before = func(_ context.Context, a string) (bool, error) {
		return false, map[bool]error{true: errors.New("broken")}[strings.HasPrefix(a, "snapshot-dumpxml")]
	}
	v, err := poolDetails(context.Background(), env, PoolParams{UUID: pool1})
	if vols, ok := v.([]Volume); err != nil || !ok || len(vols) == 0 || !strings.Contains(strings.Join(vols[0].Users, " "), "cannot tell") {
		t.Errorf("%+v %v", v, err)
	}
}

// A machine that ends right after its start was not started.
func TestStartStays(t *testing.T) {
	old := pause
	pause = time.Millisecond
	defer func() { pause = old }()
	for _, dies := range []bool{false, true} {
		l, env := newLab(t)
		l.on = ""
		b, err := json.Marshal(ActionParams{UUID: labDB, Action: Start})
		if err != nil {
			t.Fatal(err)
		}
		op, err := Registry()[ActionID](b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := operation.Prepare(context.Background(), env, op); err != nil {
			t.Fatal(err)
		}
		looks := 0
		l.before = func(_ context.Context, a string) (bool, error) {
			switch {
			case strings.HasPrefix(a, "start "):
				l.on = labDB
				return true, nil
			case strings.HasPrefix(a, "domstats") && strings.HasSuffix(a, labDB):
				if looks++; dies && looks == 3 {
					l.on = ""
				}
			}
			return false, nil
		}
		if err := op.Apply(context.Background(), env); err != nil {
			t.Fatal(err)
		}
		if err := op.Verify(context.Background(), env); (err != nil) != dies || dies && !strings.Contains(err.Error(), "right after its start") {
			t.Errorf("dies %v: %v", dies, err)
		}
	}
}

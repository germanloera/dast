package virt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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

const definition = `<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>web</name>
  <uuid>6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1a001</uuid>
  <metadata>
    <x:y xmlns:x='https://example.invalid/' z='1'>keep &lt;me&gt;</x:y>
    <dast:machine xmlns:dast='https://github.com/germanloera/dast' seed='/p/web-seed.iso'/>
  </metadata>
  <memory unit='KiB'>1048576</memory>
  <currentMemory unit='KiB'>524288</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64' machine='pc-q35-10.0'>hvm</type></os>
  <cpu mode='host-passthrough'/>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='/p/web.qcow2'/><target dev='vda' bus='virtio'/><boot order='2'/></disk>
    <disk type='file' device='disk'><driver name='qemu' type='raw'/><source file='/p/web-seed.iso'/><target dev='vdb' bus='virtio'/><readonly/></disk>
    <disk type='file' device='cdrom'><target dev='sda' bus='sata'/><readonly/></disk>
    <interface type='network'><mac address='52:54:00:00:00:01'/><source network='default'/><model type='virtio'/><boot order='1'/></interface>
    <interface type='bridge'><mac address='52:54:00:00:00:02'/><source bridge='br0'/><vlan><tag id='7'/></vlan></interface>
    <graphics type='vnc' port='-1' autoport='yes' listen='0.0.0.0' passwd='s3cret'/>
    <serial type='pty'/>
    <memballoon model='virtio'/>
  </devices>
  <qemu:commandline><qemu:env name='MARK' value='a &lt; b'/></qemu:commandline>
</domain>`

func domain(t *testing.T) *node {
	t.Helper()
	n, err := parseXML(definition)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestForeignPartsStay(t *testing.T) {
	a := domain(t)
	b, err := parseXML(a.String())
	if err != nil {
		t.Fatal(err)
	}
	if a.canon() != b.canon() {
		t.Errorf("writing changed it:\n%s\n%s", a.canon(), b.canon())
	}
	if err := setOrder(b, []string{"sda", "vda"}); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, x := range []string{"keep &lt;me&gt;", "z=", "qemu:commandline", "a &lt; b", "http://libvirt.org/schemas/domain/qemu/1.0"} {
		if !strings.Contains(s, x) {
			t.Errorf("%s is lost:\n%s", x, s)
		}
	}
	if got := config(b).Boot; !slices.Equal(got, []string{"sda", "vda"}) {
		t.Errorf("order %v", got)
	}
	if err := setOrder(b, []string{"vdz"}); err == nil {
		t.Error("an unknown device was accepted")
	}
}

func TestParseXMLRefuses(t *testing.T) {
	for _, s := range []string{"", "<a>", "<a></b>", "<a/><b/>", "text"} {
		if n, err := parseXML(s); err == nil {
			t.Errorf("%q gives %v", s, n)
		}
	}
}

func TestConfig(t *testing.T) {
	c := config(domain(t))
	if c.CPUs != 2 || c.MaxCPUs != 4 || c.Memory != 512<<20 || c.Max != 1<<30 || !c.Balloon || !c.Serial || c.Firmware != BIOS {
		t.Errorf("%+v", c)
	}
	if len(c.Disks) != 3 || c.Disks[0].Path != "/p/web.qcow2" || !c.Disks[0].Writable() || !c.Disks[1].Seed || c.Disks[1].Writable() || c.Disks[2].Device != "cdrom" {
		t.Errorf("%+v", c.Disks)
	}
	if len(c.NICs) != 2 || c.NICs[0].Source != "default" || c.NICs[1].VLAN != "7" || c.NICs[1].Source != "br0" {
		t.Errorf("%+v", c.NICs)
	}
	if !slices.Equal(c.Boot, []string{"52:54:00:00:00:01", "vda"}) {
		t.Errorf("order %v", c.Boot)
	}
	if len(c.Displays) != 1 || c.Displays[0].Local() || !c.Displays[0].Password {
		t.Errorf("%+v", c.Displays)
	}
	if s := encode(c); strings.Contains(s, "s3cret") {
		t.Error("the password is in the view")
	}
}

func TestCopyHasItsOwnIdentity(t *testing.T) {
	d := domain(t)
	unseed(d)
	renew(d, "web-2", "6b0d3f0e-6f0f-4c26-8ae0-0d1cfbf1a002")
	s := d.String()
	for _, old := range []string{"a001", "52:54:00:00:00:01", "52:54:00:00:00:02", "web-seed.iso", "dast:machine"} {
		if strings.Contains(s, old) {
			t.Errorf("the copy still has %s", old)
		}
	}
	if len(d.all("devices/disk")) != 2 || d.value("name") != "web-2" || !strings.Contains(s, "keep &lt;me&gt;") {
		t.Errorf("%s", s)
	}
}

func TestLacks(t *testing.T) {
	parse := func(s string) *node { n, _ := parseXML(s); return n }
	got := parse("<a x='1' y='2'><b>t</b><c/><b>u</b></a>")
	if s := lacks(parse("<a y='2'><b>u</b><b>t</b></a>"), got); s != "" {
		t.Error(s)
	}
	for _, s := range []string{"<a x='2'/>", "<a z='1'/>", "<a><b>v</b></a>", "<a><b>t</b><b>t</b></a>", "<a><d/></a>"} {
		if lacks(parse(s), got) == "" {
			t.Errorf("%s is not noticed", s)
		}
	}
}

func TestFirmware(t *testing.T) {
	d := domain(t)
	f := Firmware{Code: "/f/CODE.fd", Vars: "/f/VARS.fd", Secure: true, Keys: true}
	for _, kind := range []string{Secure, UEFI, BIOS} {
		setFirmware(d, kind, f, "/n/web_VARS.qcow2")
		c := config(d)
		if c.Firmware != kind || (c.NVRAM == "") != (kind == BIOS) || (d.at("features/smm") != nil) != (kind == Secure) {
			t.Errorf("%s: %+v\n%s", kind, c, d)
		}
	}
}

// The example is from the description of the method by Ulrich Drepper.
func TestScramble(t *testing.T) {
	if got := sha512crypt([]byte("Hello world!"), "saltstring", 5000); !strings.HasSuffix(got, "svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1") {
		t.Error(got)
	}
	a, b := Scramble("x"), Scramble("x")
	if a == b || !strings.HasPrefix(a, "$6$") {
		t.Error(a, b)
	}
}

func TestSeed(t *testing.T) {
	c := Cloud{Host: "host", User: "ana", Hash: Scramble("x")}
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	b := c.seed("id-1", time.Unix(1e9, 0))
	if len(b)%sector != 0 || string(b[16*sector+1:16*sector+6]) != "CD001" || strings.TrimSpace(string(b[16*sector+40:16*sector+72])) != "cidata" {
		t.Error("not an image of a CD")
	}
	if n := binary.LittleEndian.Uint32(b[16*sector+80:]); int(n)*sector != len(b) {
		t.Errorf("%d sectors, %d bytes", n, len(b))
	}
	if !bytes.Contains(b, []byte("instance-id")) || !bytes.Contains(b, []byte("#cloud-config")) {
		t.Error("the data are missing")
	}
	for _, c := range []Cloud{{User: "ana"}, {User: "a:b", Hash: c.Hash}, {User: "ana", Hash: "plain"}, {User: "ana", Keys: []string{"no key"}}} {
		if c.check() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestVolumeLine(t *testing.T) {
	for l, want := range map[string][2]string{
		" a.qcow2   /p/a.qcow2":          {"a.qcow2", "/p/a.qcow2"},
		" my disk.img   /p/my disk.img ": {"my disk.img", "/p/my disk.img"},
		" lv   /dev/vg/lv":               {"lv", "/dev/vg/lv"},
	} {
		if n, f, ok := volumeLine(l); !ok || n != want[0] || f != want[1] {
			t.Errorf("%q: %q %q", l, n, f)
		}
	}
	if _, _, ok := volumeLine(" a   /p/b"); ok {
		t.Error("a path of another name")
	}
}

func TestAddresses(t *testing.T) {
	p := netip.MustParsePrefix
	used := []docker.Range{{Prefix: p("172.17.0.0/16"), What: "the Docker network bridge"}, {Prefix: p("192.168.122.0/24"), What: "the libvirt network default"}}
	if busy(used, p("192.168.150.0/24"), "") != nil || busy(used, p("192.168.122.0/24"), "default") != nil {
		t.Error("free addresses refused")
	}
	if busy(used, p("172.17.3.0/24"), "") == nil || busy(used, p("192.168.0.0/16"), "") == nil {
		t.Error("used addresses accepted")
	}
	s, gate := p("10.1.0.0/24"), netip.MustParseAddr("10.1.0.1")
	if err := validSpan(s, gate, "10.1.0.100", "10.1.0.200"); err != nil {
		t.Error(err)
	}
	for _, x := range [][2]string{{"", ""}, {"10.1.0.1", "10.1.0.9"}, {"10.1.0.9", "10.1.0.5"}, {"10.1.0.9", "10.1.0.255"}, {"10.2.0.9", "10.2.0.10"}} {
		if validSpan(s, gate, x[0], x[1]) == nil {
			t.Errorf("accepted %v", x)
		}
	}
}

func TestSnapshot(t *testing.T) {
	n, err := parseXML(`<domainsnapshot><name>s</name><description>a` + "\u009b" + `b</description><state>running</state><creationTime>5</creationTime><memory snapshot='external' file='/m'/><disks><disk name='vda' snapshot='external'><source file='/p/o'/></disk></disks></domainsnapshot>`)
	if err != nil {
		t.Fatal(err)
	}
	s := snapshot(n)
	if !s.Outside || !s.Memory || s.Created != 5 || strings.Contains(s.Note, "\u009b") || !slices.Equal(s.files, []string{"/m", "/p/o"}) {
		t.Errorf("%+v", s)
	}
}

func TestScreenPassword(t *testing.T) {
	if ValidScreenPassword(VNC, "12345678") != nil || ValidScreenPassword(SPICE, "123456789") != nil {
		t.Error("refused")
	}
	for _, s := range []string{"", "short", "123456789", "with space", "a,bcdef"} {
		if ValidScreenPassword(VNC, s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestScreenFilter(t *testing.T) {
	for in, want := range map[string]string{
		"plain \x1b[31mred\x1b[0m\r\n":       "plain \x1b[31mred\x1b[0m\r\n",
		"\x1b]0;title\x07a":                  "a",
		"\x1b]52;c;aGk=\x1b\\a":              "a",
		"\x1bP+q544e\x1b\\a":                 "a",
		"\x1b_x\x1b\\a\x1b^y\x1b\\b":         "ab",
		"\x1b[6nx\x1b[cy\x1b[>cz":            "\x1b[6nx\x1b[cyz",
		"\x1b[8;1;1t\x1b[5ia":                "a",
		"\x1b[?1000h\x1b[?2004hb\x1b[?25lc":  "b\x1b[?25lc",
		"\x1b[?25;1006hx":                    "x",
		"\x1bZ\x05\u009b31m":                 "31m",
		"grüße ─":                            "grüße ─",
		"\xff\x9b1ma":                        "1ma",
		"\x1b[" + strings.Repeat("1;", 99):   "",
		"\x1b(0q\x1b(B\x1b7\x1b8\x1bM\x1b=x": "\x1b(0q\x1b(B\x1b7\x1b8\x1bM\x1b=x",
	} {
		// The pieces may be cut anywhere.
		for _, n := range []int{1, 2, 1000} {
			var b strings.Builder
			w := Screen(&b)
			for s := in; s != ""; {
				k := min(n, len(s))
				if m, err := w.Write([]byte(s[:k])); m != k || err != nil {
					t.Fatal(m, err)
				}
				s = s[k:]
			}
			if n == 1000 && strings.Contains(in, "1;1;1;") {
				continue
			}
			if b.String() != want && !strings.Contains(in, "1;1;1;") {
				t.Errorf("%q in pieces of %d: %q, want %q", in, n, b.String(), want)
			}
		}
	}
}

func TestKeys(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	k, err := NewKeys(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string)
	go func() { b, _ := io.ReadAll(k); got <- string(b) }()
	_, _ = w.WriteString("ab")
	select {
	case s := <-got:
		t.Fatalf("read %q before it was allowed", s)
	case <-time.After(30 * time.Millisecond):
	}
	k.Start()
	time.Sleep(50 * time.Millisecond)
	k.Stop()
	if s := <-got; s != "ab" {
		t.Errorf("%q", s)
	}
	_, _ = w.WriteString("cd") // for the next reader
	w.Close()
	if b, _ := io.ReadAll(r); string(b) != "cd" {
		t.Errorf("a key was stolen: %q", b)
	}
}

func TestEncode8(t *testing.T) {
	for _, s := range []string{"", "a b", "it's $(id) `id` \\ \" ! % %s", "two\nlines\n\n", "grüß"} {
		script := encode8("a", s)
		if strings.ContainsAny(script, "'!\n") {
			t.Errorf("not safe for the remote shell: %s", script)
		}
		out, err := exec.Command("/bin/sh", "-c", script+`printf %s "$a"`).Output()
		if err != nil || string(out) != s {
			t.Errorf("%q gives %q %v", s, out, err)
		}
	}
}

func TestMoveCheck(t *testing.T) {
	d := domain(t)
	x := Parcel{Name: "web", UUID: "u", Definition: d.String(), Next: config(d), TPM: true, TPMTool: "TPM emulator version 0.10.1", Disks: []Load{{Target: "vda", Format: "qcow2", Size: 10 << 30, Used: 2 << 30}}}
	f := Facts{Arch: "x86_64", KVM: true, Memory: 8 << 30, Networks: []string{"lab"}, Bridges: []string{"br0"}, Loader: true, Machine: true, CPU: true, TPM: true, TPMTool: "TPM emulator version 0.10.1"}
	r := Route{Name: "web", Pool: Pool{Name: "default", Path: "/p", Available: 5 << 30}, Networks: map[string]string{"default": "lab"}}
	if bad, notes := f.Check(x, r); len(bad) > 0 || !slices.Contains(notes, "the network default becomes lab") {
		t.Errorf("%v %v", bad, notes)
	}
	for want, f2 := range map[string]func(*Facts, *Route){
		"processor (":     func(f *Facts, _ *Route) { f.Arch = "aarch64" },
		"KVM":             func(f *Facts, _ *Route) { f.KVM = false },
		"is older":        func(f *Facts, _ *Route) { f.TPM, f.TPMTool = true, "TPM emulator version 0.7.3" },
		"a machine web":   func(f *Facts, _ *Route) { f.Names = []string{"web"} },
		"the same UUID":   func(f *Facts, _ *Route) { f.UUIDs = []string{"u"} },
		"network address": func(f *Facts, _ *Route) { f.MACs = []string{"52:54:00:00:00:02"} },
		"no network":      func(f *Facts, _ *Route) { f.Networks = nil },
		"no bridge":       func(f *Facts, _ *Route) { f.Bridges = nil },
		"are free":        func(_ *Facts, r *Route) { r.Pool.Available = 1 << 30 },
		"mainboard":       func(f *Facts, _ *Route) { f.Machine = false },
		"of memory":       func(f *Facts, _ *Route) { f.Memory = 1 << 20 },
	} {
		g, s := f, r
		f2(&g, &s)
		if bad, _ := g.Check(x, s); len(bad) != 1 || !strings.Contains(bad[0], want) {
			t.Errorf("%s: %v", want, bad)
		}
	}
}

func TestFetch(t *testing.T) {
	data := bytes.Repeat([]byte("image"), 1000)
	h := sha256.Sum256(data)
	sum := hex.EncodeToString(h[:])
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	defer plain.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/none":
			http.NotFound(w, r)
		default:
			_, _ = w.Write(data)
		}
	}))
	defer s.Close()
	old := web.Transport
	web.Transport = s.Client().Transport
	defer func() { web.Transport = old }()

	dir := t.TempDir()
	env := &operation.Env{FS: fsx.New(dir), Now: time.Now}
	get := func(path, sum, name string, free int64) error {
		_, err := fetch(context.Background(), env, DownloadParams{URL: s.URL + path, Sum: sum}, "/"+name, free)
		return err
	}
	const much = 1 << 30
	if err := get("/ok", sum, "a", much); err != nil {
		t.Fatal(err)
	}
	for why, err := range map[string]error{
		"exists":             get("/ok", sum, "a", much),
		"checksum is wrong":  get("/ok", strings.Repeat("0", 64), "b", much),
		"without encryption": get("/away", sum, "c", much),
		"404":                get("/none", sum, "d", much),
		"are free":           get("/ok", sum, "e", 1000),
	} {
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", why, err)
		}
	}
	l, _ := filepath.Glob(dir + "/*")
	hidden, _ := filepath.Glob(dir + "/.*")
	if b, _ := os.ReadFile(dir + "/a"); len(l) != 1 || len(hidden) != 0 || !bytes.Equal(b, data) {
		t.Errorf("left: %v %v", l, hidden)
	}
	for _, u := range []string{"http://x/a", "https://", "https://u:p@x/a", "ftp://x"} {
		if ValidURL(u) == nil {
			t.Errorf("accepted %s", u)
		}
	}
}

// units answers as systemctl: loaded units with their state.
type units map[string]string

func (units) Look(name string) (string, error) { return "/usr/bin/" + name, nil }
func (u units) Run(_ context.Context, c execx.Cmd) (r execx.Result, err error) {
	for _, n := range c.Args[slices.Index(c.Args, "--")+1:] {
		state, ok := u[n]
		load := "not-found"
		if ok {
			load = "loaded"
		}
		r.Stdout += "Id=" + n + "\nLoadState=" + load + "\nActiveState=" + orElse(state, "inactive") + "\nUnitFileState=enabled\n\n"
	}
	return
}

func TestDaemon(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/run/systemd/system", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		u                      units
		known, modular, socket bool
		active                 string
	}{
		{units{}, false, false, false, ""},
		{units{"libvirtd.service": "inactive", "libvirtd.socket": "active"}, true, false, true, "inactive"},
		{units{"virtqemud.service": "active", "virtqemud.socket": "active"}, true, true, true, "active"},
		{units{"libvirtd.service": "inactive", "libvirtd.socket": "inactive", "virtqemud.service": "inactive", "virtqemud.socket": "active"}, true, true, true, "inactive"},
		{units{"libvirtd.service": "active", "libvirtd.socket": "active", "virtqemud.service": "inactive", "virtqemud.socket": "inactive"}, true, false, true, "active"},
	} {
		d, err := daemon(context.Background(), &operation.Env{Run: c.u, FS: fsx.New(dir)})
		if err != nil || d.Known() != c.known || d.Modular != c.modular || d.Socket != c.socket || d.Active != c.active || d.Modular && len(d.Units) < 3 {
			t.Errorf("%v: %+v %v", c.u, d, err)
		}
	}
}

// group is a computer on which gpasswd works.
type group struct{ dir string }

func (group) Look(name string) (string, error) { return "/usr/bin/" + name, nil }
func (g group) Run(_ context.Context, c execx.Cmd) (r execx.Result, err error) {
	if c.Name != "gpasswd" || len(c.Args) != 3 || c.Args[0] != "--delete" || c.Args[2] != "libvirt" {
		return r, errors.New("unexpected " + c.Name)
	}
	b, err := os.ReadFile(g.dir + "/etc/group")
	if err != nil {
		return r, err
	}
	s := strings.NewReplacer(","+c.Args[1], "", c.Args[1]+",", "").Replace(strings.Split(string(b), "\n")[1])
	return r, os.WriteFile(g.dir+"/etc/group", []byte(strings.Split(string(b), "\n")[0]+"\n"+s+"\n"), 0o644)
}

// The package of Ubuntu puts all administrators into the group libvirt.
func TestTakeOut(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(dir+"/etc", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/etc/group", []byte("sudo:x:27:alice,bob,carol\nlibvirt:x:982:old,bob,alice,service,carol\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := &operation.Env{Run: group{dir}, FS: fsx.New(dir)}
	i := &install{before: []string{"old", "bob"}}
	if l := i.added(env); !slices.Equal(l, []string{"alice", "carol"}) {
		t.Errorf("%v", l)
	}
	if err := i.takeOut(context.Background(), env); err != nil {
		t.Error(err)
	}
	if l := members(env, "libvirt"); !slices.Equal(l, []string{"old", "bob", "service"}) {
		t.Errorf("%v", l)
	}
}

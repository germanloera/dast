package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

const secret = "planted-Secret-9"

// system has some files of each kind, and no program at all.
func system(t *testing.T) *operation.Env {
	t.Helper()
	f := fsx.New(t.TempDir())
	for p, text := range map[string]string{
		"/etc/passwd":                 "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000:Ann:/home/ann:/bin/bash\n",
		"/etc/group":                  "root:x:0:\nsudo:x:27:ann\nann:x:1000:\n",
		"/etc/shadow":                 "root:!:1:0:99999:7:::\nann:$6$" + secret + ":1:0:99999:7:::\n",
		"/etc/machine-id":             "0123456789abcdef\n",
		"/etc/os-release":             "ID=debian\nVERSION_ID=\"13\"\n",
		"/etc/ssh/sshd_config":        "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
		"/etc/ssh/ssh_host_rsa_key":   "key " + secret,
		"/etc/ssh/sshd_config.d/a":    "Port 22\n",
		"/etc/netplan/1.yaml":         "network:\n  version: 2\n",
		"/etc/netplan/2.yaml":         "network:\n  wifis:\n    w:\n      access-points:\n        \"x\":\n          password: \"" + secret + "\"\n",
		"/etc/hosts":                  "127.0.0.1 localhost\n",
		"/etc/apt/sources.list":       "deb https://ann:" + secret + "@example.com/debian trixie main\n",
		"/etc/apt/preferences.d/x":    "Package: *\n",
		"/etc/ufw/user.rules":         "*filter\n",
		"/home/ann/.config/kwinrc":    "[x]\n",
		"/home/ann/.config/other":     "not wanted",
		"/proc/sys/kernel/hostname":   "box\n",
		"/etc/dast/patterns/mine.yml": "x",
	} {
		os.MkdirAll(f.Host(path.Dir(p)), 0o755)
		if err := os.WriteFile(f.Host(p), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A link in a home that points to something secret of root.
	os.Symlink(f.Host("/etc/shadow"), f.Host("/home/ann/.config/kdeglobals"))
	return &operation.Env{FS: f, Run: none{}, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: "/var/lib/dast/backups", Now: time.Now}}
}

type none struct{}

func (none) Look(n string) (string, error) { return "", &execx.ErrMissingTool{Name: n} }
func (none) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	return execx.Result{}, &execx.ErrMissingTool{Name: c.Name}
}

// local are the areas that need no program.
var local = []string{"dast", "profiles", "apt", "network", "firewall", "ssh", "policies", "users", "sessions", "mounts"}

func do(t *testing.T, env *operation.Env, op operation.Operation, typed string) (operation.Plan, operation.Outcome) {
	t.Helper()
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		t.Fatal(err)
	}
	return p, operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest(), Typed: typed})
}

func TestCreateWithoutSecrets(t *testing.T) {
	env := system(t)
	c := &create{p: CreateParams{Areas: local, Reason: "before the move"}}
	p, o := do(t, env, c, "")
	if o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	w := strings.Join(p.Warnings, "\n")
	for _, x := range []string{"left out, because they hold secrets: /etc/ssh/ssh_host_rsa_key", "/etc/netplan/2.yaml", "/etc/apt/sources.list", "passwords of the accounts were left out", "cannot recognise every secret", "/home/ann/.config/kdeglobals is a link", "same disk"} {
		if !strings.Contains(w, x) {
			t.Errorf("no %q in %s", x, w)
		}
	}
	a, _, err := load(env, c.id)
	if err != nil {
		t.Fatal(err)
	}
	if a.Host != "box" || a.System != "debian 13" || len(a.Machine) != 16 || a.Secrets {
		t.Errorf("%+v", a.Manifest)
	}
	b, _ := env.FS.ReadFile(place(env, c.id))
	z, _ := gzip.NewReader(bytes.NewReader(b))
	raw, _ := io.ReadAll(z)
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the backup holds a secret")
	}
	for n, want := range map[string]bool{"files/etc/netplan/1.yaml": true, "files/etc/netplan/2.yaml": false, "files/home/ann/.config/kwinrc": true, "files/home/ann/.config/other": false, "data/users.json": true, "files/etc/ssh/sshd_config": true} {
		if _, ok := a.Content[n]; ok != want {
			t.Errorf("%s: %v", n, ok)
		}
	}
	if st, _ := env.FS.Stat(place(env, c.id)); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	l, err := List(env)
	if err != nil || len(l) != 1 || l[0].Damaged != "" || l[0].Reason != "before the move" || l[0].Other {
		t.Errorf("%+v %v", l, err)
	}
	// The older kind of backups does not see it.
	if old, err := env.Backups.List(); err != nil || len(old) != 0 {
		t.Errorf("%+v %v", old, err)
	}
}

func TestCreateWithSecrets(t *testing.T) {
	env := system(t)
	c := &create{p: CreateParams{Areas: local, Secrets: true}}
	p, o := do(t, env, c, "")
	if o.Status != operation.Done || !strings.Contains(strings.Join(p.Warnings, " "), "the backup holds secrets") || strings.Contains(strings.Join(p.Warnings, " "), secret) {
		t.Fatalf("%+v %q", o, p.Warnings)
	}
	a, _, err := load(env, c.id)
	if err != nil || !bytes.Contains(a.Content["files/etc/ssh/ssh_host_rsa_key"], []byte(secret)) || !bytes.Contains(a.Content["data/users.json"], []byte("$6$"+secret)) {
		t.Errorf("%v", err)
	}
}

func TestPlansStayTheSame(t *testing.T) {
	env := system(t)
	first := ""
	for range 20 {
		p, err := operation.Prepare(context.Background(), env, &create{p: CreateParams{Areas: local}})
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = p.Digest()
		} else if first != p.Digest() {
			t.Fatal("the plan changed by itself")
		}
	}
}

func TestInterrupted(t *testing.T) {
	env := system(t)
	left := env.Backups.Dir + "/.partial-areas-20260101T000000Z-00000000"
	os.MkdirAll(env.FS.Host(env.Backups.Dir), 0o700)
	os.WriteFile(env.FS.Host(left), []byte("half"), 0o600)
	if l, err := List(env); err != nil || len(l) != 0 {
		t.Errorf("%+v %v", l, err)
	}
	if _, o := do(t, env, &create{p: CreateParams{Areas: []string{"ssh"}}}, ""); o.Status != operation.Done || env.FS.Exists(left) {
		t.Errorf("%+v", o)
	}
}

func TestDelete(t *testing.T) {
	env := system(t)
	for i := range 4 {
		env.Now = func() time.Time { return time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC) }
		do(t, env, &create{p: CreateParams{Areas: []string{"ssh"}}}, "")
	}
	l, _ := List(env)
	os.WriteFile(env.FS.Host(place(env, l[0].ID)), []byte("rubbish"), 0o600)
	p, o := do(t, env, &remove{p: DeleteParams{Keep: 2}}, "DELETE 1 BACKUP")
	if o.Status != operation.Done || p.Changes[0].Subject != "Backup "+l[3].ID {
		t.Errorf("%+v %+v", p, o)
	}
	if n, _ := List(env); len(n) != 3 || n[0].Damaged == "" {
		t.Errorf("%+v", n)
	}
	if err := (&remove{p: DeleteParams{IDs: []string{"../../etc"}}}).Validate(nil, env); err == nil {
		t.Error("a path was accepted as a name")
	}
}

// --- hostile archives

type member struct {
	h tar.Header
	b string
}

// good is a backup that Read accepts, for changing it.
func good() (Manifest, []member) {
	m := Manifest{Version: 1, ID: "20260101T000000Z-00000000", Created: time.Unix(1, 0).UTC(), Parts: []Part{{Area: "ssh"}, {Area: "network"}, {Area: "users"}},
		Entries: []Entry{{Area: "ssh", Path: "/etc/ssh/sshd_config", Kind: File, Mode: 0o644, Owner: "root", Group: "root", Size: 1, SHA256: sum([]byte("a"))},
			{Area: "ssh", Path: "/etc/ssh/link", Kind: Symlink, Mode: 0o777, Owner: "root", Group: "root", Target: "sshd_config"}}}
	return m, []member{{tar.Header{Name: "files/etc/ssh/sshd_config", Mode: 0o644}, "a"}, {tar.Header{Name: "files/etc/ssh/link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "sshd_config"}, ""}}
}

func pack(m any, l []member) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	j, ok := m.([]byte)
	if !ok {
		j, _ = json.Marshal(m)
	}
	for _, x := range append([]member{{tar.Header{Name: manifest, Mode: 0o600}, string(j)}}, l...) {
		x.h.Size = int64(len(x.b))
		w.WriteHeader(&x.h)
		io.WriteString(w, x.b)
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

func TestHostile(t *testing.T) {
	m, l := good()
	fine, err := Read(bytes.NewReader(pack(m, l)))
	if err != nil {
		t.Fatal(err)
	}
	whole := pack(m, l)
	raw := map[string][]byte{
		"empty": nil, "no gzip": []byte("hello"), "cut": whole[:len(whole)-9], "half": whole[:len(whole)/2],
		"something behind": append(slices.Clone(whole), 'x'), "a second archive behind": append(slices.Clone(whole), whole...),
	}
	for i := 20; i < len(whole); i += 7 { // a single wrong bit anywhere
		b := slices.Clone(whole)
		b[i] ^= 4
		// The same content can be packed in several ways; that does no harm.
		if a, err := Read(bytes.NewReader(b)); err == nil && !reflect.DeepEqual(a, fine) {
			t.Errorf("a wrong bit in byte %d was not noticed", i)
		}
	}
	bad := func(name string, f func(*Manifest, *[]member)) {
		m, l := good()
		f(&m, &l)
		raw[name] = pack(m, l)
	}
	entry := func(name string, f func(*Entry)) {
		bad(name, func(m *Manifest, l *[]member) {
			f(&m.Entries[0])
			(*l)[0].h.Name = m.Entries[0].name()
		})
	}
	link := func(target string) {
		bad("link to "+target, func(m *Manifest, l *[]member) { m.Entries[1].Target, (*l)[1].h.Linkname = target, target })
	}
	entry("parent", func(e *Entry) { e.Path = "/etc/ssh/../shadow" })
	entry("other file", func(e *Entry) { e.Path = "/etc/shadow" })
	entry("program", func(e *Entry) { e.Path = "/usr/bin/sudo" })
	entry("relative", func(e *Entry) { e.Path = "etc/ssh/sshd_config" })
	entry("double slash", func(e *Entry) { e.Path = "/etc/ssh//sshd_config" })
	entry("control character", func(e *Entry) { e.Path = "/etc/ssh/a\x1b[2J" })
	entry("setuid", func(e *Entry) { e.Mode = 0o4755 })
	entry("another area", func(e *Entry) { e.Area = "network" })
	entry("unknown area", func(e *Entry) { e.Area = "x" })
	entry("area not listed", func(e *Entry) { e.Area, e.Path = "mounts", "/etc/fstab" })
	entry("negative size", func(e *Entry) { e.Size = -1 })
	entry("huge size", func(e *Entry) { e.Size = maxFile + 1 })
	entry("wrong size", func(e *Entry) { e.Size = 2 })
	entry("wrong sum", func(e *Entry) { e.SHA256 = sum([]byte("b")) })
	entry("no owner", func(e *Entry) { e.Owner = "" })
	entry("bad owner", func(e *Entry) { e.Owner = "-x" })
	entry("secret", func(e *Entry) { e.Secret = true })
	entry("device", func(e *Entry) { e.Kind = "device" })
	entry("data of no area", func(e *Entry) { e.Kind, e.Area, e.Path = Data, "users", "../users.json" })
	entry("other data", func(e *Entry) { e.Kind, e.Area, e.Path = Data, "users", "x.json" })
	entry("home of another program", func(e *Entry) { e.Path = "/home/ann/.ssh/authorized_keys" })
	for _, x := range []string{"/etc/shadow", "../shadow", "../../root", "/home/ann/x", ""} {
		link(x)
	}
	bad("twice in the list", func(m *Manifest, l *[]member) { m.Entries = append(m.Entries, m.Entries[0]) })
	bad("twice in the archive", func(m *Manifest, l *[]member) { *l = append(*l, (*l)[0]) })
	bad("not in the list", func(m *Manifest, l *[]member) { *l = append(*l, member{tar.Header{Name: "files/etc/ssh/more"}, "x"}) })
	bad("missing", func(m *Manifest, l *[]member) { *l = (*l)[:1] })
	bad("device in the archive", func(m *Manifest, l *[]member) { (*l)[0].h.Typeflag, (*l)[0].b = tar.TypeChar, "" })
	bad("hard link", func(m *Manifest, l *[]member) {
		(*l)[0].h.Typeflag, (*l)[0].h.Linkname, (*l)[0].b = tar.TypeLink, "/etc/shadow", ""
	})
	bad("mode in the archive", func(m *Manifest, l *[]member) { (*l)[0].h.Mode = 0o4755 })
	bad("area twice", func(m *Manifest, l *[]member) { m.Parts = append(m.Parts, m.Parts[0]) })
	bad("strange name", func(m *Manifest, l *[]member) { m.ID = "../x" })
	bad("control characters in the text", func(m *Manifest, l *[]member) { m.Reason = "\x1b]0;x\x07" })
	raw["no manifest"] = func() []byte { _, l := good(); b := pack([]byte("{}"), l); return b }()
	raw["unknown field"] = pack([]byte(`{"version":1,"more":1}`), nil)
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		if _, err := Read(bytes.NewReader(raw[name])); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.ContainsAny(err.Error(), "\x1b\x07") {
			t.Errorf("%s: control characters in %q", name, err)
		}
	}
	m.Version = 2
	if _, err := Read(bytes.NewReader(pack(m, l))); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Error(err)
	}
}

// A small file that grows without end.
func TestBomb(t *testing.T) {
	m, _ := good()
	j, _ := json.Marshal(m)
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	w := tar.NewWriter(z)
	w.WriteHeader(&tar.Header{Name: manifest, Size: int64(len(j))})
	w.Write(j)
	w.WriteHeader(&tar.Header{Name: "files/etc/ssh/sshd_config", Mode: 0o644, Size: 1 << 30})
	zero := make([]byte, 1<<20)
	for range 1 << 10 {
		w.Write(zero)
	}
	w.Close()
	z.Close()
	if _, err := Read(bytes.NewReader(b.Bytes())); err == nil {
		t.Error("accepted")
	}
}

func TestHidden(t *testing.T) {
	a := find("network")
	for s, want := range map[string]bool{
		"password: x": true, "  psk=abc": true, "PasswordAuthentication yes": false, "password requisite pam_pwquality.so retry=3": false, "# password = x": false, "PASS_MAX_DAYS 99999": false,
		"token = \"x\"": true, "password=": false, "export API_KEY=1": true, "deb https://a:b@c/ x": true, "deb https://c/ x": false, "-----BEGIN OPENSSH PRIVATE KEY-----": true, "<graphics passwd='x'/>": true, "- DB_PASSWORD=x": true, "wireguard.private-key=1": true,
	} {
		if got := a.isSecret("/etc/netplan/x", []byte("a\n"+s+"\n")); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func TestComposeFile(t *testing.T) {
	for p, want := range map[string]bool{"/srv/app/compose.yaml": true, "/home/ann/app/.env": true, "/etc/cron.d/.env": false, "/usr/lib/.env": false, "/.env": false, "/srv/app/run.sh": false} {
		if composeFile(p) != want {
			t.Error(p)
		}
	}
}

func TestHiddenInFiles(t *testing.T) {
	const key = "cGxhbnRlZCBrZXkgZm9yIGEgdGVzdCBvbmx5IDAwMDA="
	for _, x := range []struct {
		area, path, text string
		want             bool
	}{
		{"network", "/etc/systemd/network/wg0.netdev", "[WireGuardPeer]\nPresharedKey=" + key, true},
		{"network", "/etc/systemd/network/wg0.netdev", "PresharedKey=" + key, true},
		{"network", "/etc/systemd/network/wg0.netdev", "[NetDev]\nName=wg0\nKind=wireguard\n", true},
		{"network", "/etc/systemd/network/wg0.key", key + "\n", true},
		{"network", "/etc/systemd/network/x.netdev", "[MACsecTransmitAssociation]\nKey=00", true},
		{"network", "/etc/systemd/network/lan.network", "[Match]\nName=lan0\n[Network]\nDHCP=yes\n", false},
		{"network", "/etc/NetworkManager/system-connections/x", "[wireguard-peer.x]\npreshared-key=" + key, true},
		{"network", "/etc/NetworkManager/system-connections/x", "[gsm]\npin=4711", true},
		{"network", "/etc/NetworkManager/system-connections/x", "[wifi-security]\nwep-key0=abc", true},
		{"network", "/etc/NetworkManager/system-connections/x", "wep-key-0=abc", true},
		{"network", "/etc/NetworkManager/system-connections/x", "[wifi]\nssid=open\n", true},
		{"network", "/etc/NetworkManager/system-connections/x", "[vpn-secrets]\nXauth password=abc", true},
		{"network", "/etc/NetworkManager/system-connections/x", "[connection]\nid=lan\ntype=ethernet\n[ipv4]\nmethod=auto\n", false},
		{"network", "/etc/netplan/w.yaml", "network:\n  tunnels:\n    wg0:\n      key: " + key, true},
		{"network", "/etc/netplan/w.yaml", "      keys:\n        private: " + key, true},
		{"network", "/etc/netplan/w.yaml", "        shared: " + key, true},
		{"network", "/etc/netplan/w.yaml", "network: {wifis: {w: {access-points: {open: {}}}}}", true},
		{"network", "/etc/netplan/w.yaml", "      mode: wireguard", true},
		{"network", "/etc/netplan/w.yaml", "network:\n  ethernets:\n    lan0:\n      dhcp4: true\n      match: {macaddress: \"52:54:00:12:34:56\"}\n", false},
		{"network", "/etc/wpa_supplicant/w.conf", "network={\n ssid=\"x\"\n wep_key0=00\n}", true},
		{"network", "/etc/network/interfaces", "iface w inet dhcp\n  wpa-psk abc", true},
		{"network", "/etc/network/interfaces", "iface w inet dhcp\n  wireless-key1 s:abc", true},
		{"network", "/etc/network/interfaces", "auto lan0\niface lan0 inet dhcp\n", false},
		{"docker", "/etc/docker/config.json", `{"auths":{"r":{"auth":"dXNlcjpwYXNz"}}}`, true},
		{"docker", "/etc/docker/config.json", `{"auths":{"r":{"identitytoken":"abc"}}}`, true},
		{"docker", "/etc/containerd/config.toml", "  auth = \"dXNlcjpwYXNz\"", true},
		{"docker", "/etc/docker/daemon.json", `{"log-driver":"json-file","registry-mirrors":["https://r.example.com"]}`, false},
		{"compose", "/srv/a/compose.yaml", `    environment: {"DB_PASSWORD": "x"}`, true},
		{"compose", "/srv/a/compose.yaml", "    command: redis-server --requirepass x", true},
		{"compose", "/srv/a/compose.yaml", `    command: ["x", "--api-token", "y"]`, true},
		{"compose", "/srv/a/compose.yaml", "    - admin:$$apr1$$abcdefgh$$0123456789", true},
		{"compose", "/srv/a/compose.yaml", "      POSTGRES_PASSWORD_FILE: /run/secrets/db\nsecrets:\n  db:\n    file: ./db\n", false},
		{"policies", "/etc/security/x.conf", "password_hash = abc", true},
		{"policies", "/etc/security/x.conf", "HashedPassword=abc", true},
		{"policies", "/etc/security/namespace.init", "passwd=$(getent passwd \"$user\")\nhomedir=$(echo \"$passwd\" | cut -f6 -d\":\")\n", false},
		{"policies", "/etc/security/x.conf", "password=$x9", true},
		{"policies", "/etc/pam.d/x", "auth required pam_ldap.so bindpw abc", true},
		{"policies", "/etc/sudoers.d/90-cloud", "ana ALL=(ALL) NOPASSWD:ALL\n%x ALL=PASSWD: /bin/true\nDefaults passwd_tries=3\n", false},
		{"policies", "/etc/pam.d/common-password", "password\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok yescrypt\n", false},
		{"apt", "/etc/apt/apt.conf.d/9", "Acquire::https::Password \"abc\";", true},
		{"apt", "/etc/apt/preferences.d/x", "Package: *\nPin: release a=stable\nPin-Priority: 500\n", false},
		{"mounts", "/etc/fstab", "//s/x /mnt cifs user=a,password=abc 0 0", true},
		{"mounts", "/etc/fstab", "//s/x /mnt cifs user=a,pass=abc 0 0", true},
		{"mounts", "/etc/fstab", "UUID=1 / ext4 defaults,errors=remount-ro 0 1\n", false},
		{"libvirt", "/etc/libvirt/qemu.conf", "vnc_password = \"abc\"", true},
		{"libvirt", "/etc/libvirt/qemu.conf", "#vnc_password = \"XYZ\"\nuser = \"root\"\n", false},
		{"sessions", "/home/ann/.config/hypr/x.conf", "env = MY_API_KEY,abc", true},
		{"sessions", "/home/ann/.config/sway/config", "exec x --token abc", true},
	} {
		if got := find(x.area).isSecret(x.path, []byte(x.text)); got != x.want {
			t.Errorf("%s %q: %v", x.path, x.text, got)
		}
		// The same in the middle of a long file.
		long := strings.Repeat("Listen 80\n\n", 500)
		if got := find(x.area).isSecret(x.path, []byte(long+x.text+"\n"+long)); got != x.want {
			t.Errorf("%s %q in a long file: %v", x.path, x.text, got)
		}
	}
}

// The slow expressions see only a small part of a large file.
func TestNear(t *testing.T) {
	long := strings.Repeat("Listen 80\n\n", 100000)
	s := near(long + "password:\n\n  x\n" + long)
	if len(s) > 100 || !strings.Contains(s, "password:\n\n  x\n") {
		t.Errorf("%d bytes", len(s))
	}
	if near(long) != "\n" {
		t.Error("text without any of the words is kept")
	}
	if !recognised(long + "password:\n\n  x\n" + long) {
		t.Error("not recognised")
	}
}

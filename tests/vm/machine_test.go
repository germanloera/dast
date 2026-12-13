//go:build vmtest

package vm

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type image struct {
	name, dir, file, sums string
	hash                  func() hash.Hash
	graphics              bool // a machine with a screen, for desktops
}

var images = []image{
	{"debian-13", "https://cloud.debian.org/images/cloud/trixie/latest/", "debian-13-genericcloud-amd64.qcow2", "SHA512SUMS", sha512.New, false},
	{"ubuntu-26.04", "https://cloud-images.ubuntu.com/releases/26.04/release/", "ubuntu-26.04-server-cloudimg-amd64.img", "SHA256SUMS", sha256.New, false},
}

// Throwaway password for machines that are reachable only from this host and
// are deleted after the test.
const password = "dast-vm-test"

func get(url string, w io.Writer) error {
	r, err := http.Get(url)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, r.Status)
	}
	_, err = io.Copy(w, r.Body)
	return err
}

func sumFile(p string, h hash.Hash) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

// fetch returns a verified image from the cache, downloading it if needed.
func fetch(t *testing.T, img image) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cache, "dast-test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var sums bytes.Buffer
	if err := get(img.dir+img.sums, &sums); err != nil {
		t.Fatal(err)
	}
	want := ""
	for _, l := range strings.Split(sums.String(), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.TrimPrefix(f[1], "*") == img.file {
			want = f[0]
		}
	}
	if want == "" {
		t.Fatalf("no checksum for %s", img.file)
	}
	p := filepath.Join(dir, want[:12]+"-"+img.file)
	if got, err := sumFile(p, img.hash()); err == nil && got == want {
		return p
	}
	t.Logf("downloading %s", img.file)
	f, err := os.CreateTemp(dir, "download-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	if err := get(img.dir+img.file, f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got, err := sumFile(f.Name(), img.hash()); err != nil || got != want {
		t.Fatalf("checksum mismatch for %s: %s %v", img.file, got, err)
	}
	if err := os.Rename(f.Name(), p); err != nil {
		t.Fatal(err)
	}
	return p
}

type machine struct {
	t      *testing.T
	port   string // the machine's own SSH server
	admin  string // a second server for the test itself, once it runs
	key    string
	serial string
	qmp    string // control socket of QEMU; only with graphics
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", name, err, out)
	}
	return string(out)
}

// boot starts a machine on a throwaway overlay of the image. more are
// arguments for QEMU.
func boot(t *testing.T, img image, more ...string) *machine {
	base := fetch(t, img)
	dir := t.TempDir()
	m := &machine{t: t, key: filepath.Join(dir, "key"), serial: filepath.Join(dir, "serial")}
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dast-vm-test", "-f", m.key)
	pub, err := os.ReadFile(m.key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.TrimSpace(run(t, "openssl", "passwd", "-6", password))
	user := func(name, extra string) string {
		return fmt.Sprintf("  - name: %s\n    shell: /bin/bash\n    lock_passwd: false\n    passwd: %q\n    ssh_authorized_keys: [%q]\n%s", name, hash, strings.TrimSpace(string(pub)), extra)
	}
	data := "#cloud-config\ndisable_root: false\nusers:\n" +
		"  - name: root\n    lock_passwd: false\n    hashed_passwd: " + fmt.Sprintf("%q", hash) + "\n    ssh_authorized_keys: [" + fmt.Sprintf("%q", strings.TrimSpace(string(pub))) + "]\n" +
		user("alice", "    groups: [sudo]\n") + user("bob", "") +
		"package_update: false\n"
	for n, s := range map[string]string{"user-data": data, "meta-data": "instance-id: dast\nlocal-hostname: dast-vm\n"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	seed, disk := filepath.Join(dir, "seed.iso"), filepath.Join(dir, "disk.qcow2")
	run(t, "genisoimage", "-quiet", "-output", seed, "-volid", "cidata", "-joliet", "-rock", filepath.Join(dir, "user-data"), filepath.Join(dir, "meta-data"))
	size, memory, cpus := "10G", "1536", "2"
	if img.graphics {
		size, memory, cpus = "40G", "4096", "4"
	}
	run(t, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, disk, size)

	admin := ""
	var held []net.Listener // both at once, so that the numbers differ
	for _, p := range []*string{&m.port, &admin} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, *p, _ = net.SplitHostPort(l.Addr().String())
		held = append(held, l)
	}
	for _, l := range held {
		l.Close()
	}
	var log bytes.Buffer
	args := []string{"-enable-kvm", "-cpu", "host", "-m", memory, "-smp", cpus, "-display", "none", "-monitor", "none",
		// The index makes the firmware start from this disk if there are more.
		// The addresses keep both out of the way of the network cards, whose
		// names come from their places, and the system on the first disk.
		"-drive", "file=" + disk + ",if=none,id=system", "-device", "virtio-blk-pci,drive=system,bootindex=0,addr=0x18", "-drive", "file=" + seed + ",if=none,id=seed,format=raw,readonly=on", "-device", "virtio-blk-pci,drive=seed,addr=0x19",
		"-netdev", "user,id=n0,hostfwd=tcp:127.0.0.1:" + m.port + "-:22,hostfwd=tcp:127.0.0.1:" + admin + "-:2222", "-device", "virtio-net-pci,netdev=n0",
		"-serial", "unix:" + m.serial + ",server=on,wait=off"}
	if img.graphics {
		m.qmp = filepath.Join(dir, "qmp")
		args = append(args, "-vga", "none", "-device", "virtio-vga", "-qmp", "unix:"+m.qmp+",server=on,wait=off")
	}
	cmd := exec.Command("qemu-system-x86_64", append(args, more...)...)
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for end := time.Now().Add(4 * time.Minute); ; time.Sleep(2 * time.Second) {
		if out, err := m.try("root", "cloud-init status --wait >/dev/null; echo ready"); err == nil && strings.Contains(out, "ready") {
			break
		} else if time.Now().After(end) {
			t.Fatalf("machine did not start: %v %s %s", err, out, log.String())
		}
	}
	// Tests change the real server and lock root out of it, so they use one of
	// their own. It writes no log, because DAST looks for earlier logins there.
	m.sh("root", `cat > /root/harness.conf <<'EOF'
Port 2222
PidFile none
UsePAM yes
LogLevel QUIET
PasswordAuthentication no
PermitRootLogin prohibit-password
Subsystem sftp internal-sftp
EOF
cat > /etc/systemd/system/harness.service <<'EOF'
[Service]
ExecStartPre=/bin/mkdir -p /run/sshd
ExecStart=/usr/sbin/sshd -D -f /root/harness.conf
KillMode=process
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable --now harness 2>&1`)
	m.admin = admin
	for i := 0; ; i++ {
		out, err := m.try("root", "true")
		if err == nil {
			break
		} else if i == 30 {
			t.Fatalf("the test's own SSH server does not answer: %v %s", err, out)
		}
		time.Sleep(time.Second)
	}
	return m
}

func (m *machine) sshArgs(user string, extra ...string) []string {
	port := m.port
	if user == "root" && m.admin != "" {
		port = m.admin
	}
	return m.sshPort(port, user, extra...)
}

func (m *machine) sshPort(port, user string, extra ...string) []string {
	return append([]string{"-F", "none", "-i", m.key, "-p", port, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR",
		// The machine was created a moment ago and has no known key.
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5"},
		append(extra, user+"@127.0.0.1")...)
}

func (m *machine) try(user, script string) (string, error) {
	out, err := exec.Command("ssh", append(m.sshArgs(user), script)...).CombinedOutput()
	return string(out), err
}

// login tries the machine's own server and returns what the client says.
func (m *machine) login(user string, extra ...string) (string, bool) {
	out, err := exec.Command("ssh", append(m.sshPort(m.port, user, extra...), "echo logged-in")...).CombinedOutput()
	return string(out), err == nil && strings.Contains(string(out), "logged-in")
}

// sh runs a script that must succeed.
func (m *machine) sh(user, script string) string {
	m.t.Helper()
	out, err := m.try(user, "set -e\n"+script)
	if err != nil {
		m.t.Fatalf("as %s: %s\n%v\n%s", user, script, err, out)
	}
	return out
}

// copy sends a local file to root's machine with the given mode.
func (m *machine) copy(local, remote, mode string) {
	m.t.Helper()
	f, err := os.Open(local)
	if err != nil {
		m.t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command("ssh", append(m.sshArgs("root"), "cat > "+remote+" && chmod "+mode+" "+remote)...)
	cmd.Stdin = f
	if out, err := cmd.CombinedOutput(); err != nil {
		m.t.Fatalf("%v %s", err, out)
	}
}

// terminal is an interactive session that is driven like a person would:
// it waits for text to appear before typing.
type terminal struct {
	t    *testing.T
	in   io.Writer
	mu   sync.Mutex
	buf  bytes.Buffer
	pos  int
	eof  bool
	stop func()
}

func (x *terminal) read(r io.Reader) {
	b := make([]byte, 4096)
	for {
		n, err := r.Read(b)
		x.mu.Lock()
		x.buf.Write(b[:n])
		x.eof = err != nil
		x.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// interactive runs a command on a remote terminal of the given type.
func (m *machine) interactive(user, term, command string) *terminal {
	m.t.Helper()
	cmd := exec.Command("ssh", append(m.sshArgs(user, "-tt"), "stty rows 24 cols 80; TERM="+term+" "+command+"; echo EXIT=$?")...)
	in, err := cmd.StdinPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		m.t.Fatal(err)
	}
	x := &terminal{t: m.t, in: in, stop: func() { cmd.Process.Kill(); cmd.Wait() }}
	m.t.Cleanup(x.stop)
	go x.read(out)
	return x
}

// console connects to the serial port.
func (m *machine) console() *terminal {
	c, err := net.Dial("unix", m.serial)
	if err != nil {
		m.t.Fatal(err)
	}
	x := &terminal{t: m.t, in: c, stop: func() { c.Close() }}
	m.t.Cleanup(x.stop)
	go x.read(c)
	return x
}

// expect waits for s in output that earlier calls have not consumed.
func (x *terminal) expect(s string) {
	x.t.Helper()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		x.mu.Lock()
		rest := x.buf.String()[x.pos:]
		i, eof := strings.Index(rest, s), x.eof
		if i >= 0 {
			x.pos += i + len(s)
		}
		x.mu.Unlock()
		if i >= 0 {
			return
		}
		if eof || time.Now().After(end) {
			x.t.Fatalf("did not see %q (closed=%v) in:\n%q", s, eof, rest)
		}
	}
}

func (x *terminal) send(s string) {
	x.t.Helper()
	time.Sleep(150 * time.Millisecond) // let the program start reading
	if _, err := io.WriteString(x.in, s); err != nil {
		x.t.Fatal(err)
	}
}

// answer waits for a prompt and types a line.
func (x *terminal) answer(prompt, s string) {
	x.t.Helper()
	x.expect(prompt)
	x.send(s + "\r")
}

var escape = regexp.MustCompile(`^\x1b(?:\[([0-9;?]*)([@-~])|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][A-Z0-9]|[=>78])`)

// screen replays the output on an 80x24 grid. Full-screen programs send only
// the cells that changed, so text cannot be searched in the raw output.
func (x *terminal) screen() string {
	x.mu.Lock()
	s := x.buf.String()
	x.mu.Unlock()
	grid := make([][]rune, 24)
	clear := func() {
		for i := range grid {
			grid[i] = []rune(strings.Repeat(" ", 80))
		}
	}
	clear()
	row, col := 0, 0
	for s != "" {
		if m := escape.FindStringSubmatch(s); m != nil {
			s = s[len(m[0]):]
			switch m[2] {
			case "H":
				row, col = 0, 0
				fmt.Sscanf(m[1], "%d;%d", &row, &col)
				row, col = max(row-1, 0), max(col-1, 0)
			case "J":
				clear()
			}
			continue
		}
		r, n := utf8.DecodeRuneInString(s)
		s = s[n:]
		switch {
		case r == '\r':
			col = 0
		case r == '\n':
			row = min(row+1, 23)
		case r >= ' ' && row < 24 && col < 80:
			grid[row][col] = r
			col++
		}
	}
	var b strings.Builder
	for _, l := range grid {
		b.WriteString(string(l) + "\n")
	}
	return b.String()
}

// see waits until the screen shows s.
func (x *terminal) see(s string) {
	x.t.Helper()
	for end := time.Now().Add(30 * time.Second); !strings.Contains(x.screen(), s); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			x.t.Fatalf("the screen does not show %q:\n%s", s, x.screen())
		}
	}
}

// page waits for s and leafs through long documents on the way.
func (x *terminal) page(s string) {
	x.t.Helper()
	const more = "-- Enter for more"
	for end := time.Now().Add(60 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		x.mu.Lock()
		rest := x.buf.String()[x.pos:]
		i, j := strings.Index(rest, s), strings.Index(rest, more)
		switch {
		case i >= 0 && (j < 0 || i < j):
			x.pos += i + len(s)
		case j >= 0:
			x.pos += j + len(more)
		}
		x.mu.Unlock()
		if i >= 0 && (j < 0 || i < j) {
			return
		}
		if j >= 0 {
			x.send("\r")
		} else if time.Now().After(end) {
			x.t.Fatalf("did not see %q in:\n%q", s, rest)
		}
	}
}

package cockpit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http/httptest"
	"os"
	"path"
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

// fake is a computer with Cockpit and, if wanted, UFW. It listens as the file
// of DAST says.
type fake struct {
	fs        fsx.FS
	active    bool
	links     []string
	ufw       []string // rules, nil if there is no firewall
	calls     []string
	elsewhere bool // another file adds an address
}

func (f *fake) Look(n string) (string, error) {
	if n == "firewall-cmd" || n == "nft" || n == "ufw" && f.ufw == nil {
		return "", &execx.ErrMissingTool{Name: n}
	}
	return "/usr/sbin/" + n, nil
}

func (f *fake) listen() (out []string) {
	for _, l := range strings.Split(f.fs.ReadString(Drop), "\n") {
		if a, ok := strings.CutPrefix(l, "ListenStream="); ok && a != "" {
			out = append(out, a)
		}
	}
	if !f.fs.Exists(Drop) {
		out = []string{"[::]:9090"}
	}
	if f.elsewhere {
		out = append(out, "0.0.0.0:9999")
	}
	return
}

func (f *fake) Run(_ context.Context, c execx.Cmd) (r execx.Result, err error) {
	if _, err := f.Look(c.Name); err != nil {
		return r, err
	}
	a := strings.Join(c.Args, " ")
	f.calls = append(f.calls, c.Name+" "+a)
	switch {
	case c.Name == "dpkg":
		r.Stdout = "amd64\n"
	case c.Name == "dpkg-query":
		for _, p := range []string{"cockpit", "cockpit-ws", "cockpit-bridge", "cockpit-system"} {
			r.Stdout += p + "\tall\t337-1\tii \tno\tno\toptional\t100\tx\n"
		}
	case c.Name == "ip" && strings.Contains(a, "address"):
		r.Stdout = "[" + strings.Join(f.links, ",") + "]"
	case c.Name == "systemctl" && strings.Contains(a, "Listen"):
		for _, l := range f.listen() {
			r.Stdout += "Listen=" + l + " (Stream)\n"
		}
	case c.Name == "systemctl" && strings.Contains(a, "show"):
		r.Stdout = "Id=" + socket + "\nLoadState=loaded\nActiveState=" + map[bool]string{true: "active", false: "inactive"}[f.active] + "\nSubState=listening\nUnitFileState=" + map[bool]string{true: "enabled", false: "disabled"}[f.active] + "\n"
	}
	return
}

func setup(t *testing.T) (*operation.Env, *fake) {
	t.Helper()
	fs := fsx.New(t.TempDir())
	for p, text := range map[string]string{
		"/run/systemd/system/x": "", "/proc/net/if_inet6": "", "/proc/net/tcp": "head\n", "/proc/net/tcp6": "head\n", "/proc/net/udp": "head\n", "/proc/net/udp6": "head\n",
		"/sys/fs/cgroup/cgroup.controllers": "", "/etc/ssh/sshd_config": "",
	} {
		os.MkdirAll(path.Dir(fs.Host(p)), 0o755)
		if err := os.WriteFile(fs.Host(p), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(name string, addr ...string) string {
		var l []string
		for _, a := range addr {
			ip, n, _ := strings.Cut(a, "/")
			l = append(l, fmt.Sprintf(`{"local":%q,"prefixlen":%s}`, ip, n))
		}
		return fmt.Sprintf(`{"ifname":%q,"link_type":"ether","addr_info":[%s]}`, name, strings.Join(l, ","))
	}
	f := &fake{fs: fs, active: true, links: []string{link("eth0", "192.168.1.5/24", "fd00:1::5/64"), link("eth1", "10.0.0.5/8"), link("eth2", "203.0.113.9/24")}}
	pause = time.Millisecond
	Probe = func(_ context.Context, a string) (Certificate, error) {
		return Certificate{Address: a, Status: 200}, nil
	}
	return &operation.Env{FS: fs, Run: f, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: fs, Dir: "/var/lib/dast/backups", Now: time.Now}}, f
}

func do(t *testing.T, env *operation.Env, op operation.Operation) (operation.Plan, operation.Outcome, error) {
	t.Helper()
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		return p, operation.Outcome{}, err
	}
	return p, operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()}), nil
}

func TestSet(t *testing.T) {
	env, f := setup(t)
	v, err := Look(context.Background(), env)
	if err != nil || !v.Open || v.Managed || v.Settings.Port != 9090 {
		t.Fatalf("%+v %v", v, err)
	}
	p, o, err := do(t, env, &set{p: Settings{Port: 9443, Networks: []string{"fd00:1::/64", "192.168.1.0/24", "192.168.1.0/24"}, Idle: 15}})
	if err != nil || o.Status != operation.Done {
		t.Fatalf("%v %+v", err, o)
	}
	if w := strings.Join(p.Warnings, " "); !strings.Contains(w, "logged out") || !strings.Contains(w, "never opens Cockpit to everybody") {
		t.Errorf("%q", w)
	}
	want := header + `[Socket]
BindIPv6Only=ipv6-only
FreeBind=yes
ListenStream=
ListenStream=127.0.0.1:9443
ListenStream=192.168.1.5:9443
ListenStream=[::1]:9443
ListenStream=[fd00:1::5]:9443
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressAllow=192.168.1.0/24
IPAddressAllow=fd00:1::/64`
	if got := f.fs.ReadString(Drop); got != want {
		t.Errorf("%s", got)
	}
	if got := f.fs.ReadString(Conf); got != "[Session]\nIdleTimeout = 15" {
		t.Errorf("%q", got)
	}
	if v, err = Look(context.Background(), env); err != nil || v.Open || v.Reach != "this computer and 192.168.1.0/24, fd00:1::/64" {
		t.Errorf("%+v %v", v, err)
	}
	if p, _, _ := do(t, env, &set{p: v.Settings}); !p.Nothing {
		t.Errorf("%+v", p)
	}
}

func TestSetReturns(t *testing.T) {
	for name, spoil := range map[string]func(*fake){
		"no answer": func(*fake) {
			Probe = func(context.Context, string) (Certificate, error) { return Certificate{}, errors.New("refused") }
		},
		"error page": func(*fake) {
			Probe = func(context.Context, string) (Certificate, error) { return Certificate{Status: 500}, nil }
		},
		"another address": func(f *fake) { f.elsewhere = true },
		"open elsewhere": func(f *fake) {
			os.WriteFile(f.fs.Host("/proc/net/tcp"), []byte("head\n0: 00000000:2382 00000000:0000 0A\n"), 0o644)
		},
	} {
		env, f := setup(t)
		os.MkdirAll(f.fs.Host("/etc/cockpit"), 0o755)
		os.WriteFile(f.fs.Host(Conf), []byte("[WebService]\nOrigins = https://a.example\n"), 0o644)
		spoil(f)
		_, o, err := do(t, env, &set{p: Settings{Port: 9090, Idle: 5}})
		if err != nil || o.Status != operation.RolledBack {
			t.Errorf("%s: %v %+v", name, err, o)
		}
		if f.fs.Exists(path.Dir(Drop)) || f.fs.ReadString(Conf) != "[WebService]\nOrigins = https://a.example" {
			t.Errorf("%s: something stayed", name)
		}
		if l := f.calls[len(f.calls)-1]; !slices.ContainsFunc(f.calls[max(0, len(f.calls)-12):], func(s string) bool { return s == "systemctl restart "+socket }) {
			t.Errorf("%s: not restarted: %s", name, l)
		}
	}
}

func TestSetRefuses(t *testing.T) {
	for _, c := range []struct {
		s    Settings
		file string
		text string
		want string
	}{
		{Settings{Port: 9090, Networks: []string{"0.0.0.0/0"}}, "", "", "everybody"},
		{Settings{Port: 9090, Networks: []string{"::/0"}}, "", "", "everybody"},
		{Settings{Port: 9090, Networks: []string{"203.0.0.0/16"}}, "", "", "public Internet"},
		{Settings{Port: 9090, Networks: []string{"2001:db8::/32"}}, "", "", "public Internet"},
		{Settings{Port: 9090, Networks: []string{"192.168.7.0/24"}}, "", "", "no address in"},
		{Settings{Port: 9090, Networks: []string{"10.0.0.0/8\nListenStream=1"}}, "", "", "not"},
		{Settings{Port: 22}, "", "", "SSH server"},
		{Settings{Port: 0}, "", "", "1 to 65535"},
		{Settings{Port: 8080}, "/proc/net/tcp", "head\n0: 00000000:1F90 00000000:0000 0A\n", "another program already uses"},
		{Settings{Port: 8080}, "/proc/net/tcp", "head\n0: rubbish 00000000:0000 0A\n", "cannot be checked"},
		{Settings{Port: 8080}, Drop, "[Socket]\nListenStream=80\n", "edited by hand"},
		{Settings{Port: 9090, Idle: 9999}, "", "", "1440"},
	} {
		env, f := setup(t)
		if c.file != "" {
			os.MkdirAll(path.Dir(f.fs.Host(c.file)), 0o755)
			os.WriteFile(f.fs.Host(c.file), []byte(c.text), 0o644)
		}
		if _, _, err := do(t, env, &set{p: c.s}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c.s, err)
		}
	}
}

// The digest covers the plan, so the order in which things are read must not
// matter.
func TestPlansStayTheSame(t *testing.T) {
	env, f := setup(t)
	nets := []string{"192.168.1.0/24", "fd00:1::/64", "10.0.0.0/8", "203.0.113.0/24"}
	first := ""
	for range 30 {
		mrand.Shuffle(len(nets), func(i, j int) { nets[i], nets[j] = nets[j], nets[i] })
		mrand.Shuffle(len(f.links), func(i, j int) { f.links[i], f.links[j] = f.links[j], f.links[i] })
		p, err := operation.Prepare(context.Background(), env, &set{p: Settings{Port: 9443, Networks: slices.Clone(nets), Idle: 5}})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(p.Warnings, " "), "203.0.113.0/24 is a public address") {
			t.Error("no warning about a public network")
		}
		if first == "" {
			first = p.Digest()
		} else if first != p.Digest() {
			t.Fatalf("%+v", p)
		}
	}
}

func TestService(t *testing.T) {
	env, f := setup(t)
	f.active = false
	if _, _, err := do(t, env, &service{p: ServiceParams{On: true}}); err == nil || !strings.Contains(err.Error(), "for everybody") {
		t.Error(err)
	}
}

func TestDropIn(t *testing.T) {
	env, f := setup(t)
	d, _, err := compose(context.Background(), env, Settings{Port: 9090, Networks: []string{"192.168.1.7", "fd00:1::/64"}})
	if err != nil {
		t.Fatal(err)
	}
	d.wall = []string{"192.168.1.7/32"}
	if err := writeDrop(env, d); err != nil {
		t.Fatal(err)
	}
	if got, err := managed(env); err != nil || got.render() != d.render() || len(got.nets) != 2 || len(got.wall) != 1 {
		t.Errorf("%+v %v", got, err)
	}
	for _, change := range []string{"ListenStream=0.0.0.0:9090\n", "IPAddressAllow=any\n", "# mine\n"} {
		os.WriteFile(f.fs.Host(Drop), []byte(d.render()+change), 0o644)
		if _, err := managed(env); err == nil {
			t.Errorf("%q was not noticed", change)
		}
	}
}

func TestConf(t *testing.T) {
	const text = "# top\n[WebService]\nOrigins = a\nallowunencrypted=true\n\n[Log]\nFatal=x\n"
	if v := value(text, "webservice", "AllowUnencrypted"); v != "true" {
		t.Errorf("%q", v)
	}
	if got := with(text, "WebService", "AllowUnencrypted", "false"); got != strings.Replace(text, "allowunencrypted=true", "AllowUnencrypted = false", 1) {
		t.Errorf("%s", got)
	}
	if got := with(text, "Session", "IdleTimeout", "5"); got != text+"[Session]\nIdleTimeout = 5\n" {
		t.Errorf("%s", got)
	}
	if got := with("", "Session", "IdleTimeout", "5"); got != "[Session]\nIdleTimeout = 5\n" {
		t.Errorf("%q", got)
	}
	if got := with("[Session]\nBanner=x", "Session", "IdleTimeout", "5"); got != "[Session]\nBanner=x\nIdleTimeout = 5\n" {
		t.Errorf("%q", got)
	}
}

func TestJudge(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := func(days int) *x509.Certificate {
		x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "host"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
			NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(0, 0, days), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		b, err := x509.CreateCertificate(rand.Reader, x, x, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		x, _ = x509.ParseCertificate(b)
		return x
	}
	x := cert(10)
	c := judge([]*x509.Certificate{x}, x509.NewCertPool())
	if !c.Own || c.Trusted || c.Why == "" || !slices.Equal(c.Names, []string{"localhost", "127.0.0.1"}) || len(c.Fingerprint) != 95 {
		t.Errorf("%+v", c)
	}
	roots := x509.NewCertPool()
	roots.AddCert(x)
	if c := judge([]*x509.Certificate{x}, roots); !c.Trusted {
		t.Errorf("%+v", c)
	}
	old := cert(-1)
	roots.AddCert(old)
	if c := judge([]*x509.Certificate{old}, roots); c.Trusted || !strings.Contains(c.Why, "expired") {
		t.Errorf("%+v", c)
	}
}

var realProbe = Probe

func TestProbe(t *testing.T) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	if c, err := realProbe(context.Background(), strings.TrimPrefix(s.URL, "https://")); err != nil || c.Status != 404 || c.Trusted || c.Version != "TLS 1.3" {
		t.Errorf("%+v %v", c, err)
	}
	p := httptest.NewServer(nil)
	defer p.Close()
	if _, err := realProbe(context.Background(), strings.TrimPrefix(p.URL, "http://")); err == nil {
		t.Error("a server without encryption was accepted")
	}
}

package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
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

func writeFile(t *testing.T, f fsx.FS, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.Host(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Host(p), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseLinks(t *testing.T) {
	l, err := parseLinks(`[{},{"ifname":"lo","link_type":"loopback","flags":["UP","LOWER_UP"]},
{"ifname":"v20","link":"eth0","link_type":"ether","address":"52:54:00:00:00:01","flags":["UP","LOWER_UP"],"mtu":1500,"linkinfo":{"info_kind":"vlan","info_data":{"id":20}},
"addr_info":[{"local":"192.0.2.5","prefixlen":24,"scope":"global","dynamic":true},{"local":"fe80::1","prefixlen":64,"scope":"link"},{"local":"2001:db8::7","prefixlen":64,"scope":"global","temporary":true}]},
{"ifname":"eth0","link_type":"ether","flags":["NO-CARRIER","UP"],"master":"br0"}]`)
	if err != nil || len(l) != 3 {
		t.Fatalf("%v %+v", err, l)
	}
	v := l[1]
	if v.Kind != VLAN || v.Parent != "eth0" || v.VLAN != 20 || len(v.Addresses) != 1 || !v.Addresses[0].Dynamic || !v.Carrier {
		t.Errorf("%+v", v)
	}
	if l[2].Carrier || l[2].Master != "br0" || l[2].Kind != "ethernet" {
		t.Errorf("%+v", l[2])
	}
	if l, err := parseLinks(""); err != nil || len(l) != 0 {
		t.Error("ip prints nothing if there is nothing", err)
	}
	if _, err := parseLinks("Usage: ip"); err == nil {
		t.Error("nonsense was accepted")
	}
}

func TestParseRoutes(t *testing.T) {
	r, err := parseRoutes(`[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"dhcp","metric":100},{"dst":"fe80::/64","dev":"eth0"},
{"type":"unreachable","dst":"198.51.100.0/24","dev":"lo"},{"dst":"default","protocol":"static","metric":50,"nexthops":[{"gateway":"192.0.2.2","dev":"eth1"},{"gateway":"192.0.2.3","dev":"eth2"}]}]`)
	if err != nil || len(r) != 3 {
		t.Fatalf("%v %+v", err, r)
	}
	if d := (&Overview{Routes: r}).Default(); d == nil || d.Via != "192.0.2.2" {
		t.Errorf("the lowest priority number wins: %+v", d)
	}
}

func TestSmallParsers(t *testing.T) {
	if got := split(`a\:b:c\\d::`); !slices.Equal(got, []string{"a:b", `c\d`, "", ""}) {
		t.Errorf("%q", got)
	}
	if got := parseResolvectl("Global:\nLink 2 (eth0): 192.0.2.1 2001:db8::1\nLink 3 (eth1):\n"); !slices.Equal(got["eth0"], []string{"192.0.2.1", "2001:db8::1"}) || len(got["eth1"]) != 0 {
		t.Errorf("%v", got)
	}
	for in, want := range map[string]string{
		"0F02000A:0016":                         "10.0.2.15:22",
		"0000000000000000FFFF00000F02000A:0016": "10.0.2.15:22",
		"B80D0120000000000000000001000000:0016": "[2001:db8::1]:22",
	} {
		if got, err := socket(in); err != nil || got.String() != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0F02:0016", "0F02000A:zz", "0F02000A"} {
		if _, err := socket(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if a := withLength("192.0.2.5", "255.255.254.0"); a != "192.0.2.5/23" {
		t.Error(a)
	}
}

// A general rule that came with the system does not count against a program
// with real settings; a file of the administrator does.
func TestWhoControls(t *testing.T) {
	l := Link{Manager: Networkd, Source: "/run/systemd/network/zzzz-default.network"}
	claim(&l, NetworkManager, "home", "x")
	if l.Manager != NetworkManager || !slices.Equal(l.Others, []string{Networkd}) {
		t.Errorf("%+v", l)
	}
	l = Link{Manager: Networkd, Source: "/etc/systemd/network/a.network"}
	claim(&l, NetworkManager, "home", "x")
	if l.Manager != Networkd || !slices.Equal(l.Others, []string{NetworkManager}) {
		t.Errorf("%+v", l)
	}
}

func TestSessionsOfMembers(t *testing.T) {
	o := &Overview{Links: []Link{{Name: "eth0", Master: "br0"}, {Name: "br0", Kind: Bridge}, {Name: "v5", Kind: VLAN, Parent: "br0", Sessions: []string{"192.0.2.9"}}, {Name: "eth1"}}}
	if got := o.Sessions("eth0"); len(got) != 1 || !strings.Contains(got[0], "192.0.2.9") {
		t.Errorf("the VLAN on the bridge runs over its member: %v", got)
	}
	if got := o.Sessions("eth1"); got != nil {
		t.Errorf("%v", got)
	}
}

func fixed(name string) Settings {
	return Settings{Name: name, IPv4: Family{Method: Manual, Addresses: []string{"192.0.2.5/24"}, Gateway: "192.0.2.1"}, IPv6: Family{Method: Auto}}
}

func TestSettings(t *testing.T) {
	for what, f := range map[string]func(*Settings){
		"plain":  func(*Settings) {},
		"vlan":   func(s *Settings) { s.Kind, s.Parent, s.ID = VLAN, "eth1", 20 },
		"bridge": func(s *Settings) { s.Kind = Bridge },
		"bond":   func(s *Settings) { s.Kind, s.Members, s.Mode = Bond, []string{"eth1", "eth2"}, "802.3ad" },
		"route":  func(s *Settings) { s.Routes = []StaticRoute{{"10.1.0.0/16", "192.0.2.7", 0}} },
		"point":  func(s *Settings) { s.IPv4 = Family{Method: Manual, Addresses: []string{"192.0.2.0/31"}} },
		"router6": func(s *Settings) {
			s.IPv6 = Family{Method: Manual, Addresses: []string{"2001:db8::5/64"}, Gateway: "fe80::1"}
		},
	} {
		s := fixed("eth0")
		f(&s)
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, f := range map[string]func(*Settings){
		"name":                 func(s *Settings) { s.Name = "a b" },
		"option as name":       func(s *Settings) { s.Name = "-x" },
		"long name":            func(s *Settings) { s.Name = "abcdefghijklmnop" },
		"all":                  func(s *Settings) { s.Name = "all" },
		"no prefix length":     func(s *Settings) { s.IPv4.Addresses = []string{"192.0.2.5"} },
		"network address":      func(s *Settings) { s.IPv4.Addresses = []string{"192.0.2.0/24"} },
		"broadcast":            func(s *Settings) { s.IPv4.Addresses = []string{"192.0.2.255/24"} },
		"loopback":             func(s *Settings) { s.IPv4.Addresses = []string{"127.0.0.5/8"} },
		"twice":                func(s *Settings) { s.IPv4.Addresses = []string{"192.0.2.5/24", "192.0.2.5/24"} },
		"other family":         func(s *Settings) { s.IPv4.Addresses = []string{"2001:db8::5/64"} },
		"manual without":       func(s *Settings) { s.IPv4 = Family{Method: Manual} },
		"off with address":     func(s *Settings) { s.IPv4.Method = Off; s.IPv4.Gateway = "" },
		"gateway with DHCP":    func(s *Settings) { s.IPv4 = Family{Method: Auto, Gateway: "192.0.2.1"} },
		"far gateway":          func(s *Settings) { s.IPv4.Gateway = "198.51.100.1" },
		"gateway is self":      func(s *Settings) { s.IPv4.Gateway = "192.0.2.5" },
		"new line in a zone":   func(s *Settings) { s.IPv6 = Family{Manual, []string{"2001:db8::5/64"}, "fe80::1%x\npost-up touch /x"} },
		"DNS name":             func(s *Settings) { s.DNS = []string{"dns.example"} },
		"DNS with a zone":      func(s *Settings) { s.DNS = []string{"fe80::1%a\nb"} },
		"search with new line": func(s *Settings) { s.Search = []string{"a\npost-up x"} },
		"route with host bits": func(s *Settings) { s.Routes = []StaticRoute{{"10.1.2.3/16", "192.0.2.7", 0}} },
		"default as route":     func(s *Settings) { s.Routes = []StaticRoute{{"0.0.0.0/0", "192.0.2.7", 0}} },
		"far router":           func(s *Settings) { s.Routes = []StaticRoute{{"10.1.0.0/16", "198.51.100.7", 0}} },
		"member without kind":  func(s *Settings) { s.Members = []string{"eth1"} },
		"vlan number":          func(s *Settings) { s.Kind, s.Parent, s.ID = VLAN, "eth1", 4095 },
		"vlan on itself":       func(s *Settings) { s.Kind, s.Parent, s.ID = VLAN, "eth0", 5 },
		"bond without members": func(s *Settings) { s.Kind, s.Mode = Bond, BondModes[0] },
		"unknown mode":         func(s *Settings) { s.Kind, s.Members, s.Mode = Bond, []string{"eth1"}, "x miimon=1" },
		"member twice":         func(s *Settings) { s.Kind, s.Members = Bridge, []string{"eth1", "eth1"} },
		"unknown kind":         func(s *Settings) { s.Kind = "dummy" },
	} {
		s := fixed("eth0")
		f(&s)
		if s.Validate() == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

// What DAST writes it must read back the same way.
func TestNetplanValues(t *testing.T) {
	s := fixed("eth0")
	s.IPv6 = Family{Method: Off}
	s.DNS, s.Search = []string{"192.0.2.53"}, []string{"example.org"}
	s.Routes = []StaticRoute{{"10.1.0.0/16", "192.0.2.7", 30}}
	b, _ := json.Marshal(s.netplan())
	want := `{"accept-ra":false,"addresses":["192.0.2.5/24"],"dhcp4":false,"dhcp6":false,"link-local":[],"nameservers":{"addresses":["192.0.2.53"],"search":["example.org"]},` +
		`"routes":[{"to":"default","via":"192.0.2.1"},{"metric":30,"to":"10.1.0.0/16","via":"192.0.2.7"}]}`
	if string(b) != want {
		t.Errorf("%s", b)
	}
	got, extra, err := networkdSettings(Settings{Name: "eth0", IPv4: Family{Method: Off}, IPv6: Family{Method: Off}}, parseINI(`[Match]
Name=eth0
[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
Address=192.0.2.5/24
DNS=192.0.2.53
Domains=example.org
[Route]
Destination=0.0.0.0/0
Gateway=192.0.2.1
[Route]
Destination=10.1.0.0/16
Gateway=192.0.2.7
Metric=30
`))
	if err != nil || extra != nil || !reflect.DeepEqual(got, s) {
		t.Errorf("%v %v\n got %+v\nwant %+v", err, extra, got, s)
	}
	_, extra, _ = networkdSettings(Settings{}, parseINI("[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.1\nTable=7\n[RoutingPolicyRule]\nFrom=192.0.2.5\n"))
	if len(extra) != 2 {
		t.Errorf("settings that would get lost: %v", extra)
	}
}

func TestKeyfile(t *testing.T) {
	got, extra, err := keyfile(Settings{Name: "eth0"}, parseINI(`[connection]
id=x
[ipv4]
address1=192.0.2.5/24,192.0.2.1
dns=192.0.2.53;
dns-search=example.org;
method=manual
route1=10.1.0.0/16,192.0.2.7,30
[ipv6]
method=disabled
`))
	want := fixed("eth0")
	want.IPv6 = Family{Method: Off}
	want.DNS, want.Search = []string{"192.0.2.53"}, []string{"example.org"}
	want.Routes = []StaticRoute{{"10.1.0.0/16", "192.0.2.7", 30}}
	if err != nil || extra != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v %v\n got %+v\nwant %+v", err, extra, got, want)
	}
	if _, extra, _ := keyfile(Settings{}, parseINI("[ipv4]\nmethod=shared\nroute1=10.0.0.0/8,192.0.2.1\nroute1_options=table=7\n")); len(extra) != 2 {
		t.Errorf("settings that would get lost: %v", extra)
	}
	a := strings.Join(want.nm(), "|")
	for _, x := range []string{"ipv4.method|manual", "ipv4.addresses|192.0.2.5/24|ipv4.gateway|192.0.2.1", "ipv4.routes|10.1.0.0/16 192.0.2.7 30", "ipv6.method|disabled"} {
		if !strings.Contains(a, x) {
			t.Errorf("%q is missing in %s", x, a)
		}
	}
	if ownUUID("eth0") != ownUUID("eth0") || ownUUID("eth0") == ownUUID("eth1") || len(ownUUID("x")) != 36 {
		t.Error(ownUUID("eth0"))
	}
}

func TestInterfacesFiles(t *testing.T) {
	f := fsx.New(t.TempDir())
	writeFile(t, f, InterfacesFile, "# mine\nsource interfaces.d/*\nauto lo eth0 \\\n  eth1\niface lo inet loopback\n\niface eth0 inet static\n  address 192.0.2.5/24\n  mtu 1400\n  up echo hello\n\n# last\n")
	writeFile(t, f, "/etc/network/interfaces.d/b", "allow-hotplug eth2\niface eth2 inet dhcp\n")
	n := readInterfaces(f)
	start, file, keep := n.kept("eth0")
	if start != "auto" || file != InterfacesFile || !slices.Equal(keep, []string{"mtu 1400", "up echo hello"}) {
		t.Error(start, file, keep)
	}
	if start, file, _ := n.kept("eth2"); start != "allow-hotplug" || file != "/etc/network/interfaces.d/b" {
		t.Error(start, file)
	}
	got := n.without("eth0")
	want := "# mine\nsource interfaces.d/*\nauto lo eth1\niface lo inet loopback\n\n\n# last\n"
	if len(got) != 1 || got[InterfacesFile] != want {
		t.Errorf("%q", got)
	}
}

// A block keeps its place, and writing the same again changes nothing.
func TestInterfacesKeepTheirOrder(t *testing.T) {
	f := fsx.New(t.TempDir())
	writeFile(t, f, InterfacesFile, "auto eth0 eth1\niface eth0 inet dhcp\niface eth0 inet6 auto\n\n# second\niface eth1 inet dhcp\n")
	text := "auto eth0\niface eth0 inet manual\n"
	got := readInterfaces(f).with("eth0", InterfacesFile, text)[InterfacesFile]
	if want := "auto eth1\nauto eth0\niface eth0 inet manual\n\n# second\niface eth1 inet dhcp\n"; got != want {
		t.Errorf("%q", got)
	}
	writeFile(t, f, InterfacesFile, got)
	if again := readInterfaces(f).with("eth0", InterfacesFile, text)[InterfacesFile]; again != got {
		t.Errorf("%q", again)
	}
	if n := readInterfaces(f).with("eth9", InterfacesFile, "auto eth9\n")[InterfacesFile]; n != got+"\nauto eth9\n" {
		t.Errorf("%q", n)
	}
}

func TestSecrets(t *testing.T) {
	old := "[connection]\nid=home\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=very secret\npsk-flags=0\n[ipv4]\nmethod=auto\n[vpn-secrets]\nx=also secret\n"
	hidden, found := hide(old)
	if !found || strings.Contains(hidden, "secret\n") || !strings.Contains(hidden, "psk-flags=0") {
		t.Errorf("%q", hidden)
	}
	now := strings.Replace(old, "method=auto", "method=manual", 1)
	if got, err := reveal(hidden, now); err != nil || got != old {
		t.Errorf("%v %q", err, got)
	}
	if _, err := reveal(hidden, "[ipv4]\nmethod=auto\n"); err == nil {
		t.Error("a missing password was not noticed")
	}
	if _, found := hide("[ipv4]\nmethod=auto\n"); found {
		t.Error("there is no password")
	}
	for text, want := range map[string]bool{
		"network:\n  wifis:\n    w:\n      access-points:\n        home:\n          password: \"x\"\n": true,
		"iface w inet dhcp\n    wpa-psk x\n": true, "iface w inet dhcp\n    wpa-ssid x\n": false, "network:\n  version: 2\n": false,
	} {
		if err := copyable("f", []byte(text)); (err != nil) != want {
			t.Errorf("%q: %v", text, err)
		}
	}
	if escape(` a\b `) != `\sa\\b\s` {
		t.Error(escape(` a\b `))
	}
	var op operation.Discreet = &wifiConnect{p: WifiParams{SSID: "home", Password: "very secret"}}
	if b, _ := json.Marshal(op.ForTrial()); strings.Contains(string(b), "secret") || !strings.Contains(string(b), "home") {
		t.Errorf("%s", b)
	}
}

func TestWifiValues(t *testing.T) {
	got := parseScan([][]string{{"", "home", "40", "WPA2", "2412 MHz"}, {"*", "home", "80", "WPA2", "5180 MHz"}, {"", "", "90", "WPA2", "2412 MHz"}, {"", "cafe", "95", "", "5975 MHz"}})
	want := []AccessPoint{{"cafe", 95, Open, "", "6 GHz", false}, {"home", 80, WPA, "WPA2", "5 GHz", true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	for words, want := range map[string]string{"WPA1 WPA2": WPA, "WPA2 WPA3": WPA, "WPA3": SAE, "WPA2 802.1X": Company, "WEP": Outdated, "OWE": OWE, "--": Open, "new": noAnswer} {
		if s := security(words); s != want {
			t.Errorf("%s: %s", words, s)
		}
	}
	good := WifiParams{Device: "wlan0", SSID: "home", Security: WPA, Password: "12345678"}
	for what, f := range map[string]func(*WifiParams){
		"short password":     func(p *WifiParams) { p.Password = "1234567" },
		"new line":           func(p *WifiParams) { p.Password = "12345678\nid=x" },
		"long name":          func(p *WifiParams) { p.SSID = strings.Repeat("x", 33) },
		"new line in a name": func(p *WifiParams) { p.SSID = "a\nb" },
		"open with password": func(p *WifiParams) { p.Security = Open },
		"company":            func(p *WifiParams) { p.Security = Company },
		"WEP":                func(p *WifiParams) { p.Security = Outdated },
		"two ways":           func(p *WifiParams) { p.UUID = ownUUID("x") },
		"option as number":   func(p *WifiParams) { *p = WifiParams{Device: "wlan0", UUID: "--help"} },
	} {
		p := good
		f(&p)
		if (&wifiConnect{p: p}).Validate(context.Background(), nil) == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	if err := (&wifiConnect{p: good}).Validate(context.Background(), nil); err != nil {
		t.Error(err)
	}
}

func TestInterfacesBlock(t *testing.T) {
	s := fixed("eth0")
	s.Routes = []StaticRoute{{"10.1.0.0/16", "192.0.2.7", 30}}
	s.DNS = []string{"192.0.2.53"}
	want := "auto eth0\niface eth0 inet static\n    address 192.0.2.5/24\n    gateway 192.0.2.1\n    mtu 1400\n    up ip route add 10.1.0.0/16 via 192.0.2.7 dev $IFACE metric 30\n    dns-nameservers 192.0.2.53\niface eth0 inet6 auto\n"
	if got := s.block("auto", []string{"mtu 1400"}); got != want {
		t.Errorf("%s", got)
	}
}

// computer simulates one with ifupdown. Its links get the addresses of the
// file when ifup runs.
type computer struct {
	fs     fsx.FS
	addr   map[string][]string
	via    map[string]string
	broken string // address that never arrives, or "all" // ifup gives wrong addresses
	calls  []string
}

func (c *computer) Look(n string) (string, error) {
	if slices.Contains([]string{"ip", "ifup", "ifdown"}, n) {
		return "/usr/sbin/" + n, nil
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (c *computer) Run(_ context.Context, r execx.Cmd) (execx.Result, error) {
	if _, err := c.Look(r.Name); err != nil {
		return execx.Result{}, err
	}
	last := r.Args[len(r.Args)-1]
	switch a := strings.Join(r.Args, " "); {
	case a == "-j -d address show":
		var out []string
		for _, n := range []string{"eth0", "eth1"} {
			var x []string
			for _, p := range c.addr[n] {
				p := netip.MustParsePrefix(p)
				x = append(x, fmt.Sprintf(`{"local":%q,"prefixlen":%d,"scope":"global"}`, p.Addr(), p.Bits()))
			}
			out = append(out, fmt.Sprintf(`{"ifname":%q,"link_type":"ether","flags":["UP","LOWER_UP"],"addr_info":[%s]}`, n, strings.Join(x, ",")))
		}
		return execx.Result{Stdout: "[" + strings.Join(out, ",") + "]"}, nil
	case a == "-j -4 route show table main":
		for n, v := range c.via {
			return execx.Result{Stdout: fmt.Sprintf(`[{"dst":"default","gateway":%q,"dev":%q}]`, v, n)}, nil
		}
	case r.Name == "ifup" && slices.Contains(r.Args, "--no-act"):
	case r.Name == "ifup":
		c.calls = append(c.calls, "ifup "+last)
		for _, s := range readInterfaces(c.fs).stanzas {
			if s.kind != "iface" || s.name != last || s.method != "static" {
				continue
			}
			c.addr[last] = append(c.addr[last], s.option("address"))
			if g := s.option("gateway"); g != "" {
				c.via[last] = g
			}
		}
		c.addr[last] = slices.DeleteFunc(c.addr[last], func(a string) bool { return c.broken == "all" || strings.HasPrefix(a, c.broken+"/") })
	case r.Name == "ifdown":
		c.calls = append(c.calls, "ifdown "+last)
		delete(c.addr, last)
		delete(c.via, last)
	case strings.HasPrefix(a, "address flush"):
		delete(c.addr, r.Args[3])
	}
	return execx.Result{}, nil
}

const oldInterfaces = "auto eth0\niface eth0 inet static\n    address 192.0.2.9/24\n    gateway 192.0.2.1\n"

func newComputer(t *testing.T) (*operation.Env, *computer) {
	patience, pause = 0, 0
	f := fsx.New(t.TempDir())
	c := &computer{fs: f, addr: map[string][]string{"eth0": {"192.0.2.9/24"}}, via: map[string]string{"eth0": "192.0.2.1"}}
	writeFile(t, f, InterfacesFile, oldInterfaces)
	writeFile(t, f, "/etc/resolv.conf", "nameserver 192.0.2.53\n")
	writeFile(t, f, "/run/network/ifstate", "eth0=eth0\n")
	for _, d := range []string{"/sys/class/net/eth0", "/sys/class/net/eth1", "/run/dast"} {
		os.MkdirAll(f.Host(d), 0o755)
	}
	return &operation.Env{FS: f, Run: c, Now: time.Now, Log: logging.Discard(), Watch: func(string) error { return nil },
		Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}, c
}

func prepare(t *testing.T, env *operation.Env, id string, p any) (operation.Operation, []byte, operation.Plan, error) {
	t.Helper()
	b, _ := json.Marshal(p)
	op, err := Registry().New(id, b)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := operation.Prepare(context.Background(), env, op)
	return op, b, pl, err
}

func TestChangeAndReturn(t *testing.T) {
	env, c := newComputer(t)
	op, b, p, err := prepare(t, env, ChangeID, Params{Settings: fixed("eth0")})
	if err != nil {
		t.Fatal(err)
	}
	if p.Trial == 0 || p.Restart || !strings.Contains(strings.Join(p.Warnings, " "), "Do not restart") {
		t.Errorf("without systemd a restart keeps the change, which must be said: %+v", p)
	}
	o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()}.WithParams(b))
	if o.Status != operation.Done || o.Trial == nil {
		t.Fatalf("%+v", o)
	}
	if !slices.Equal(c.addr["eth0"], []string{"192.0.2.5/24"}) {
		t.Error(c.addr)
	}
	// Another process takes it back.
	b, _ = json.Marshal(operation.TrialParams{ID: o.Trial.ID})
	undo, err := operation.TrialRegistry(Registry()).New(operation.TrialUndo, b)
	if err != nil {
		t.Fatal(err)
	}
	p, err = operation.Prepare(context.Background(), env, undo)
	if err != nil {
		t.Fatal(err)
	}
	if o = operation.Execute(context.Background(), env, undo, operation.Confirmation{Digest: p.Digest()}); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	if env.FS.ReadString(InterfacesFile) != strings.TrimSpace(oldInterfaces) || !slices.Equal(c.addr["eth0"], []string{"192.0.2.9/24"}) {
		t.Error(env.FS.ReadString(InterfacesFile), c.addr)
	}
}

func TestFailedChangeReturns(t *testing.T) {
	// If the old address does not return either, DAST must not call it undone.
	for broken, want := range map[string]operation.Status{"192.0.2.5": operation.RolledBack, "all": operation.RollbackFailed} {
		env, c := newComputer(t)
		op, b, p, err := prepare(t, env, ChangeID, Params{Settings: fixed("eth0")})
		if err != nil {
			t.Fatal(err)
		}
		c.broken = broken
		o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()}.WithParams(b))
		if o.Status != want || o.Trial != nil {
			t.Errorf("%s: %+v", broken, o)
		}
		if env.FS.ReadString(InterfacesFile) != strings.TrimSpace(oldInterfaces) {
			t.Error(env.FS.ReadString(InterfacesFile))
		}
	}
}

func TestRefused(t *testing.T) {
	env, _ := newComputer(t)
	dhcp := Family{Method: Auto}
	for what, s := range map[string]Settings{
		"no package bridge-utils": {Name: "br0", Kind: Bridge, Members: []string{"eth1"}, IPv4: dhcp, IPv6: dhcp},
		"no such link":            {Name: "eth7", IPv4: dhcp, IPv6: dhcp},
		"no such member":          {Name: "br0", Kind: Bridge, Members: []string{"eth7"}, IPv4: dhcp, IPv6: dhcp},
		"DNS with DHCP":           {Name: "eth0", IPv4: dhcp, IPv6: dhcp, DNS: []string{"192.0.2.53"}},
		"address in use":          {Name: "eth1", IPv4: Family{Method: Manual, Addresses: []string{"192.0.2.9/24"}}, IPv6: dhcp},
	} {
		if _, _, _, err := prepare(t, env, ChangeID, Params{Settings: s}); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, _, _, err := prepare(t, env, ChangeID, Params{Settings: Settings{Name: "eth0"}, Remove: true}); err == nil {
		t.Error("a network card cannot be removed")
	}
	if _, _, _, err := prepare(t, env, MigrateID, MigrateParams{Step: ToRenderer}); err == nil {
		t.Error("there is no Netplan to move away from")
	}
}

func TestNothingToDo(t *testing.T) {
	env, _ := newComputer(t)
	s := fixed("eth0")
	s.IPv4.Addresses = []string{"192.0.2.9/24"}
	_, _, p, err := prepare(t, env, ChangeID, Params{Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	// DAST adds the line for IPv6, so there is a change once, but not twice.
	if p.Nothing {
		t.Fatal("the file has no line for IPv6 yet")
	}
	if len(p.Files) != 1 || p.Files[0].Path != InterfacesFile {
		t.Errorf("%+v", p.Files)
	}
}

func TestCloudInit(t *testing.T) {
	f := fsx.New(t.TempDir())
	if cloudInit(f) {
		t.Error("it is not installed")
	}
	writeFile(t, f, "/etc/cloud/cloud.cfg", "users: []\n")
	writeFile(t, f, "/etc/netplan/50-cloud-init.yaml", "network: {}\n")
	if !cloudInit(f) {
		t.Error("it writes the network")
	}
	writeFile(t, f, cloudFile, cloudText)
	if cloudInit(f) {
		t.Error("it was stopped")
	}
}

func TestMovable(t *testing.T) {
	f := fsx.New(t.TempDir())
	with := func(l ...Link) *Overview { return &Overview{Links: l} }
	s := System{f, tools{"nmcli", "netplan"}}
	np := Link{Name: "eth0", Manager: Netplan}
	if step, why := s.Movable(with(np)); step != ToRenderer {
		t.Error(step, why)
	}
	if step, why := (System{f, tools{"netplan"}}).Movable(with(np)); step != "" || !strings.Contains(why, "not installed") {
		t.Error(step, why)
	}
	hand := Link{Name: "eth1", Manager: Networkd, Source: "/etc/systemd/network/a.network"}
	if step, why := s.Movable(with(np, hand)); step != "" || !strings.Contains(why, "by hand") {
		t.Error(step, why)
	}
	np.UUID = "x"
	writeFile(t, f, "/etc/os-release", "ID=debian\n")
	if step, why := s.Movable(with(np)); step != ToProfiles {
		t.Error(step, why)
	}
	writeFile(t, f, "/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")
	if step, why := s.Movable(with(np)); step != "" {
		t.Error(step, why)
	}
}

type tools []string

func (l tools) Look(n string) (string, error) {
	if slices.Contains(l, n) {
		return "/usr/bin/" + n, nil
	}
	return "", &execx.ErrMissingTool{Name: n}
}
func (l tools) Run(context.Context, execx.Cmd) (execx.Result, error) { return execx.Result{}, nil }

func TestDiagnosis(t *testing.T) {
	a := Address{Prefix: netip.MustParsePrefix("192.0.2.5/24")}
	up := Link{Name: "eth0", Kind: "ethernet", Up: true, Carrier: true, Addresses: []Address{a}}
	r := []Route{{To: "default", Via: "192.0.2.1", Device: "eth0"}}
	good := Probe{Dial: func(context.Context, string) error { return nil }, Lookup: func(context.Context, string) ([]string, error) { return []string{"198.51.100.7"}, nil }}
	noDNS, blocked, dead := good, good, good
	noDNS.Lookup = func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }
	blocked.Dial = func(_ context.Context, a string) error {
		if a == "192.0.2.1:53" {
			return nil
		}
		return errors.New("timeout")
	}
	dead.Dial = func(context.Context, string) error { return errors.New("timeout") }
	down, bare := up, up
	down.Carrier, bare.Addresses = false, nil
	for _, c := range []struct {
		o    Overview
		p    Probe
		last string
		ok   bool
	}{
		{Overview{Links: []Link{down}}, good, "Link", false},
		{Overview{Links: []Link{bare}}, good, "Address", false},
		{Overview{Links: []Link{up}}, good, "Gateway", false},
		{Overview{Links: []Link{up}, Routes: r}, dead, "Gateway", false},
		{Overview{Links: []Link{up}, Routes: r}, noDNS, "Names (DNS)", false},
		{Overview{Links: []Link{up}, Routes: r}, blocked, "Connection", false},
		{Overview{Links: []Link{up}, Routes: r}, good, "Connection", true},
	} {
		f := System{fsx.New(t.TempDir()), tools{}}.Diagnose(context.Background(), &c.o, Target{"deb.example", "80", "x"}, c.p)
		if l := f[len(f)-1]; l.What != c.last || l.OK != c.ok || l.OK == (l.Hint != "") {
			t.Errorf("want %s %v: %+v", c.last, c.ok, f)
		}
	}
	for in, want := range map[string]Target{
		"mirror+http://deb.example/debian": {"deb.example", "80", ""}, "https://deb.example:8443/x": {"deb.example", "8443", ""},
	} {
		if got, ok := target(in, ""); !ok || got != want {
			t.Errorf("%s: %+v", in, got)
		}
	}
	if _, ok := target("cdrom:[Debian]/", ""); ok {
		t.Error("a disc is no server")
	}
}

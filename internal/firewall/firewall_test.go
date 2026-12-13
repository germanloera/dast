package firewall

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

func tree(t *testing.T, files map[string]string) fsx.FS {
	f := fsx.New(t.TempDir())
	for p, s := range files {
		if err := os.MkdirAll(filepath.Dir(f.Host(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.Host(p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

type answers map[string]string

func (a answers) Look(n string) (string, error) {
	for k := range a {
		if strings.HasPrefix(k, n) {
			return "/usr/sbin/" + n, nil
		}
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (a answers) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	out, ok := a[strings.Join(append([]string{c.Name}, c.Args...), " ")]
	if !ok {
		return execx.Result{}, &execx.ExitError{Name: c.Name, Code: 1}
	}
	return execx.Result{Stdout: out}, nil
}

var addr = netip.MustParseAddr

const v4rules = `*filter
### RULES ###

### tuple ### deny any any 0.0.0.0/0 any 192.0.2.7 in
-A ufw-user-input -s 192.0.2.7 -j DROP
### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow udp 8000:8010 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 80 0.0.0.0/0 any 10.0.0.0/8 in
### tuple ### limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in comment=6d79206e6f7465
### tuple ### allow any 99 0.0.0.0/0 any 0.0.0.0/0 in_ens4
### tuple ### route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_ens4!out_ens5
### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### nonsense
`

const v6rules = `### tuple ### allow tcp 22 ::/0 any ::/0 in
### tuple ### allow udp 8000:8010 ::/0 any ::/0 in
### tuple ### limit tcp 2222 ::/0 any ::/0 in comment=6d79206e6f7465
### tuple ### allow tcp 25 ::/0 any 2001:db8::/32 in
### tuple ### allow tcp 993 ::/0 any ::/0 in
`

func TestUFW(t *testing.T) {
	f := tree(t, map[string]string{
		"/etc/ufw/ufw.conf": "# x\nENABLED=yes\nLOGLEVEL=low\n", "/etc/default/ufw": "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n",
		"/etc/ufw/user.rules": v4rules, "/etc/ufw/user6.rules": v6rules,
	})
	v, err := System{f, answers{"ufw": ""}}.Look(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Active || v.Tool != UFW || v.Incoming != Deny || !v.Logs || len(v.Rules) != 11 {
		t.Errorf("%+v", v)
	}
	if r := v.Rules[4]; r.Comment != "my note" || r.Action != Limit || r.Fixed() != "" {
		t.Errorf("%+v", r)
	}
	for _, i := range []int{5, 6, 8} {
		if v.Rules[i].Special == "" {
			t.Errorf("DAST must not touch %+v", v.Rules[i])
		}
	}
	for _, c := range []struct {
		from  string
		port  int
		proto string
		want  string
	}{
		{"198.51.100.1", 22, "tcp", Allow}, {"192.0.2.7", 22, "tcp", Deny}, {"198.51.100.1", 22, "udp", Deny}, {"2001:db8::1", 22, "tcp", Allow},
		{"198.51.100.1", 8005, "udp", Allow}, {"198.51.100.1", 8011, "udp", Deny}, {"10.1.1.1", 80, "tcp", Allow}, {"198.51.100.1", 80, "tcp", Deny},
		{"198.51.100.1", 99, "tcp", Deny}, {"::ffff:10.1.1.1", 80, "tcp", Allow}, {"2001:db8::1", 25, "tcp", Allow}, {"198.51.100.1", 993, "tcp", Deny}, {"2001:db8::1", 993, "tcp", Allow},
	} {
		if got := v.Decide(addr(c.from), c.port, c.proto); got != c.want {
			t.Errorf("%s to %d/%s: %s", c.from, c.port, c.proto, got)
		}
	}
	for port, want := range map[int]string{22: "everybody", 80: "10.0.0.0/8", 443: "everybody with IPv4", 5000: "nobody", 25: "2001:db8::/32"} {
		if got := v.Public(port, "tcp"); got != want {
			t.Errorf("%d: %s", port, got)
		}
	}
	v.Active = false
	if v.Public(5000, "tcp") != "everybody" {
		t.Error("without a firewall everything can be reached")
	}
}

func words(l [][]string) (out []string) {
	for _, x := range l {
		out = append(out, strings.Join(x, " "))
	}
	return
}

func TestCommands(t *testing.T) {
	edits := []Edit{
		{Rule: Rule{Action: Allow, Proto: "tcp", Ports: []string{"8000:8010"}, Zone: "home"}},
		{Rule: Rule{Action: Deny, From: "2001:db8::/32", Zone: "home"}},
		{Rule: Rule{Action: Allow, Proto: "udp", Ports: []string{"53"}, From: "192.0.2.0/24", Zone: "home"}, Remove: true},
	}
	want := []string{"ufw allow proto tcp from any to any port 8000:8010", "ufw prepend deny from 2001:db8::/32 to any", "ufw --force delete allow proto udp from 192.0.2.0/24 to any port 53"}
	if got := words(ufw{}.commands(edits, true)); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	want = []string{"firewall-cmd --permanent --zone=home --add-port=8000-8010/tcp", `firewall-cmd --permanent --zone=home --add-rich-rule=rule family="ipv6" source address="2001:db8::/32" drop`,
		`firewall-cmd --permanent --zone=home --remove-rich-rule=rule family="ipv4" source address="192.0.2.0/24" port port="53" protocol="udp" accept`, "firewall-cmd --reload"}
	if got := words(firewalld{}.commands(edits, true)); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestFirewalld(t *testing.T) {
	f := tree(t, map[string]string{
		"/etc/firewalld/firewalld.conf":           "DefaultZone=public\nLogDenied=off\n",
		"/usr/lib/firewalld/services/ssh.xml":     `<service><port protocol="tcp" port="22"/></service>`,
		"/usr/lib/firewalld/services/samba.xml":   `<service><port protocol="udp" port="137"/><port protocol="tcp" port="445"/></service>`,
		"/usr/lib/firewalld/zones/public.xml":     "broken",
		"/usr/lib/firewalld/zones/trusted.xml":    `<zone target="ACCEPT"/>`,
		"/usr/lib/firewalld/services/nothing.xml": `<service/>`,
		"/etc/firewalld/zones/public.xml": `<?xml version="1.0" encoding="utf-8"?><zone><short>Public</short><service name="ssh"/><service name="samba"/><service name="nothing"/><port port="8000-8010" protocol="udp"/>
<rule family="ipv4"><source address="192.0.2.7"/><drop/></rule>
<rule family="ipv6"><source address="2001:db8::/32"/><port port="80" protocol="tcp"/><accept/></rule>
<rule priority="-5"><source address="198.51.100.0/24"/><accept/></rule>
<rule family="ipv4"><source address="198.51.100.0/24" invert="True"/><drop/></rule></zone>`,
	})
	s := System{f, answers{"firewall-cmd --state": "running\n", "firewall-cmd --get-active-zones": "public (default)\n  interfaces: eth0\ntrusted\n  interfaces: eth1\n"}}
	v, err := s.Look(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Active || v.Incoming != Deny || !slices.Equal(v.Zones, []string{"public", "trusted"}) || len(v.Rules) != 8 {
		t.Fatalf("%+v", v)
	}
	if v.Rules[2].Special == "" || v.Rules[6].Special == "" || v.Rules[7].Special == "" || v.Rules[4].Special != "" || v.Rules[5].Special != "" {
		t.Errorf("%+v", v.Rules)
	}
	if v.Decide(addr("192.0.2.7"), 22, "tcp") != Deny || v.Decide(addr("198.51.100.9"), 22, "tcp") != Allow || v.Public(80, "tcp") != "2001:db8::/32" {
		t.Error("a prohibition counts before a permission, wherever it stands")
	}
}

func TestOwners(t *testing.T) {
	rule := func(table, chain, expr string) string {
		return `{"rule":{"family":"ip","table":"` + table + `","chain":"` + chain + `","expr":[` + expr + `]}}`
	}
	chain := func(table, name, policy string) string {
		return `{"chain":{"family":"ip","table":"` + table + `","name":"` + name + `","type":"filter","hook":"input","prio":0,"policy":"` + policy + `"}}`
	}
	jump := func(to string) string { return `{"counter":{"packets":1}},{"jump":{"target":"` + to + `"}}` }
	for what, c := range map[string]struct {
		in      []string
		names   []string
		foreign int
		docker  bool
	}{
		"empty": {nil, nil, 0, false},
		"only DAST": {[]string{chain("dast_guard", "input", "accept"), rule("dast_guard", "input", `{"drop":null}`)},
			[]string{"DAST protection"}, 0, false},
		"UFW and DAST": {[]string{chain("dast_guard", "input", "accept"), chain("filter", "INPUT", "drop"), rule("filter", "INPUT", jump("ufw-before-input")), rule("filter", "ufw-user-input", `{"accept":null}`)},
			[]string{"DAST protection", "ufw"}, 0, false},
		"Docker": {[]string{chain("filter", "INPUT", "accept"), `{"chain":{"family":"ip","table":"nat","name":"DOCKER"}}`, rule("nat", "DOCKER", `{"return":null}`)},
			[]string{"Docker"}, 0, true},
		"by hand":          {[]string{chain("mine", "in", "drop"), rule("mine", "in", `{"accept":null}`)}, nil, 2, false},
		"closed by policy": {[]string{chain("mine", "in", "drop")}, nil, 1, false},
		"only forwarding":  {[]string{`{"chain":{"family":"ip","table":"x","name":"f","type":"filter","hook":"forward","prio":0,"policy":"drop"}}`, rule("x", "f", `{"accept":null}`)}, nil, 0, false},
	} {
		o, err := parseRuleset(`{"nftables":[{"metainfo":{"version":"1"}}` + strings.Join(append([]string{""}, c.in...), ",") + `]}`)
		if err != nil || !slices.Equal(o.Names, c.names) || len(o.Foreign) != c.foreign || o.Docker != c.docker {
			t.Errorf("%s: %v %+v", what, err, o)
		}
	}
	if _, err := parseRuleset("x"); err == nil {
		t.Error("nonsense was accepted")
	}
	var o Owners
	o.saved("*nat\n:DOCKER - [0:0]\n-A INPUT -j x\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n-A INPUT -j ufw-before-input\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
	if !o.Docker || len(o.Foreign) != 1 || !slices.Contains(o.Names, UFW) {
		t.Errorf("%+v", o)
	}
}

func TestRules(t *testing.T) {
	for _, r := range []Rule{
		{Action: Allow, Proto: "tcp", Ports: []string{"80"}}, {Action: Allow, Ports: []string{"53"}}, {Action: Deny, From: "2001:db8::/32"}, {Action: Allow, Proto: "tcp", Ports: []string{"80", "443"}, From: "192.0.2.7"},
	} {
		if err := r.validate(); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	for _, r := range []Rule{
		{Action: Allow}, {Action: "flush", From: "192.0.2.7"}, {Action: Allow, Proto: "icmp", Ports: []string{"1"}}, {Action: Allow, Ports: []string{"1:5"}}, {Action: Allow, Proto: "tcp", Ports: []string{"0"}},
		{Action: Allow, Proto: "tcp", Ports: []string{"9:5"}}, {Action: Allow, Proto: "tcp", Ports: []string{"65536"}}, {Action: Allow, Proto: "tcp", Ports: []string{"80 from any"}}, {Action: Deny, From: "192.0.2.7/24"},
		{Action: Deny, From: "0.0.0.0/0"}, {Action: Deny, From: "127.0.0.1"}, {Action: Deny, From: "fe80::1%a\"b"}, {Action: Allow, From: "192.0.2.7", Zone: "--reload"}, {Action: Allow, From: "192.0.2.7", Comment: "a\nb"},
	} {
		if r.validate() == nil {
			t.Errorf("accepted: %+v", r)
		}
	}
	v := View{Tool: UFW, Active: true, Incoming: Deny}
	if e := v.openSSH([]int{22, 2222}); len(e) != 2 || !v.with(e).sshOpen(fsx.New(t.TempDir()), addr("192.0.2.1")) {
		t.Errorf("%+v", e)
	}
	v.Rules = []Rule{{Action: Allow, Proto: "tcp", Ports: []string{"22"}}}
	if e := v.openSSH([]int{22}); len(e) != 0 {
		t.Errorf("%+v", e)
	}
	block := v.with([]Edit{{Rule: Rule{Action: Deny, From: "192.0.2.0/24"}}})
	if block.Decide(addr("192.0.2.9"), 22, "tcp") != Deny || block.Decide(addr("198.51.100.9"), 22, "tcp") != Allow || len(v.Rules) != 1 {
		t.Error("a new prohibition stands first")
	}
}

func TestLog(t *testing.T) {
	got := parseLog(`2026-12-13T10:00:00+0000 h kernel: [UFW BLOCK] IN=ens3 OUT= MAC=1 SRC=192.0.2.7 DST=10.0.2.15 LEN=60 PROTO=TCP SPT=4 DPT=80 WINDOW=1
2026-12-13T10:00:01+0000 h kernel: [UFW BLOCK] IN=ens3 OUT= SRC=192.0.2.7 DST=10.0.2.15 PROTO=TCP SPT=5 DPT=80
2026-12-13T10:00:02+0000 h kernel: something else SRC=1.2.3.4
2026-12-13T10:00:03+0000 h kernel: filter_IN_public_REJECT: IN=ens3 SRC=2001:db8::1 PROTO=UDP DPT=53`)
	want := []Refused{{"2026-12-13T10:00:03+0000", "2001:db8::1", "53", "udp", "ens3", 1}, {"2026-12-13T10:00:01+0000", "192.0.2.7", "80", "tcp", "ens3", 2}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

func TestListening(t *testing.T) {
	s := System{fsx.New(t.TempDir()), answers{"ss --no-header --listening --tcp --udp --numeric": `udp   UNCONN 0      0         127.0.0.53%lo:53   0.0.0.0:*
tcp   LISTEN 0      128             0.0.0.0:22   0.0.0.0:*
tcp   LISTEN 0      128                [::]:22      [::]:*
udp   UNCONN 0      0    10.0.2.15%ens3:68   0.0.0.0:*
tcp   LISTEN 0      128               [::1]:631     [::]:*
tcp   LISTEN 0      5                     *:80         *:*
`}}
	got, err := s.listening(context.Background())
	if err != nil || !slices.Equal(got, []listener{{22, "tcp"}, {80, "tcp"}}) {
		t.Errorf("%v %v", got, err)
	}
}

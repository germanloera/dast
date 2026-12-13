package app_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/internal/ui/tui"
	"github.com/germanloera/dast/tests/fixtures"
)

// wired is a computer with two network cards and a VLAN, set up by ifupdown.
// It refuses everything that would change something.
type wired struct{}

func (wired) Look(n string) (string, error) {
	if slices.Contains([]string{"ip", "ifup", "ifdown"}, n) {
		return "/usr/sbin/" + n, nil
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (w wired) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	if _, err := w.Look(c.Name); err != nil {
		return execx.Result{}, err
	}
	switch a := strings.Join(c.Args, " "); {
	case a == "-j -d address show":
		return execx.Result{Stdout: `[{"ifname":"lo","link_type":"loopback","flags":["UP","LOWER_UP"]},
{"ifname":"eth0","link_type":"ether","address":"52:54:00:00:00:01","mtu":1500,"flags":["UP","LOWER_UP"],"addr_info":[{"local":"192.0.2.9","prefixlen":24,"scope":"global"}]},
{"ifname":"eth1","link_type":"ether","address":"52:54:00:00:00:02","mtu":1500,"flags":["UP"]},
{"ifname":"v7","link":"eth1","link_type":"ether","mtu":1500,"flags":["UP"],"linkinfo":{"info_kind":"vlan","info_data":{"id":7}}}]`}, nil
	case a == "-j -4 route show table main":
		return execx.Result{Stdout: `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"static"}]`}, nil
	case strings.HasPrefix(a, "-j"), slices.Contains(c.Args, "--no-act"):
		return execx.Result{}, nil
	}
	return execx.Result{}, errors.New("the test must not change anything: " + c.Name)
}

func networkApp(t *testing.T, front ui.Frontend) *app.App {
	host := fixtures.Host(t.TempDir(), nil)
	host.Run = wired{}
	for p, s := range map[string]string{
		"/etc/network/interfaces": "auto eth0 v7\niface eth0 inet static\n  address 192.0.2.9/24\n  gateway 192.0.2.1\niface v7 inet manual\n  pre-up ip link add link eth1 name v7 type vlan id 7\n",
		"/etc/resolv.conf":        "nameserver 192.0.2.53\n",
		"/proc/net/tcp":           "header\n0: 090200C0:0016 070200C0:C000 01\n",
	} {
		if err := os.MkdirAll(filepath.Dir(host.FS.Host(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(host.FS.Host(p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	env := &operation.Env{FS: host.FS, Run: host.Run, Now: time.Now, Log: logging.Discard(), Watch: func(string) error { return nil },
		Backups: backup.Store{FS: host.FS, Dir: backup.DefaultDir, Now: time.Now}}
	probe := network.Probe{
		Dial:   func(context.Context, string) error { return nil },
		Lookup: func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") },
	}
	return &app.App{UI: front, Host: host, Config: config.Default(), Log: logging.Discard(), Root: true, User: "root", Probe: &probe,
		Client: &permissions.Client{Suspend: front.Suspend, Local: func(ctx context.Context, r permissions.Request) permissions.Response {
			e := *env
			return permissions.Handle(ctx, &e, network.Registry(), r)
		}}}
}

func networkText(t *testing.T, lines ...string) (string, fsx.FS) {
	var out bytes.Buffer
	a := networkApp(t, text.New(strings.NewReader(strings.Join(append([]string{menu("Network Management")}, lines...), "\n")+"\n"), &out))
	return script(t, a, &out), a.Host.FS
}

func TestNetworkScreens(t *testing.T) {
	out, _ := networkText(t, "1", "1", "", "0", "4", "", "5", "", "0", "0")
	expect(t, out, "Gateway: 192.0.2.1 on eth0. DNS: 192.0.2.53.", "eth0", "192.0.2.9/24", "your SSH connection", "eth1", "no cable", "v7", "VLAN",
		"Controlled by: ifupdown", "from 192.0.2.7", "/etc/network/interfaces",
		"Connection Test", "names cannot be resolved", "Routes and DNS", "default")
	if strings.Contains(out, "Switch to NetworkManager") {
		t.Error("there is no Netplan to switch away from")
	}
}

func TestNetworkChangeIsExplained(t *testing.T) {
	out, f := networkText(t, "1", "2",
		"Fixed addresses", "192.0.2.300/24", "192.0.2.20/24", "192.0.2.1", "Off", "", "", "", "", "no", "0", "0", "0")
	expect(t, out, "Addresses of eth0", "Not accepted", "SSH connections (192.0.2.7 over eth0)", "log in again at 192.0.2.20", "return by themselves after 5 minutes",
		"192.0.2.20/24, gateway 192.0.2.1", "switched off")
	if !strings.Contains(f.ReadString("/etc/network/interfaces"), "192.0.2.9/24") {
		t.Error("changed without confirmation")
	}
	out, _ = networkText(t, "3", "4", "no", "0", "0", "0")
	expect(t, out, "Remove the VLAN v7")
}

func TestNetworkFullScreen(t *testing.T) {
	scr := tcell.NewSimulationScreen("UTF-8")
	scr.Init()
	scr.SetSize(80, 24)
	front := tui.New("test", true, scr)
	a := networkApp(t, front)
	done := make(chan error, 1)
	go func() { done <- front.Run(a.Main) }()
	wait := watch(t, scr)
	key := func(k tcell.Key, r rune) { scr.InjectKey(k, r, tcell.ModNone) }
	wait("System Overview")
	key(tcell.KeyRune, menuKey("Network Management"))
	wait("New Bond")
	wait("your SSH")
	key(tcell.KeyRune, '1')
	wait("Change Addresses")
	key(tcell.KeyRune, '1')
	wait("Hardware address")
	key(tcell.KeyCtrlC, 0)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not quit")
	}
}

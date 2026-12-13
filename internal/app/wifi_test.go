package app_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/tests/fixtures"
)

// answers is a computer that gives fixed answers and changes nothing.
type answers map[string]string

func (a answers) Look(n string) (string, error) {
	for k := range a {
		if k == n || strings.HasPrefix(k, n+" ") {
			return "/usr/bin/" + n, nil
		}
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (a answers) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	if v, ok := a[line]; ok {
		return execx.Result{Stdout: v}, nil
	}
	for k, v := range a {
		if strings.HasSuffix(k, "*") && strings.HasPrefix(line, strings.TrimSuffix(k, "*")) {
			return execx.Result{Stdout: v}, nil
		}
	}
	return execx.Result{}, errors.New("the test must not change anything: " + c.Name)
}

func answering(t *testing.T, run answers, files map[string]string, lines ...string) string {
	t.Helper()
	var out bytes.Buffer
	front := text.New(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out)
	host := fixtures.Host(t.TempDir(), nil)
	host.Run = run
	for p, s := range files {
		if err := os.MkdirAll(filepath.Dir(host.FS.Host(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(host.FS.Host(p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	env := &operation.Env{FS: host.FS, Run: host.Run, Now: time.Now, Log: logging.Discard(), Watch: func(string) error { return nil },
		Backups: backup.Store{FS: host.FS, Dir: backup.DefaultDir, Now: time.Now}}
	reg := operation.Merge(network.Registry(), firewall.Registry())
	a := &app.App{UI: front, Host: host, Config: config.Default(), Log: logging.Discard(), Root: true, User: "root",
		Client: &permissions.Client{Suspend: front.Suspend, Local: func(ctx context.Context, r permissions.Request) permissions.Response {
			e := *env
			return permissions.Handle(ctx, &e, reg, r)
		}}}
	return script(t, a, &out)
}

func TestWifiScreens(t *testing.T) {
	const uuid = "6f1c1a52-0000-4000-8000-000000000001"
	run := answers{
		"ip -j -d address show": `[{"ifname":"wlan0","link_type":"ether","address":"52:54:00:00:00:01","mtu":1500,"flags":["UP","LOWER_UP"]}]`, "ip -j*": "[]",
		"nmcli --terse --colors no --fields RUNNING,STARTUP general*":                     "running:started\n",
		"nmcli --terse --colors no --fields DEVICE,TYPE,STATE,CONNECTION,CON-UUID device": "wlan0:wifi:connected:Home:" + uuid + "\n",
		"nmcli --terse --colors no --fields NAME,UUID,TYPE,DEVICE,FILENAME connection":    "Home:" + uuid + ":802-11-wireless:wlan0:/etc/NetworkManager/system-connections/Home.nmconnection\n",
		"nmcli --terse --colors no --fields DEVICE,STATE device":                          "wlan0:connected\n",
		"nmcli --terse --colors no --fields WIFI-HW,WIFI radio":                           "enabled:enabled\n",
		"nmcli --terse --colors no --fields IN-USE,SSID,SIGNAL,SECURITY,FREQ*":            "*:Home:80:WPA2:2412 MHz\n :Caf\\:e:60:WPA2:5180 MHz\n :Old:50:WEP:2412 MHz\n :Work:40:WPA2 802.1X:2412 MHz\n",
		"nmcli --offline*": "[connection]\nid=Caf:e\n\n[wifi-security]\nkey-mgmt=wpa-psk\n",
		"nmcli --get-values 802-11-wireless.ssid --escape no connection show uuid " + uuid: "Home\n",
	}
	files := map[string]string{"/sys/class/net/wlan0/wireless/x": "", "/run/NetworkManager/x": ""}
	out := answering(t, run, files, menu("Wi-Fi Management"), "2", "short", "very secret 1", "no", "3", "", "4", "", "0", "0")
	expect(t, out, "connected to Home", "stored, CONNECTED", "Caf:e", "5 GHz", "WEP", "Connect to Caf:e", "Not accepted", "holds a password", "Not possible", "break it within minutes", "802.1X")
	if strings.Contains(out, "very secret 1") {
		t.Error("the password is shown")
	}
}

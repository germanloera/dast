package archive

import (
	"context"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/operation"
)

// walled has UFW and an SSH server.
type walled struct{ ports string }

func (walled) Look(n string) (string, error) {
	if n == "ufw" || n == "sshd" {
		return "/usr/sbin/" + n, nil
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (w walled) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	switch {
	case c.Name == "sshd" && c.Args[0] == "-T":
		return execx.Result{Stdout: w.ports}, nil
	case c.Name == "systemctl" || c.Name == "ufw" || c.Name == "sshd":
		return execx.Result{}, nil
	}
	return execx.Result{}, &execx.ErrMissingTool{Name: c.Name}
}

func tuple(port string) string {
	return "### tuple ### allow tcp " + port + " 0.0.0.0/0 any 0.0.0.0/0 in\n"
}

func TestNobodyIsLockedOut(t *testing.T) {
	const on, off = "ENABLED=yes\n", "ENABLED=no\n"
	for _, x := range []struct {
		name, area             string
		wall, rules, port      string // in the backup
		nowWall, nowRule, nowP string
		warn                   string
	}{
		{"the rule for SSH is missing", "firewall", on, tuple("80"), "22", on, tuple("22"), "22", "PORT 22"},
		{"switched on without a rule", "firewall", on, "", "22", off, "", "22", "PORT 22"},
		{"still open", "firewall", on, tuple("22") + tuple("80"), "22", on, tuple("22"), "22", ""},
		{"an application profile", "firewall", on, "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in\n", "22", on, tuple("22"), "22", ""},
		{"only for a link", "firewall", on, "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_lan0\n", "22", on, tuple("22"), "22", ""},
		{"only for a network", "firewall", on, "### tuple ### allow tcp 22 0.0.0.0/0 any 192.0.2.0/24 in\n", "22", on, tuple("22"), "22", ""},
		{"closed before", "firewall", on, tuple("80"), "22", on, tuple("81"), "22", ""},
		{"switched off", "firewall", off, tuple("22"), "22", on, tuple("22"), "22", "switch it off"},
		{"a port the firewall does not know", "ssh", on, tuple("22"), "2200", on, tuple("22"), "22", "PORT 2200"},
		{"a port that is open", "ssh", on, tuple("2200"), "2200", on, tuple("22") + tuple("2200"), "22", ""},
	} {
		env := system(t)
		state := func(wall, rules, port string) {
			put(t, env, "/etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\nIPV6=no\n")
			put(t, env, "/etc/ufw/ufw.conf", wall)
			put(t, env, "/etc/ufw/user.rules", rules)
			put(t, env, "/etc/ufw/user6.rules", "")
			put(t, env, "/etc/ssh/sshd_config.d/a.conf", "Port "+port+"\n")
		}
		state(x.wall, x.rules, x.port)
		id := saved(t, env, false, x.area)
		state(x.nowWall, x.nowRule, x.nowP)
		env.Run = walled{"port " + x.port + "\npubkeyauthentication yes\npasswordauthentication yes\n"}
		r := &restore{p: RestoreParams{ID: id, Area: x.area}}
		p, err := operation.Prepare(context.Background(), env, r)
		if err != nil {
			t.Fatal(err)
		}
		w := strings.Join(p.Warnings, "\n")
		if x.warn != "" && !strings.Contains(w, x.warn) || x.warn == "" && (strings.Contains(w, "NOBODY") || strings.Contains(w, "switch it off")) {
			t.Errorf("%s: %s", x.name, w)
		}
		if strings.HasPrefix(x.warn, "PORT") {
			now, err := firewall.System{FS: env.FS, Run: env.Run}.Look(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			// What nobody saw coming is not left like that.
			put(t, env, "/run/systemd/system/x", "")
			r.before = door{[]int{22}, now}
			if x.area == "firewall" {
				state(x.wall, x.rules, x.port)
			}
			if err := r.reachable(context.Background(), env); err != nil {
				t.Errorf("%s: confirmed, but %v", x.name, err)
			}
			r.named = nil
			if err := r.reachable(context.Background(), env); err == nil {
				t.Errorf("%s: the closed port was not noticed", x.name)
			}
		}
	}
}

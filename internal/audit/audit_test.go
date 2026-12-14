package audit

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/users"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func wall(allow ...string) firewall.View {
	v := firewall.View{Tool: firewall.UFW, Active: true, Incoming: firewall.Deny}
	for _, p := range allow {
		v.Rules = append(v.Rules, firewall.Rule{Action: firewall.Allow, Proto: "tcp", Ports: []string{p}})
	}
	return v
}

// good is a computer that is in order.
func good() Facts {
	any4, lo := netip.IPv4Unspecified(), netip.MustParseAddr("127.0.0.1")
	return Facts{Root: true,
		Users: Known[*users.DB]{V: &users.DB{Shadow: true, Users: []users.User{{Name: "root", Password: users.PasswordLocked, Shell: "/bin/bash", ExpiresOn: -1}, {Name: "ann", UID: 1000, GID: 1000, Password: users.PasswordSet, Shell: "/bin/bash", ExpiresOn: -1}},
			Groups: []users.Group{{Name: "sudo", GID: 27, Members: []string{"ann"}}, {Name: "docker", GID: 99}}}},
		SSH:     Known[sshd.Status]{V: sshd.Status{Running: true, Ports: []int{22}, Values: map[string]string{sshd.MaxTries: "6", sshd.LoginGrace: "120", sshd.KeyAuth: "yes"}, Access: []sshd.Access{{User: "root"}, {User: "ann", Admin: true, Key: true}}}},
		Guard:   Known[guard.View]{V: guard.View{Installed: true, Status: &guard.Status{Active: true}}},
		Wall:    Known[firewall.View]{V: wall("22")},
		Listen:  Known[[]Listener]{V: []Listener{{"tcp", any4, 22, "sshd"}, {"tcp", lo, 3306, "mariadbd"}, {"tcp", any4, 5432, "postgres"}}},
		Update:  Known[Update]{V: Update{Lists: now.Add(-time.Hour)}},
		Auto:    "enabled",
		Backups: Known[[]Saved]{V: []Saved{{now.Add(-time.Hour), "settings"}}}}
}

func worst(r Report) (out []string) {
	for _, f := range r.Findings {
		if f.Class != Information {
			out = append(out, f.Class.String()+" "+f.Area+": "+f.What)
		}
	}
	return
}

func TestNoFalseAlarm(t *testing.T) {
	r := Judge(good(), "x", now)
	if l := worst(r); len(l) > 0 {
		t.Errorf("%q", l)
	}
	if len(r.Areas) != 16 {
		t.Errorf("%d areas", len(r.Areas))
	}
	for _, a := range r.Areas {
		if a.State == Unchecked || a.State == Partly {
			t.Errorf("%+v", a)
		}
	}
}

func TestEveryFinding(t *testing.T) {
	any4 := netip.IPv4Unspecified()
	for _, c := range []struct {
		class  Class
		area   string
		what   string
		change func(*Facts)
	}{
		{High, RootLogin, "root can log in through SSH with a password", func(f *Facts) { f.SSH.V.Access[0].Password = true }},
		{Warning, RootLogin, "root can log in through SSH with a key", func(f *Facts) { f.SSH.V.Access[0].Key = true }},
		{Critical, RootLogin, "eve has the user number 0", func(f *Facts) {
			f.Users.V.Users = append(f.Users.V.Users, users.User{Name: "eve", Shell: "/bin/sh", Password: users.PasswordSet, ExpiresOn: -1})
		}},
		{Critical, Admins, "ann has an empty password", func(f *Facts) { f.Users.V.Users[1].Password = users.PasswordEmpty }},
		{Warning, Admins, "members of the group docker: ann", func(f *Facts) { f.Users.V.Groups[1].Members = []string{"ann"} }},
		{Warning, Policies, "20 attempts", func(f *Facts) { f.SSH.V.Values[sshd.MaxTries] = "20" }},
		{Warning, Policies, "without end", func(f *Facts) { f.SSH.V.Values[sshd.LoginGrace] = "0" }},
		{Warning, Policies, "login with keys is switched off", func(f *Facts) { f.SSH.V.Values[sshd.KeyAuth] = "no" }},
		{Warning, Passwords, "with a password: ann", func(f *Facts) { f.SSH.V.Access[1].Password = true; f.Guard.V = guard.View{} }},
		{Warning, Keys, "nobody but root", func(f *Facts) { f.SSH.V.Access = f.SSH.V.Access[:1] }},
		{Warning, Blocked, "nothing stops the guessing", func(f *Facts) { f.SSH.V.Access[1].Password = true; f.Guard.V = guard.View{} }},
		{High, Blocked, "does not work", func(f *Facts) { f.Guard.V.Status = nil }},
		{Warning, Failures, "150 failed logins from 2 addresses", func(f *Facts) {
			f.Guard.V = guard.View{}
			f.Failed.V = map[string]int{"192.0.2.1": 100, "192.0.2.2": 50}
		}},
		{Warning, Firewall, "no firewall", func(f *Facts) { f.Wall.V = firewall.View{} }},
		{Warning, Firewall, "lets everything in", func(f *Facts) { f.Wall.V.Incoming = firewall.Allow }},
		{High, Exposed, "5432/tcp (postgres) can be reached by everybody", func(f *Facts) { f.Wall.V = wall("22", "5432") }},
		{Warning, Exposed, "5432/tcp (postgres) can be reached by 192.168.1.0/24", func(f *Facts) {
			f.Wall.V.Rules = append(f.Wall.V.Rules, firewall.Rule{Action: firewall.Allow, Proto: "tcp", Ports: []string{"5432"}, From: "192.168.1.0/24"})
		}},
		{High, Remote, "5900/tcp (qemu) can be reached", func(f *Facts) {
			f.Wall.V = firewall.View{}
			f.Listen.V = append(f.Listen.V, Listener{"tcp", any4, 5900, "qemu"})
		}},
		{High, Updates, "2 security updates are waiting: a, b", func(f *Facts) { f.Update.V.Security = []string{"a", "b"} }},
		{Warning, Updates, "older than a week", func(f *Facts) { f.Update.V.Lists = now.AddDate(0, 0, -8) }},
		{Warning, Updates, "never fetched", func(f *Facts) { f.Update.V.Lists = time.Time{} }},
		{Warning, Updates, "must be restarted", func(f *Facts) { f.Update.V.Restart = true }},
		{Warning, Unattended, "not installed by themselves", func(f *Facts) { f.Auto = "not configured" }},
		{High, Containers, "container web: it runs privileged", func(f *Facts) {
			f.Docker.V.Engine = &docker.Engine{}
			f.Docker.V.Containers = []docker.Container{{Name: "web", Points: []docker.Point{{Kind: docker.PointPrivileged, Text: "it runs privileged"}}}}
		}},
		{Critical, Remote, "Docker takes orders over the network", func(f *Facts) { f.Docker.V.TCP = []docker.Listener{{Address: "0.0.0.0:2375"}} }},
		{Critical, Permissions, "/etc/shadow can be read", func(f *Facts) { f.Open.V = []Open{{"/etc/shadow", "can be read by every user", Critical}} }},
		{Warning, Backups, "no backup", func(f *Facts) { f.Backups.V = nil }},
		{Warning, Backups, "last backup is from 2026-10", func(f *Facts) { f.Backups.V[0].Time = now.AddDate(0, -2, 0) }},
		{High, Remote, "Cockpit can be reached by: everybody", func(f *Facts) {
			f.Cockpit.V = cockpit.View{Installed: true, Active: true, Open: true, Reach: "everybody"}
		}},
		{Warning, Remote, "Cockpit can be reached by: 10.0.0.0/8", func(f *Facts) {
			f.Cockpit.V = cockpit.View{Installed: true, Active: true, Open: true, Reach: "10.0.0.0/8"}
		}},
	} {
		f := good()
		c.change(&f)
		r := Judge(f, "x", now)
		ok := false
		for _, x := range r.Findings {
			ok = ok || x.Class == c.class && x.Area == c.area && strings.Contains(x.What, c.what) && x.Why != "" && x.How != ""
		}
		if !ok {
			t.Errorf("%v %s %q was not found in %q", c.class, c.area, c.what, worst(r))
		}
	}
}

// What cannot be read is never fine.
func TestUnchecked(t *testing.T) {
	bad := errors.New("broken")
	for area, spoil := range map[string]func(*Facts){
		RootLogin: func(f *Facts) { f.Users.Err, f.SSH.Err = bad, bad }, Admins: func(f *Facts) { f.Users.Err = bad },
		Policies: func(f *Facts) { f.SSH.Err = bad }, Passwords: func(f *Facts) { f.SSH.Err = bad }, Keys: func(f *Facts) { f.SSH.Err = bad },
		Failures: func(f *Facts) { f.Failed.Err = bad }, Blocked: func(f *Facts) { f.Guard.Err = bad },
		Ports: func(f *Facts) { f.Listen.Err = bad }, Exposed: func(f *Facts) { f.Listen.Err = bad }, Firewall: func(f *Facts) { f.Wall.Err = bad },
		Updates: func(f *Facts) { f.Update.Err = bad }, Containers: func(f *Facts) { f.Docker.Err = bad },
		Permissions: func(f *Facts) { f.Open.Err = bad }, Backups: func(f *Facts) { f.Backups.Err = bad }, Remote: func(f *Facts) { f.Cockpit.Err = bad },
	} {
		f := good()
		spoil(&f)
		for _, a := range Judge(f, "x", now).Areas {
			if a.Name == area && (a.State != Unchecked && a.State != Partly || len(a.Notes) == 0 || a.Notes[0] != "broken") {
				t.Errorf("%+v", a)
			}
		}
	}
	// A firewall that cannot be read counts as open.
	f := good()
	f.Wall.Err = bad
	if l := strings.Join(worst(Judge(f, "x", now)), "\n"); !strings.Contains(l, "5432/tcp (postgres) can be reached by perhaps everybody") {
		t.Error(l)
	}
}

func TestReportsStayTheSame(t *testing.T) {
	first := ""
	for range 30 {
		f := good()
		f.Wall.V = firewall.View{}
		f.Failed.V = map[string]int{"192.0.2.1": 5, "192.0.2.2": 5, "192.0.2.3": 5, "192.0.2.4": 5}
		for _, p := range []int{21, 23, 3306, 5900, 6379, 8000} {
			f.Listen.V = append(f.Listen.V, Listener{"tcp", netip.IPv4Unspecified(), p, "x"})
		}
		for _, g := range []string{"disk", "lxd", "libvirt"} {
			f.Users.V.Groups = append(f.Users.V.Groups, users.Group{Name: g, GID: 5, Members: []string{"b", "a"}})
		}
		rand.Shuffle(len(f.Users.V.Groups), func(i, j int) {
			f.Users.V.Groups[i], f.Users.V.Groups[j] = f.Users.V.Groups[j], f.Users.V.Groups[i]
		})
		b, err := json.Marshal(Judge(f, "x", now))
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = string(b)
		} else if first != string(b) {
			t.Fatalf("%s\n%s", first, b)
		}
	}
	var r Report
	if err := json.Unmarshal([]byte(first), &r); err != nil || len(r.Findings) == 0 {
		t.Error(err)
	}
}

type tools map[string]string

func (f tools) Look(n string) (string, error) {
	if _, ok := f[n]; ok {
		return "/usr/sbin/" + n, nil
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (f tools) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	if s, ok := f[c.Name]; ok {
		return execx.Result{Stdout: s}, nil
	}
	return execx.Result{}, &execx.ErrMissingTool{Name: c.Name}
}

func tree(t *testing.T, files map[string]os.FileMode) *operation.Env {
	f := fsx.New(t.TempDir())
	for p, m := range files {
		os.MkdirAll(f.Host(path.Dir(p)), 0o755)
		os.WriteFile(f.Host(p), nil, 0o600)
		if err := os.Chmod(f.Host(p), m); err != nil {
			t.Fatal(err)
		}
	}
	return &operation.Env{FS: f, Run: tools{}, Now: func() time.Time { return now }, Backups: backup.Store{FS: f, Dir: "/var/lib/dast/backups", Now: time.Now}}
}

func TestOpenFiles(t *testing.T) {
	env := tree(t, map[string]os.FileMode{"/etc/shadow": 0o644, "/etc/passwd": 0o644, "/etc/cron.d/x": 0o666, "/etc/ssh/ssh_host_rsa_key": 0o644, "/etc/ssh/ssh_host_rsa_key.pub": 0o644, "/home/ann/.ssh/id_rsa": 0o644, "/home/ann/.ssh/id_rsa.pub": 0o644, "/home/ann/.ssh/authorized_keys": 0o602})
	os.Symlink("/dev/null", env.FS.Host("/etc/link"))
	l, err := open(env, &users.DB{Users: []users.User{{Name: "ann", UID: 1000, GID: 1000, Home: "/home/ann", Shell: "/bin/bash"}}})
	if err != nil {
		t.Error(err)
	}
	got := map[string]string{}
	for _, o := range l {
		got[o.Path] = o.Grave.String() + " " + o.What
	}
	for p, w := range map[string]string{"/etc/shadow": "critical can be read by every user", "/etc/cron.d/x": "critical can be changed by every user", "/etc/ssh/ssh_host_rsa_key": "high can be read by every user",
		"/home/ann/.ssh/id_rsa": "high can be read by every user", "/home/ann/.ssh/authorized_keys": "high can be changed by every user"} {
		if got[p] != w {
			t.Errorf("%s: %q", p, got[p])
		}
		delete(got, p)
	}
	if len(got) > 0 {
		t.Errorf("%v", got)
	}
}

func TestListeners(t *testing.T) {
	env := tree(t, nil)
	env.Run = tools{"ss": `udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=1,fd=1))
udp   UNCONN 0      0      [fe80::1%eth0]:546        [::]:*
tcp   LISTEN 0      128    *:9090        *:*    users:(("systemd",pid=1,fd=1))
tcp   LISTEN 0      128    [::ffff:127.0.0.1]:80        *:*
`}
	l, err := listeners(context.Background(), env)
	if err != nil || len(l) != 4 || !l[0].local() || l[0].Program != "systemd-resolve" || !l[1].local() || l[2].local() || l[3].Port != 9090 || !l[3].Addr.IsUnspecified() {
		t.Errorf("%+v %v", l, err)
	}
	env.Run = tools{"ss": "nonsense\n"}
	if _, err := listeners(context.Background(), env); err == nil {
		t.Error("nonsense was accepted")
	}
}

// A computer without any of the programs: nothing is fine that was not seen.
func TestNothingThere(t *testing.T) {
	env := tree(t, map[string]os.FileMode{"/etc/passwd": 0o644, "/etc/group": 0o644})
	env.Run = tools{"sshd": ""}
	r := Run(context.Background(), env)
	if r.Root {
		t.Error("root without /etc/shadow")
	}
	for _, a := range r.Areas {
		if a.State == Fine {
			t.Errorf("%+v", a)
		}
	}
}

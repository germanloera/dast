package sshd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@b"

func print() string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		panic(err)
	}
	return ssh.FingerprintSHA256(k)
}

// fake evaluates the files like sshd and answers for systemctl and journalctl.
type fake struct {
	fs      fsx.FS
	log     string
	calls   []string
	reloads int
	stopped bool
	badLoad bool
}

func (f *fake) Look(n string) (string, error) { return "/usr/bin/" + n, nil }

func (f *fake) eval(user string) (string, error) {
	first := map[string]string{"permitrootlogin": "without-password", "passwordauthentication": "yes", "pubkeyauthentication": "yes", "kbdinteractiveauthentication": "yes",
		"maxauthtries": "6", "logingracetime": "120", "clientaliveinterval": "0", "channeltimeout": "none", "usepam": "no", "authorizedkeysfile": ".ssh/authorized_keys", "authenticationmethods": "any"}
	set, lists, match := map[string]bool{}, []string{}, map[string]string{}
	var read func(p string) error
	read = func(p string) error {
		in, mine := false, false
		for _, l := range strings.Split(f.fs.ReadString(p), "\n") {
			x := strings.Fields(l)
			if len(x) == 0 || x[0][0] == '#' {
				continue
			}
			k, v := strings.ToLower(x[0]), strings.Join(x[1:], " ")
			switch {
			case k == "include":
				for _, q := range f.fs.Glob(v) {
					if err := read(q); err != nil {
						return err
					}
				}
			case k == "match":
				in, mine = true, x[2] == user
			case k == "bogus":
				return errors.New("Bad configuration option: bogus")
			case strings.HasPrefix(k, "allow"):
				for _, n := range x[1:] {
					lists = append(lists, k+" "+n)
				}
			case in && mine:
				match[k] = v
			case !in && !set[k]:
				set[k], first[k] = true, v
			}
		}
		return nil
	}
	if err := read(Main); err != nil {
		return "", err
	}
	out := "listenaddress 127.0.0.1:22\n" + strings.Join(lists, "\n") + "\n"
	for k, v := range first {
		if m, ok := match[k]; ok {
			v = m
		}
		out += k + " " + v + "\n"
	}
	return out, nil
}

func (f *fake) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	f.calls = append(f.calls, c.Name+" "+strings.Join(c.Args, " "))
	switch c.Name {
	case "sshd":
		user := ""
		if len(c.Args) > 2 {
			user, _, _ = strings.Cut(strings.TrimPrefix(c.Args[2], "user="), ",")
		}
		out, err := f.eval(user)
		if err != nil {
			return execx.Result{}, &execx.ExitError{Name: "sshd", Code: 255, Stderr: err.Error()}
		}
		return execx.Result{Stdout: out}, nil
	case "journalctl":
		return execx.Result{Stdout: f.log}, nil
	case "systemctl":
		if slices.Contains(c.Args, "reload") {
			f.reloads++
			if f.badLoad {
				return execx.Result{}, &execx.ExitError{Name: "systemctl", Code: 1}
			}
			return execx.Result{}, nil
		}
		active := "active"
		if f.stopped || strings.HasSuffix(c.Args[len(c.Args)-1], ".socket") {
			active = "inactive"
		}
		return execx.Result{Stdout: fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=%s\nUnitFileState=enabled\n", c.Args[len(c.Args)-1], active)}, nil
	}
	return execx.Result{}, &execx.ErrMissingTool{Name: c.Name}
}

func setup(t *testing.T) (*operation.Env, *fake) {
	t.Helper()
	f := fsx.New(t.TempDir())
	for p, s := range map[string]string{
		Main:                               "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nMatch User carol\n PasswordAuthentication no\n",
		Dir + "/50-cloud-init.conf":        "PasswordAuthentication yes\n",
		"/etc/passwd":                      "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\n",
		"/etc/shadow":                      "root:*:1:0:99999:7:::\nalice:$y$x:1:0:99999:7:::\nbob:$y$x:1:0:99999:7:::\ncarol:$y$x:1:0:99999:7:::\n",
		"/etc/group":                       "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\nbob:x:1001:\ncarol:x:1002:\n",
		"/home/alice/.ssh/authorized_keys": "# mine\n" + pub + "\n",
		"/run/systemd/system/x":            "",
	} {
		os.MkdirAll(filepath.Dir(f.Host(p)), 0o755)
		if err := os.WriteFile(f.Host(p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r := &fake{fs: f}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	env := &operation.Env{FS: f, Run: r, Now: func() time.Time { return now }, Log: logging.Discard(), User: "alice",
		Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}, Watch: func(string) error { return nil }}
	wait = 0
	Probe = func(string) (string, error) { return "SSH-2.0-test\r\n", nil }
	return env, r
}

func proof(f *fake, user, print string) {
	f.log = fmt.Sprintf("1765500000.000001 host sshd-session[7]: Accepted publickey for %s from 192.168.1.5 port 50000 ssh2: ED25519 %s\n", user, print)
}

func do(t *testing.T, env *operation.Env, p Params) (operation.Plan, operation.Outcome, error) {
	t.Helper()
	op := newChange(p)
	plan, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		return plan, operation.Outcome{}, err
	}
	b, _ := json.Marshal(p)
	o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: plan.Digest()}.WithParams(b))
	env.FS.Remove(operation.TrialPath) // the user confirms
	return plan, o, nil
}

func refused(t *testing.T, env *operation.Env, set map[string]string, want string) {
	t.Helper()
	if _, _, err := do(t, env, Params{Set: set}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%v: expected a refusal with %q, got %v", set, want, err)
	}
	if env.FS.Exists(File) {
		t.Error("a refused change wrote the file")
	}
}

func TestPasswordLoginNeedsProof(t *testing.T) {
	env, f := setup(t)
	off := map[string]string{PasswordAuth: "no"}
	refused(t, env, off, "only after a login with a key has worked")
	proof(f, "alice", "SHA256:aaaa") // a key that is no longer authorized
	refused(t, env, off, "only after a login with a key has worked")
	proof(f, "bob", print()) // not an administrator
	refused(t, env, off, "only after a login with a key has worked")
	proof(f, "alice", print())
	p, o, err := do(t, env, Params{Set: off})
	if err != nil || o.Status != operation.Done || o.Trial == nil || p.Trial == 0 {
		t.Fatal(err, o)
	}
	if got := env.FS.ReadString(File); !strings.HasSuffix(got, "\nPasswordAuthentication no\nKbdInteractiveAuthentication no") {
		t.Errorf("%q", got)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "bob") || f.reloads != 1 {
		t.Error(p.Warnings, f.reloads)
	}
}

func TestNobodyIsLockedOut(t *testing.T) {
	env, f := setup(t)
	proof(f, "alice", print())
	for _, set := range []map[string]string{
		{AllowUsers: "bob"}, {AllowGroups: "bob"}, {KeyAuth: "no", PasswordAuth: "no"},
	} {
		refused(t, env, set, "no administrator could log in")
	}
	refused(t, env, map[string]string{MaxTries: "1"}, "whole number")
	refused(t, env, map[string]string{RootLogin: "maybe"}, "not possible")
	refused(t, env, map[string]string{AllowUsers: "a\nPermitRootLogin"}, "invalid user name")
	refused(t, env, map[string]string{"banner": "/etc/shadow"}, "unknown setting")
	// With a limited key, the password is the only way in for alice.
	os.WriteFile(env.FS.Host("/home/alice/.ssh/authorized_keys"), []byte(`command="backup" `+pub+"\n"), 0o600)
	refused(t, env, map[string]string{PasswordAuth: "no"}, "no administrator could log in")
}

func TestSettingsAndReset(t *testing.T) {
	env, f := setup(t)
	_, o, err := do(t, env, Params{Set: map[string]string{RootLogin: "no", MaxTries: "3", LoginGrace: "30", AliveEvery: "60", IdleTimeout: "15", AllowGroups: "sudo  bob"}})
	if err != nil || o.Status != operation.Done {
		t.Fatal(err, o)
	}
	want := header + "PermitRootLogin no\nMaxAuthTries 3\nLoginGraceTime 30\nClientAliveInterval 60\nChannelTimeout session:*=15m\nAllowGroups sudo bob\n"
	if b, _ := env.FS.ReadFile(File); string(b) != want {
		t.Errorf("%s", b)
	}
	st := &status{}
	if err := st.Apply(context.Background(), env); err != nil || st.s.Values[IdleTimeout] != "15" || st.s.Managed[AllowGroups] != "sudo bob" || st.s.Conflict != "" {
		t.Errorf("%v %+v", err, st.s)
	}
	for _, a := range st.s.Access {
		if a.Any() != (a.User == "alice" || a.User == "bob") {
			t.Errorf("%+v", a)
		}
	}
	// Other settings stay when one changes, and an empty list lifts the limit.
	if _, o, err = do(t, env, Params{Set: map[string]string{AllowGroups: "", MaxTries: "4"}}); err != nil || o.Status != operation.Done {
		t.Fatal(err, o)
	}
	if b := env.FS.ReadString(File); !strings.Contains(b, "PermitRootLogin no") || !strings.Contains(b, "MaxAuthTries 4") || strings.Contains(b, "AllowGroups") {
		t.Error(b)
	}
	if p, _, err := do(t, env, Params{Set: map[string]string{MaxTries: "4"}}); err != nil || !p.Nothing {
		t.Error("the same value again is no change", err)
	}
	if _, o, err = do(t, env, Params{Reset: true}); err != nil || o.Status != operation.Done || env.FS.Exists(File) {
		t.Error(err, o)
	}
	f.stopped = true
	if p, o, err := do(t, env, Params{Set: map[string]string{MaxTries: "4"}}); err != nil || o.Status != operation.Done || p.Trial != 0 {
		t.Error("a stopped server needs no trial", err, o)
	}
}

func TestFailuresAreUndone(t *testing.T) {
	env, f := setup(t)
	set := Params{Set: map[string]string{MaxTries: "3"}}
	other := env.FS.Host(Dir + "/00-a.conf")
	os.WriteFile(other, []byte("MaxAuthTries 9\n"), 0o644)
	if _, o, err := do(t, env, set); err != nil || o.Status != operation.RolledBack || !strings.Contains(o.Error, "00-a.conf") || env.FS.Exists(File) {
		t.Error(err, o)
	}
	os.Remove(other)
	Probe = func(string) (string, error) { return "", errors.New("connection refused") }
	if _, o, err := do(t, env, set); err != nil || o.Status != operation.RollbackFailed || env.FS.Exists(File) {
		t.Error(err, o)
	}
	Probe = func(string) (string, error) { return "SSH-2.0-test\r\n", nil }
	f.badLoad = true
	if _, o, err := do(t, env, set); err != nil || o.Status != operation.RollbackFailed || env.FS.Exists(File) {
		t.Error(err, o)
	}
}

func TestForeignFiles(t *testing.T) {
	env, _ := setup(t)
	set := Params{Set: map[string]string{MaxTries: "3"}}
	os.WriteFile(env.FS.Host(File), []byte(header+"MaxAuthTries 3\nBanner /etc/issue\n"), 0o644)
	if _, _, err := do(t, env, set); err == nil || !strings.Contains(err.Error(), "edited by hand") {
		t.Error(err)
	}
	os.Remove(env.FS.Host(File))
	os.WriteFile(env.FS.Host(Main), []byte("UsePAM yes\n"), 0o644)
	if _, _, err := do(t, env, set); err == nil || !strings.Contains(err.Error(), "does not read") {
		t.Error(err)
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		patterns, name string
		unsure, want   bool
	}{
		{"alice bob", "bob", false, true}, {"al*", "alice", false, true}, {"* !bob", "bob", false, false}, {"alice", "bob", false, false},
		{"alice@10.0.0.*", "alice", false, false}, {"alice@10.0.0.*", "alice", true, true},
	} {
		if got := matches(strings.Fields(c.patterns), []string{c.name}, c.unsure); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

package packages

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages/sources"
)

const simulation = `Reading package lists...
Remv old-tool [1.0-1]
Purg gone [2.0] [needs:amd64 ]
Inst tmux (3.5a-3 Debian:13.8/stable [amd64])
Inst libc6 [2.41-12+deb13u5] (2.41-12+deb13u6 Debian-Security:13/stable-security [amd64]) [libc6-dev:amd64 ]
Inst libx:i386 [1:2.0] (1:2.1 Debian:13.8/stable, Debian-Security:13/stable-security [i386])
Conf tmux (3.5a-3 Debian:13.8/stable [amd64])
`

func TestParseSimulation(t *testing.T) {
	want := []Step{
		{"old-tool", "remove", "1.0-1", "", ""},
		{"gone", "purge", "2.0", "", ""},
		{"tmux", "install", "", "3.5a-3", "Debian:13.8/stable"},
		{"libc6", "upgrade", "2.41-12+deb13u5", "2.41-12+deb13u6", "Debian-Security:13/stable-security"},
		{"libx:i386", "upgrade", "1:2.0", "1:2.1", "Debian:13.8/stable, Debian-Security:13/stable-security"},
	}
	got := parseSimulation(simulation)
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	if got[2].Security() || !got[3].Security() {
		t.Error("security origin")
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"g++", "libc6", "libx:i386", "0ad", "libstdc++6"} {
		if err := ValidName(n); err != nil {
			t.Error(err)
		}
	}
	for _, n := range []string{"", "a", "tmux-", "-y", "--purge", "Tmux", "tmux=1", "tmux/sid", "a b", "./x.deb", "tmux;id", "*"} {
		if ValidName(n) == nil {
			t.Errorf("accepted %q", n)
		}
	}
}

const dpkgStatus = "dpkg\tamd64\t1.22\tii \tyes\tno\trequired\t10\td\n" +
	"openssh-server\tamd64\t10\tii \tno\tno\toptional\t10\td\n" +
	"kate\tamd64\t4\tii \tno\tno\toptional\t10\td\n" +
	"libx\ti386\t2\tii \tno\tno\toptional\t10\td\n"

func newEnv(t *testing.T, out map[string]string) (*operation.Env, *execx.Fake) {
	f := fsx.New(t.TempDir())
	for _, d := range []string{"/etc/apt/sources.list.d", "/etc/apt/preferences.d", "/run"} {
		if err := os.MkdirAll(f.Host(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake := &execx.Fake{Out: map[string]string{"dpkg --print-architecture": "amd64\n", "dpkg-query -W -f " + dpkgFormat: dpkgStatus}}
	for k, v := range out {
		fake.Out[k] = v
	}
	return &operation.Env{FS: f, Run: fake, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}, fake
}

func plan(t *testing.T, env *operation.Env, id string, params any) (operation.Operation, operation.Plan, error) {
	t.Helper()
	b, _ := json.Marshal(params)
	op, err := Registry().New(id, b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := operation.Prepare(context.Background(), env, op)
	return op, p, err
}

func policy(n, inst, cand string) string {
	return n + ":\n  Installed: " + inst + "\n  Candidate: " + cand + "\n  Version table:\n"
}

func TestPlanLevels(t *testing.T) {
	sim := "apt-get -s -o Debug::NoLocking=1 "
	for name, c := range map[string]struct {
		p             ChangeParams
		out           map[string]string
		level         operation.Level
		undo, refused bool
	}{
		"install": {ChangeParams{Action: Install, Names: []string{"tmux"}}, map[string]string{"apt-cache policy -- tmux": policy("tmux", "(none)", "3"),
			sim + "--no-install-recommends install -- tmux": "Inst tmux (3 D [amd64])\n"}, operation.Reversible, true, false},
		"install with upgrade": {ChangeParams{Action: Install, Names: []string{"tmux"}, Recommends: true}, map[string]string{"apt-cache policy -- tmux": policy("tmux", "(none)", "3"),
			sim + "--install-recommends install -- tmux": "Inst kate [4] (5 D [amd64])\nInst tmux (3 D [amd64])\n"}, operation.Reversible, false, false},
		"remove": {ChangeParams{Action: Remove, Names: []string{"kate"}}, map[string]string{"apt-cache policy -- kate": policy("kate", "4", "4"),
			sim + "remove -- kate": "Remv kate [4]\n"}, operation.Reversible, false, false},
		"purge": {ChangeParams{Action: Purge, Names: []string{"kate"}}, map[string]string{"apt-cache policy -- kate": policy("kate", "4", "4"),
			sim + "purge -- kate": "Purg kate [4]\n"}, operation.Destructive, false, false},
		"remove SSH": {ChangeParams{Action: Remove, Names: []string{"openssh-server"}}, map[string]string{"apt-cache policy -- openssh-server": policy("openssh-server", "10", "10"),
			sim + "remove -- openssh-server": "Remv openssh-server [10]\n"}, operation.Destructive, false, false},
		"remove essential": {ChangeParams{Action: Remove, Names: []string{"kate"}}, map[string]string{"apt-cache policy -- kate": policy("kate", "4", "4"),
			sim + "remove -- kate": "Remv kate [4]\nRemv dpkg [1.22]\nInst dpkg:i386 (1.22 D [i386])\n"}, 0, false, true},
		"not available": {ChangeParams{Action: Install, Names: []string{"steam"}}, map[string]string{"apt-cache policy -- steam": policy("steam", "(none)", "(none)")}, 0, false, true},
		"unknown":       {ChangeParams{Action: Install, Names: []string{"nosuch"}}, map[string]string{"apt-cache policy -- nosuch": ""}, 0, false, true},
		"no names":      {ChangeParams{Action: Remove}, nil, 0, false, true},
		"bad action":    {ChangeParams{Action: "autoclean"}, nil, 0, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			env, fake := newEnv(t, c.out)
			op, p, err := plan(t, env, ChangeID, c.p)
			if c.refused {
				if err == nil {
					t.Fatalf("accepted: %+v", p)
				}
				return
			}
			if err != nil || op.Level() != c.level || (p.Undo != "") != c.undo || (p.NoUndo != "") == c.undo || (p.Phrase != "") != (c.level == operation.Destructive) {
				t.Fatalf("level %v, %+v, %v", op.Level(), p, err)
			}
			for _, call := range fake.Calls() {
				if strings.HasPrefix(call, "apt-get") && !strings.Contains(call, "-s ") && !strings.Contains(call, "--print-uris") {
					t.Errorf("planning ran %q", call)
				}
			}
		})
	}
}

func TestInterruptedInstallationIsReported(t *testing.T) {
	env, _ := newEnv(t, map[string]string{"dpkg-query -W -f " + dpkgFormat: dpkgStatus + "half\tamd64\t1\tiF \tno\tno\toptional\t1\td\n",
		"apt-get -s -o Debug::NoLocking=1 --no-install-recommends --with-new-pkgs upgrade": "Inst kate [4] (5 D [amd64])\n",
		"apt-get -s -o Debug::NoLocking=1 --fix-broken install":                            ""})
	if _, _, err := plan(t, env, ChangeID, ChangeParams{Action: Upgrade}); err == nil || !strings.Contains(err.Error(), "Repair") {
		t.Fatal(err)
	}
	if _, p, err := plan(t, env, ChangeID, ChangeParams{Action: Repair}); err != nil || len(p.Changes) != 1 || p.Changes[0].Subject != "half" {
		t.Fatalf("%+v %v", p, err)
	}
}

const aptUpdate = "apt-get indextargets"

func TestRepositoryLifeCycle(t *testing.T) {
	env, fake := newEnv(t, map[string]string{aptUpdate: "", "apt-get": ""})
	key := base64.StdEncoding.EncodeToString(append([]byte{0xc6, 10, 4, 0x60, 0, 0, 0, 22, 1, 2, 3, 4, 0xcd, 5}, "Alice"...))
	entry := sourcesEntry("https://example.org/debian")
	exec := func(p RepositoryParams) operation.Outcome {
		t.Helper()
		op, pl, err := plan(t, env, RepositoryID, p)
		if err != nil {
			t.Fatal(err)
		}
		return operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: pl.Digest()})
	}
	const file = "/etc/apt/sources.list.d/extra.sources"

	// The fake has no answer for the limited update, so the check fails and
	// everything must be put back.
	o := exec(RepositoryParams{Action: Add, Name: "extra", Entry: entry, Key: key})
	if o.Status != operation.RolledBack || env.FS.Exists(file) || env.FS.Exists(KeyDir) {
		t.Fatalf("%+v", o)
	}
	limited := ""
	for _, c := range fake.Calls() {
		if strings.HasSuffix(c, "--error-on=any update") {
			limited = c
		}
	}
	if !strings.Contains(limited, "Dir::Etc::sourceparts=-") || !strings.Contains(limited, "AllowInsecureRepositories=false") {
		t.Fatalf("check not limited: %q", limited)
	}
	if left := env.FS.Glob("/run/*"); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}

	// Adding a disabled-then-enabled cycle without network.
	os.WriteFile(env.FS.Host(file), []byte("Types: deb\nURIs: https://example.org/debian\nSuites: stable\nComponents: main\n"), 0o640)
	if o := exec(RepositoryParams{Action: Disable, File: file}); o.Status != operation.Done || !strings.Contains(env.FS.ReadString(file), "Enabled: no") {
		t.Fatalf("%+v", o)
	}
	if st, _ := env.FS.Stat(file); st.Mode().Perm() != 0o640 {
		t.Error("mode changed")
	}
	if o := exec(RepositoryParams{Action: Delete, File: file}); o.Status != operation.Done || env.FS.Exists(file) {
		t.Fatalf("%+v", o)
	}
}

func TestRepositoryRejects(t *testing.T) {
	env, _ := newEnv(t, nil)
	os.WriteFile(env.FS.Host("/etc/apt/sources.list"), []byte("deb https://example.org/debian stable main\n"), 0o644)
	missing := sourcesEntry("https://example.org/debian")
	missing.SignedBy = "/etc/apt/keyrings/none.gpg"
	for name, p := range map[string]RepositoryParams{
		"path in name":  {Action: Add, Name: "../x", Entry: sourcesEntry("https://example.org/")},
		"other file":    {Action: Delete, File: "/etc/passwd"},
		"traversal":     {Action: Delete, File: "/etc/apt/sources.list.d/../../passwd.list"},
		"bad index":     {Action: Delete, File: "/etc/apt/sources.list", Index: 3},
		"web page key":  {Action: Add, Name: "a", Entry: sourcesEntry("https://example.org/"), Key: base64.StdEncoding.EncodeToString([]byte("<html>"))},
		"missing key":   {Action: Add, Name: "a", Entry: missing},
		"key to remove": {Action: Delete, File: "/etc/apt/sources.list", Key: "AAAA"},
	} {
		if _, pl, err := plan(t, env, RepositoryID, p); err == nil {
			t.Errorf("accepted %s: %+v", name, pl)
		}
	}
}

func TestPins(t *testing.T) {
	env, _ := newEnv(t, map[string]string{"apt-cache policy -- g++": policy("g++", "1", "1")})
	op, p, err := plan(t, env, PinID, PinParams{Package: "g++", Pin: "version 1.*", Priority: 900})
	if err != nil {
		t.Fatal(err)
	}
	if o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()}); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	if s := env.FS.ReadString("/etc/apt/preferences.d/dast-g-plus-plus.pref"); !strings.Contains(s, "Package: g++\nPin: version 1.*\nPin-Priority: 900") {
		t.Error(s)
	}
	for _, p := range []PinParams{{"g++", "version 1\nPackage: *", 900}, {"g++", "nonsense", 1}, {"g++", "version 1", 0}, {"*", "version 1", 1}} {
		if _, _, err := plan(t, env, PinID, p); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}

func TestAptError(t *testing.T) {
	e := aptError(&execx.ExitError{Name: "apt-get", Code: 100, Stderr: "W: x\nE: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1\nE: Unable\n"})
	if !strings.Contains(e.Error(), "another program") {
		t.Error(e)
	}
	e = aptError(&execx.ExitError{Name: "apt-get", Code: 100, Stderr: "E: Unable to satisfy dependencies. Reached two conflicting assignments:\n   1. a is selected\n   2. b Conflicts a\nW: y\n  z\n"})
	if e.Error() != "Unable to satisfy dependencies. Reached two conflicting assignments: 1. a is selected 2. b Conflicts a" {
		t.Error(e)
	}
	plain := errors.New("x")
	if aptError(plain) != plain || aptError(nil) != nil {
		t.Error("changed an unrelated error")
	}
}

func sourcesEntry(uri string) sources.Entry {
	return sources.Entry{Types: []string{"deb"}, URIs: []string{uri}, Suites: []string{"stable"}, Components: []string{"main"}}
}

// Purging could delete data that was there before the installation.
func TestRollbackNeverPurges(t *testing.T) {
	env, fake := newEnv(t, map[string]string{"apt-cache policy -- tmux": policy("tmux", "(none)", "3"), "dpkg --remove -- tmux": "",
		"apt-get -s -o Debug::NoLocking=1 --no-install-recommends install -- tmux": "Inst tmux (3 D [amd64])\n"})
	op, _, err := plan(t, env, ChangeID, ChangeParams{Action: Install, Names: []string{"tmux"}})
	if err != nil {
		t.Fatal(err)
	}
	fake.Out["dpkg-query -W -f "+dpkgFormat] = dpkgStatus + "tmux\tamd64\t3\tiF \tno\tno\toptional\t1\td\n"
	if err := op.Rollback(context.Background(), env, ""); err != nil {
		t.Fatal(err)
	}
	if c := fake.Calls(); c[len(c)-1] != "dpkg --remove -- tmux" {
		t.Error(c)
	}
}

func TestRemoveUnused(t *testing.T) {
	const opt = "-s -o Debug::NoLocking=1 "
	env, _ := newEnv(t, map[string]string{"apt-cache policy -- kate": policy("kate", "4", "4"),
		"apt-get " + opt + `-o APT::NeverAutoRemove::=^libstdc\+\+6$ --auto-remove purge -- kate`: "Purg kate [4]\nPurg libx:i386 [2]\n"})
	op, p, err := plan(t, env, ChangeID, ChangeParams{Action: Purge, Names: []string{"kate"}, Unused: true, Keep: []string{"libstdc++6"}})
	if err != nil || len(op.(Transaction).Steps()) != 2 {
		t.Fatal(p, err)
	}
	if strings.Contains(p.Commands[0], "NeverAutoRemove") || !strings.Contains(p.Commands[0], "--auto-remove purge") {
		t.Error(p.Commands)
	}
	if _, _, err := plan(t, env, ChangeID, ChangeParams{Action: Purge, Names: []string{"kate"}, Unused: true, Keep: []string{"$(id)"}}); err == nil {
		t.Error("a wrong name was accepted")
	}
}

func TestInstalledSize(t *testing.T) {
	env, _ := newEnv(t, map[string]string{"apt-cache show --no-all-versions -- tmux kate": "Package: tmux\nInstalled-Size: 100\n\nPackage: kate\nInstalled-Size: 20\n"})
	if n, err := (APT{Run: env.Run, FS: env.FS}).InstalledSize(context.Background(), "tmux", "kate"); n != 120 || err != nil {
		t.Error(n, err)
	}
}

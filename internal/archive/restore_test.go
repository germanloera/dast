package archive

import (
	"context"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/operation"
)

func saved(t *testing.T, env *operation.Env, secrets bool, areas ...string) string {
	t.Helper()
	c := &create{p: CreateParams{Areas: areas, Secrets: secrets}}
	if _, o := do(t, env, c, ""); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	return c.id
}

func put(t *testing.T, env *operation.Env, p, text string) {
	t.Helper()
	os.MkdirAll(env.FS.Host(path.Dir(p)), 0o755)
	if err := os.WriteFile(env.FS.Host(p), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func text(env *operation.Env, p string) string { b, _ := env.FS.ReadFile(p); return string(b) }

func TestRestore(t *testing.T) {
	env := system(t)
	id := saved(t, env, false, "profiles", "sessions", "desktop")
	if p, err := operation.Prepare(context.Background(), env, &restore{p: RestoreParams{ID: id, Area: "profiles"}}); err != nil || !p.Nothing {
		t.Fatalf("%+v %v", p, err)
	}
	put(t, env, "/etc/dast/patterns/mine.yml", "y\n")
	put(t, env, "/etc/dast/patterns/new.yml", "new")
	c, err := Compare(context.Background(), env, RestoreParams{ID: id, Area: "profiles"})
	if err != nil || len(c.Changes) != 1 || !slices.Equal(c.Changes[0].Lines, []string{"- y", "+ x"}) || len(c.Only) != 1 || c.Only[0].Path != "/etc/dast/patterns/new.yml" {
		t.Errorf("%+v %v", c, err)
	}
	p, o := do(t, env, &restore{p: RestoreParams{ID: id, Area: "profiles"}}, "")
	if o.Status != operation.Done || text(env, "/etc/dast/patterns/mine.yml") != "x" || !env.FS.Exists("/etc/dast/patterns/new.yml") || !strings.Contains(strings.Join(p.Warnings, " "), "1 files that are not in the backup stay") {
		t.Errorf("%+v %+v", p, o)
	}
	if _, o := do(t, env, &restore{p: RestoreParams{ID: id, Area: "profiles", Exact: true}}, ""); o.Status != operation.Done || env.FS.Exists("/etc/dast/patterns/new.yml") {
		t.Errorf("%+v", o)
	}
	// A file that is gone, with its directory.
	os.RemoveAll(env.FS.Host("/etc/dast"))
	if _, o := do(t, env, &restore{p: RestoreParams{ID: id, Area: "profiles"}}, ""); o.Status != operation.Done || text(env, "/etc/dast/patterns/mine.yml") != "x" {
		t.Errorf("%+v", o)
	}
	if _, err := operation.Prepare(context.Background(), env, &restore{p: RestoreParams{ID: id, Area: "ssh"}}); err == nil {
		t.Error("an area that is not in the backup was accepted")
	}
}

func TestRestoreHome(t *testing.T) {
	env := system(t)
	id := saved(t, env, false, "sessions")
	f := "/home/ann/.config/kwinrc"
	put(t, env, f, "[other]\n")
	p, o := do(t, env, &restore{p: RestoreParams{ID: id, Area: "sessions"}}, "")
	if o.Status != operation.Done || text(env, f) != "[x]\n" || !p.Files[0].Secret || p.Undo == "" {
		t.Fatalf("%+v %+v", p, o)
	}
	// The state before is in a backup of its own.
	l, _ := List(env)
	i := slices.IndexFunc(l, func(i Info) bool { return i.Reason == "before restoring "+id })
	if len(l) != 2 || i < 0 {
		t.Fatalf("%+v", l)
	}
	if _, o := do(t, env, &restore{p: RestoreParams{ID: l[i].ID, Area: "sessions"}}, ""); o.Status != operation.Done || text(env, f) != "[other]\n" {
		t.Errorf("%+v", o)
	}
	// A link in the way leads nowhere.
	put(t, env, "/etc/target", "precious")
	os.Remove(env.FS.Host(f))
	os.Symlink(env.FS.Host("/etc/target"), env.FS.Host(f))
	if p, err := operation.Prepare(context.Background(), env, &restore{p: RestoreParams{ID: id, Area: "sessions"}}); err != nil || !p.Nothing {
		t.Errorf("%+v %v", p, err)
	}
	// Also a directory that becomes one between the plan and the change.
	os.Remove(env.FS.Host(f))
	r := &restore{p: RestoreParams{ID: id, Area: "sessions"}}
	if _, err := operation.Prepare(context.Background(), env, r); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(env.FS.Host("/etc/victim"), 0o755)
	os.Rename(env.FS.Host("/home/ann/.config"), env.FS.Host("/home/ann/old"))
	os.Symlink(env.FS.Host("/etc/victim"), env.FS.Host("/home/ann/.config"))
	if err := r.Apply(context.Background(), env); err == nil {
		t.Error("the link was followed")
	}
	if l, _ := env.FS.ReadDir("/etc/victim"); len(l) != 0 || text(env, "/etc/target") != "precious" {
		t.Error("something was written outside of the home")
	}
}

func TestRestoreFailure(t *testing.T) {
	env := system(t)
	for _, area := range []string{"profiles", "sessions"} {
		id := saved(t, env, false, area)
		f := map[string]string{"profiles": "/etc/dast/patterns/mine.yml", "sessions": "/home/ann/.config/kwinrc"}[area]
		put(t, env, f, "now")
		a := find(area)
		old := a.use
		a.use.check = func(context.Context, *operation.Env) error { return errors.New("not like this") }
		_, o := do(t, env, &restore{p: RestoreParams{ID: id, Area: area}}, "")
		a.use = old
		if o.Status != operation.RolledBack || text(env, f) != "now" {
			t.Errorf("%s: %+v %q", area, o, text(env, f))
		}
	}
}

func TestRestoreElsewhere(t *testing.T) {
	env := system(t)
	id := saved(t, env, false, "network", "apt", "ssh", "users", "profiles")
	put(t, env, "/etc/ssh/sshd_config", "Port 23\n")
	put(t, env, "/etc/hosts", "x\n")
	plan := func(area string) (operation.Plan, error) {
		return operation.Prepare(context.Background(), env, &restore{p: RestoreParams{ID: id, Area: area}})
	}
	p, err := plan("network")
	if err != nil || p.Trial == 0 {
		t.Errorf("%+v %v", p, err)
	}
	put(t, env, "/etc/machine-id", "another\n")
	if _, err := plan("network"); err == nil || !strings.Contains(err.Error(), "does not fit another one") {
		t.Error(err)
	}
	if p, err := plan("ssh"); err != nil || p.Trial == 0 || !strings.Contains(strings.Join(p.Warnings, " "), "another computer, box") {
		t.Errorf("%+v %v", p, err)
	}
	put(t, env, "/etc/apt/preferences.d/x", "changed\n")
	put(t, env, "/etc/os-release", "ID=ubuntu\nVERSION_ID=26.04\n")
	if _, err := plan("apt"); err == nil || !strings.Contains(err.Error(), "does not fit ubuntu 26.04") {
		t.Error(err)
	}
	if _, err := plan("disks"); err == nil {
		t.Error("disks were accepted")
	}
}

func TestComparisonHidesSecrets(t *testing.T) {
	env := system(t)
	id := saved(t, env, true, "network", "apt", "ssh", "users")
	for _, f := range []string{"/etc/netplan/2.yaml", "/etc/apt/sources.list", "/etc/ssh/ssh_host_rsa_key"} {
		put(t, env, f, "harmless\n")
	}
	put(t, env, "/etc/netplan/1.yaml", "password: "+secret+"\n")
	for _, a := range []string{"network", "apt", "ssh", "users"} {
		c, err := Compare(context.Background(), env, RestoreParams{ID: id, Area: a})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range c.Changes {
			if s := strings.Join(d.Lines, "\n"); s != "the contents are secret and not shown" {
				t.Errorf("%s: %q", d.Path, s)
			}
		}
	}
}

func TestPeople(t *testing.T) {
	env := system(t)
	id := saved(t, env, true, "users")
	put(t, env, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000:Bob:/home/bob:/bin/bash\n")
	put(t, env, "/etc/group", "root:x:0:\nsudo:x:27:\nbob:x:1000:\n")
	p, err := operation.Prepare(context.Background(), env, &restore{p: RestoreParams{ID: id, Area: "users"}})
	w := strings.Join(p.Warnings, "\n")
	if err != nil || len(p.Changes) != 2 || strings.Contains(w, secret) {
		t.Fatalf("%+v %v", p, err)
	}
	for _, x := range []string{"ann becomes an administrator", "gets a new number, because 1000", "/home/ann exists already", "gets the password from the backup"} {
		if !strings.Contains(w, x) {
			t.Errorf("no %q in %s", x, w)
		}
	}
	// Accounts that nobody could have saved.
	for _, x := range []string{`{"users":[{"name":"a:b"}]}`, `{"users":[{"name":"x","info":"a:0:0"}]}`, `{"users":[{"name":"x","hash":"$6$x\ny:z"}]}`, `{"users":[{"name":"-x"}]}`, `{"groups":{"-g":1}}`, `{"more":1}`} {
		r := &restore{area: find("users"), a: Archive{Manifest: Manifest{Parts: []Part{{Area: "users"}}}, Content: map[string][]byte{"data/users.json": []byte(x)}}}
		if _, err := r.compare(context.Background(), env); err == nil {
			t.Errorf("accepted: %s", x)
		}
	}
	// And numbers of the system are never given out.
	r := &restore{area: find("users"), a: Archive{Manifest: Manifest{Parts: []Part{{Area: "users"}}}, Content: map[string][]byte{"data/users.json": []byte(`{"users":[{"name":"eve","uid":0,"gid":0,"group":"root","home":"/home/eve","shell":"/bin/bash"}],"groups":{}}`)}}}
	if _, err := r.compare(context.Background(), env); err != nil || len(r.new) != 1 || r.new[0].UID != 0 || r.new[0].Group != "users" {
		t.Fatalf("%+v %v", r.new, err)
	}
}

func TestDiff(t *testing.T) {
	for _, x := range []struct{ a, b, want string }{
		{"a\nb\nc\n", "a\nx\nc\n", "  a|- b|+ x|  c"},
		{"", "a\n", "+ a"}, {"a\n", "a", "only the end of the last line is different"},
		{"a\nb\nc\nd\n", "a\nc\ne\nd\n", "  a|- b|  c|+ e|  d"},
		{"a\x00", "b", "this is not text"}, {"a\x1b[2J\n", "b\n", "- a?[2J|+ b"},
	} {
		if got := strings.Join(textDiff(x.a, x.b), "|"); got != x.want {
			t.Errorf("%q %q: %q", x.a, x.b, got)
		}
	}
	big := strings.Repeat("a\nb\n", 5000)
	if n := len(textDiff(big, strings.Repeat("c\nd\n", 5000))); n != maxLines+1 {
		t.Error(n)
	}
}

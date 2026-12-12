package users

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

const secret = "correct-horse-9"

var now = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

// tools stands in for the account tools. It can be told to change files.
type tools struct {
	execx.Fake
	cmds []execx.Cmd
	do   func(execx.Cmd) error
}

func (r *tools) Look(n string) (string, error) { return "/usr/sbin/" + n, nil }
func (r *tools) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	r.cmds = append(r.cmds, c)
	if r.do != nil {
		return execx.Result{}, r.do(c)
	}
	return execx.Result{}, nil
}

func newEnv(t *testing.T) (*operation.Env, *tools, *bytes.Buffer) {
	f := fsx.New(t.TempDir())
	for p, s := range map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n" +
			"bob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
		"/etc/shadow":           "root:*:20000:0:99999:7:::\nalice:$y$j9T$aaa:20000:0:99999:7:::\nbob:$y$j9T$bbb:20000:0:99999:7:::\ncarol:!:20000:0:99999:7:::\n",
		"/etc/group":            "root:x:0:\nsudo:x:27:alice\ndocker:x:120:\nusers:x:100:\nalice:x:1000:\nbob:x:1001:\ncarol:x:1002:\nteam:x:1100:alice,bob\n",
		"/etc/gshadow":          "root:*::\n",
		"/etc/shells":           "# shells\n/bin/sh\n/bin/bash\n",
		"/bin/bash":             "",
		"/bin/sh":               "",
		"/home/bob/file":        "x",
		"/usr/bin/lsblk":        "",
		"/usr/bin/loose":        "",
		"/etc/sudoers":          "Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
		"/run/x":                "",
		"/etc/sudoers.d/README": "#\n",
	} {
		h := f.Host(p)
		os.MkdirAll(filepath.Dir(h), 0o755)
		mode := os.FileMode(0o644)
		if strings.Contains(p, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(h, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(f.Host("/usr/bin/loose"), 0o777)
	var log bytes.Buffer
	r := &tools{}
	return &operation.Env{FS: f, Run: r, Now: func() time.Time { return now }, User: "alice", Actor: "alice (uid 1000)",
		Log: slog.New(logging.NewHandler(&log, slog.LevelDebug)), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: func() time.Time { return now }}}, r, &log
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

func TestRefused(t *testing.T) {
	keep := func(name string, groups ...string) ModifyParams {
		return ModifyParams{Name: name, NewName: name, Home: "/home/" + name, Shell: "/bin/bash", Groups: groups}
	}
	self := keep("alice", "team")
	self.Info = "Alice"
	badShell := keep("bob", "team")
	badShell.Shell = "/usr/bin/lsblk"
	create := func(f func(*CreateParams)) CreateParams {
		c := CreateParams{Name: "dave", Home: "/home/dave", Shell: "/bin/bash", Password: secret}
		f(&c)
		return c
	}
	for name, c := range map[string]struct {
		id     string
		params any
		why    string
	}{
		"delete root":         {DeleteID, DeleteParams{Name: "root"}, "system account"},
		"delete service":      {DeleteID, DeleteParams{Name: "www-data"}, "system account"},
		"delete nobody":       {DeleteID, DeleteParams{Name: "nobody"}, "system account"},
		"password of root":    {PasswordID, PasswordParams{Name: "root", Password: secret}, "system account"},
		"delete self":         {DeleteID, DeleteParams{Name: "alice"}, "your own account"},
		"lock self":           {LockID, LockParams{"alice", true}, "your own account"},
		"expire self":         {ExpiryID, ExpiryParams{Name: "alice", Expires: "2027-01-01"}, "your own account"},
		"drop own rights":     {ModifyID, self, "your own account"},
		"drop own by group":   {GroupMembers, GroupParams{Name: "sudo", Members: []string{"bob"}}, "your own account"},
		"unknown user":        {LockID, LockParams{"eve", true}, "no local user"},
		"shell not allowed":   {ModifyID, badShell, "/etc/shells"},
		"short password":      {PasswordID, PasswordParams{Name: "bob", Password: "short"}, "at least"},
		"line break":          {PasswordID, PasswordParams{Name: "bob", Password: secret + "\nroot:hacked"}, "control"},
		"existing name":       {CreateID, create(func(c *CreateParams) { c.Name = "bob" }), "exists already"},
		"option as name":      {CreateID, create(func(c *CreateParams) { c.Name = "-o" }), "invalid"},
		"colon in info":       {CreateID, create(func(c *CreateParams) { c.Info = "a:0:0" }), "must not contain"},
		"existing home":       {CreateID, create(func(c *CreateParams) { c.Home = "/home/bob" }), "exists already"},
		"system home":         {CreateID, create(func(c *CreateParams) { c.Home = "/etc/dave" }), "belongs to the system"},
		"unknown group":       {CreateID, create(func(c *CreateParams) { c.Groups = []string{"x,sudo"} }), "no local group"},
		"main group":          {GroupDeleteID, GroupParams{Name: "bob"}, "main group"},
		"system group":        {GroupDeleteID, GroupParams{Name: "sudo"}, "system group"},
		"rename system group": {GroupRenameID, GroupParams{Name: "docker", NewName: "x"}, "system group"},
		"unknown member":      {GroupMembers, GroupParams{Name: "team", Members: []string{"eve"}}, "no local user"},
		"rule: relative":      {RuleID, RuleParams{Who: "bob", Commands: []string{"lsblk"}}, "full path"},
		"rule: injection":     {RuleID, RuleParams{Who: "bob", Commands: []string{"/usr/bin/lsblk\nbob ALL=(ALL) ALL"}}, "not supported"},
		"rule: negation":      {RuleID, RuleParams{Who: "bob", Commands: []string{"!/usr/bin/lsblk"}}, "full path"},
		"rule: replaceable":   {RuleID, RuleParams{Who: "bob", Commands: []string{"/usr/bin/loose"}}, "others than root"},
		"rule: ALL":           {RuleID, RuleParams{Who: "bob", Commands: []string{"ALL"}}, "full path"},
		"rule: unknown user":  {RuleID, RuleParams{Who: "eve", Commands: []string{"/usr/bin/lsblk"}}, "no local user"},
		"rule: path as user":  {RuleID, RuleParams{Who: "../x", Remove: true}, "invalid"},
	} {
		env, r, _ := newEnv(t)
		_, p, err := plan(t, env, c.id, c.params)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: plan %+v, error %v, want %q", name, p, err, c.why)
		}
		if len(r.cmds) != 0 {
			t.Errorf("%s: ran %v", name, r.cmds)
		}
	}
}

// Another administrator acts, so the own-account rule does not apply.
func TestLastAdministrator(t *testing.T) {
	alice := ModifyParams{Name: "alice", NewName: "alice", Info: "Alice", Home: "/home/alice", Shell: "/bin/bash", Groups: []string{"team"}}
	noShell := alice
	noShell.Groups, noShell.Shell = []string{"sudo", "team"}, "/usr/sbin/nologin"
	ops := map[string]struct {
		id string
		p  any
	}{
		"delete": {DeleteID, DeleteParams{Name: "alice"}}, "lock": {LockID, LockParams{"alice", true}}, "expire later": {ExpiryID, ExpiryParams{Name: "alice", Expires: "2027-06-01"}},
		"rights": {ModifyID, alice}, "group": {GroupMembers, GroupParams{Name: "sudo", Members: []string{"carol"}}}, "shell": {ModifyID, noShell},
	}
	for name, o := range ops {
		for _, other := range []struct {
			group, sudoers string
			ok             bool
		}{{"alice", "", false}, {"alice,bob", "", true}, {"alice,carol", "", false}, {"alice,carol", "carol ALL=(ALL) NOPASSWD:ALL\n", true}} {
			if name == "group" && other.group != "alice" {
				continue
			}
			env, _, _ := newEnv(t)
			env.User = "root"
			os.WriteFile(env.FS.Host("/usr/sbin/nologin"), nil, 0o755)
			os.MkdirAll(env.FS.Host("/usr/sbin"), 0o755)
			os.WriteFile(env.FS.Host("/usr/sbin/nologin"), nil, 0o755)
			g := env.FS.ReadString("/etc/group")
			os.WriteFile(env.FS.Host("/etc/group"), []byte(strings.Replace(g, "sudo:x:27:alice", "sudo:x:27:"+other.group, 1)), 0o644)
			os.WriteFile(env.FS.Host("/etc/sudoers.d/x"), []byte(other.sudoers), 0o644)
			_, _, err := plan(t, env, o.id, o.p)
			if other.ok != (err == nil) || err != nil && !strings.Contains(err.Error(), "working administrator") {
				t.Errorf("%s with sudo group %q, rule %q: %v", name, other.group, other.sudoers, err)
			}
		}
	}
}

// replaceLine simulates an account tool.
func replaceLine(f fsx.FS, p, old, new string) error {
	s := f.ReadString(p)
	if !strings.Contains(s, old) {
		return fmt.Errorf("%q not in %s", old, p)
	}
	return os.WriteFile(f.Host(p), []byte(strings.Replace(s, old, new, 1)), 0o644)
}

func TestPasswordLeaksNowhere(t *testing.T) {
	for _, fails := range []bool{false, true} {
		env, r, log := newEnv(t)
		r.do = func(c execx.Cmd) error {
			if c.Name != "chpasswd" {
				return nil
			}
			if fails {
				return &execx.ExitError{Name: "chpasswd", Code: 1, Stderr: "cannot use " + secret}
			}
			return replaceLine(env.FS, "/etc/shadow", "bob:$y$j9T$bbb:20000", "bob:$y$j9T$ccc:20799")
		}
		op, p, err := plan(t, env, PasswordID, PasswordParams{Name: "bob", Password: secret})
		if err != nil {
			t.Fatal(err)
		}
		o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
		if want := map[bool]operation.Status{false: operation.Done, true: operation.RolledBack}[fails]; o.Status != want {
			t.Fatalf("%+v", o)
		}
		seen, _ := json.Marshal([]any{p, o})
		all := string(seen) + log.String() + fmt.Sprintf("%v %+v %#v", PasswordParams{Password: secret}, CreateParams{Password: secret}, PasswordParams{Password: secret})
		for _, c := range r.cmds {
			all += c.Name + strings.Join(c.Args, " ") + strings.Join(c.Env, " ")
		}
		filepath.Walk(env.FS.Host("/"), func(p string, st os.FileInfo, err error) error {
			if err == nil && st.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				all += string(b)
			}
			return nil
		})
		if strings.Contains(all, secret) {
			t.Errorf("fails=%v: the password was written somewhere", fails)
		}
		if strings.Contains(string(seen), "$y$") {
			t.Error("a password hash is in the plan or the outcome")
		}
		if got := string(r.cmds[0].Stdin); got != "bob:"+secret+"\n" {
			t.Errorf("chpasswd got %q", got)
		}
	}
}

func TestFailedCreationLeavesNothing(t *testing.T) {
	env, r, _ := newEnv(t)
	before := env.FS.ReadString("/etc/passwd")
	r.do = func(c execx.Cmd) error {
		if c.Name == "useradd" {
			os.MkdirAll(env.FS.Host("/home/dave"), 0o700)
			return replaceLine(env.FS, "/etc/passwd", "nobody:", "dave:x:1003:1003::/home/dave:/bin/bash\nnobody:")
		}
		return &execx.ExitError{Name: c.Name, Code: 1}
	}
	op, p, err := plan(t, env, CreateID, CreateParams{Name: "dave", Home: "/home/dave", Shell: "/bin/bash", Groups: []string{"sudo", "docker"}, Password: secret})
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(p.Warnings, "\n"); !strings.Contains(w, "administrators") || !strings.Contains(w, "docker equals administrator rights") || !strings.Contains(w, "password hashes") {
		t.Errorf("warnings: %s", w)
	}
	o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
	if o.Status != operation.RolledBack || env.FS.ReadString("/etc/passwd") != before || env.FS.Exists("/home/dave") {
		t.Fatalf("%+v", o)
	}
}

func TestDeletion(t *testing.T) {
	env, _, _ := newEnv(t)
	// Files in the test belong to the person running it, not to bob.
	if _, _, err := plan(t, env, DeleteID, DeleteParams{Name: "bob", Home: true}); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("foreign home: %v", err)
	}
	replaceLine(env.FS, "/etc/passwd", "bob:x:1001", fmt.Sprintf("bob:x:%d", os.Getuid()))
	op, p, err := plan(t, env, DeleteID, DeleteParams{Name: "bob", Home: true})
	if os.Getuid() >= 1000 && (err != nil || p.Phrase != "DELETE bob" || p.NoUndo == "" || op.Level() != operation.Destructive) {
		t.Errorf("%+v %v", p, err)
	}
	for what, home := range map[string]string{"shared": "/home/carol", "parent": "/home"} {
		e, _, _ := newEnv(t)
		os.MkdirAll(e.FS.Host("/home/carol"), 0o755)
		replaceLine(e.FS, "/etc/passwd", "bob:x:1001:1001::/home/bob", fmt.Sprintf("bob:x:%d:1001::%s", os.Getuid(), home))
		if _, _, err := plan(t, e, DeleteID, DeleteParams{Name: "bob", Home: true}); err == nil {
			t.Errorf("would delete a %s directory", what)
		}
	}
	os.MkdirAll(env.FS.Host("/proc/self"), 0o755)
	os.WriteFile(env.FS.Host("/proc/self/mountinfo"), []byte("36 35 98:0 / /home/bob/usb\\040stick rw - ext4 /dev/sdb rw\n"), 0o644)
	if _, _, err := plan(t, env, DeleteID, DeleteParams{Name: "bob", Home: true}); err == nil || !strings.Contains(err.Error(), "mounted at /home/bob/usb stick") {
		t.Errorf("mounted: %v", err)
	}
	op, p, err = plan(t, env, DeleteID, DeleteParams{Name: "carol"})
	if err != nil || op.Level() != operation.Reversible || p.Phrase != "" {
		t.Errorf("%+v %v", p, err)
	}
}

func TestSudoRule(t *testing.T) {
	env, r, _ := newEnv(t)
	broken := false
	r.do = func(c execx.Cmd) error {
		if len(c.Args) == 1 && broken && env.FS.Exists(RuleFile("%team")) {
			return &execx.ExitError{Name: "visudo", Code: 1, Stderr: "syntax error"}
		}
		return nil
	}
	run := func(x RuleParams) operation.Outcome {
		t.Helper()
		op, p, err := plan(t, env, RuleID, x)
		if err != nil {
			t.Fatal(err)
		}
		return operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
	}
	x := RuleParams{Who: "%team", Commands: []string{"/usr/bin/lsblk", "/usr/bin/lsblk -o a,b"}}
	broken = true
	if o := run(x); o.Status != operation.RolledBack || env.FS.Exists(RuleFile("%team")) {
		t.Fatalf("%+v", o)
	}
	broken = false
	if o := run(x); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	if s := env.FS.ReadString("/etc/sudoers.d/dast-group-team"); !strings.HasSuffix(s, "\n%team ALL=(root) /usr/bin/lsblk, /usr/bin/lsblk -o a\\,b") {
		t.Errorf("%q", s)
	}
	if st, _ := env.FS.Stat("/etc/sudoers.d/dast-group-team"); st.Mode().Perm() != 0o440 {
		t.Error(st.Mode())
	}
	if o := run(RuleParams{Who: "%team", Remove: true}); o.Status != operation.Done || env.FS.Exists(RuleFile("%team")) {
		t.Fatalf("%+v", o)
	}
}

package users

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
)

// sudoTools also answers "sudo -l" and changes the password state of root.
type sudoTools struct {
	tools
	rights string
	after  string // rights once root is locked
	env    *operation.Env
}

func (s *sudoTools) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	switch c.Name {
	case "sudo":
		return execx.Result{Stdout: s.rights}, nil
	case "usermod":
		old, new := "root:$y$", "root:!$y$"
		if c.Args[0] == "-U" {
			old, new = new, old
		} else if s.after != "" {
			s.rights = s.after
		}
		return execx.Result{}, replaceLine(s.env.FS, "/etc/shadow", old, new)
	}
	return execx.Result{}, nil
}

const full = "User alice may run the following commands on host:\n    (ALL : ALL) ALL\n"

func rootEnv(t *testing.T) (*operation.Env, *sudoTools) {
	env, _, _ := newEnv(t)
	s := &sudoTools{rights: full, env: env}
	env.Run = s
	if err := replaceLine(env.FS, "/etc/shadow", "root:*", "root:$y$j9T$r"); err != nil {
		t.Fatal(err)
	}
	return env, s
}

func TestLockRoot(t *testing.T) {
	env, s := rootEnv(t)
	lock := func(on bool, want operation.Status) operation.Plan {
		t.Helper()
		op, p, err := plan(t, env, RootLockID, RootLockParams{on})
		if err != nil {
			t.Fatal(err)
		}
		if o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest(), Typed: p.Phrase}); o.Status != want {
			t.Fatalf("%+v", o)
		}
		return p
	}
	p := lock(true, operation.Done)
	if w := strings.Join(p.Warnings, "\n"); p.Phrase != "LOCK root" || !strings.Contains(w, "rescue mode") || !strings.Contains(w, "alice") {
		t.Errorf("%+v", p)
	}
	if !strings.Contains(env.FS.ReadString("/etc/shadow"), "root:!$y$") {
		t.Error("not locked")
	}
	lock(true, operation.Nothing)
	lock(false, operation.Done)
	// If sudo stops working together with the lock, the lock is undone.
	s.after = "nothing"
	lock(true, operation.RolledBack)
	if strings.Contains(env.FS.ReadString("/etc/shadow"), "root:!") {
		t.Error("root stayed locked")
	}
}

func TestLockRootNeedsAnAdministrator(t *testing.T) {
	for name, f := range map[string]func(*operation.Env, *sudoTools){
		"no rights": func(_ *operation.Env, s *sudoTools) { s.rights = "User alice is not allowed to run sudo on host.\n" },
		"some commands": func(_ *operation.Env, s *sudoTools) {
			s.rights = "    (root) /usr/bin/lsblk\n    (ALL : ALL) /bin/ALL\n"
		},
		"locked": func(e *operation.Env, _ *sudoTools) { replaceLine(e.FS, "/etc/shadow", "alice:$", "alice:!$") },
		"nobody": func(e *operation.Env, _ *sudoTools) { replaceLine(e.FS, "/etc/group", "sudo:x:27:alice", "sudo:x:27:") },
	} {
		env, s := rootEnv(t)
		f(env, s)
		if _, _, err := plan(t, env, RootLockID, RootLockParams{true}); err == nil || !strings.Contains(err.Error(), "no other working administrator") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRootStatus(t *testing.T) {
	env, _ := rootEnv(t)
	os.MkdirAll(env.FS.Host("/etc/systemd/system/rescue.service.d"), 0o755)
	r := &rootStatus{}
	if err := r.Apply(context.Background(), env); err != nil || fmt.Sprintf("%+v", r.s) != "{Password:set Expired:false NoShell:false Rescue:false Admins:[{Name:alice Works:true Why:}]}" {
		t.Errorf("%v %+v", err, r.s)
	}
	os.WriteFile(env.FS.Host("/etc/systemd/system/rescue.service.d/x.conf"), []byte("[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\n"), 0o644)
	if r.Apply(context.Background(), env); !r.s.Rescue {
		t.Error("rescue setting not seen")
	}
}

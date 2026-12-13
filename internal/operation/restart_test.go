package operation_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/operation"
)

// careful is a change that also returns after a restart.
type careful struct {
	edit
	early func() error
}

func (c *careful) AtStart(context.Context, *operation.Env) error { return c.early() }

var leftovers = []string{operation.StartPath, operation.StartProgram, "/etc/systemd/system/dast-return.service", "/etc/systemd/system/sysinit.target.wants/dast-return.service"}

func startCareful(t *testing.T, early func() error) (*operation.Env, operation.Registry, operation.Outcome) {
	env := newEnv(t)
	os.MkdirAll(env.FS.Host("/run/systemd/system"), 0o755)
	env.Self = func() ([]byte, error) { return []byte("program"), nil }
	env.Watch = func(string) error {
		for _, p := range leftovers {
			if _, err := env.FS.Lstat(p); err != nil || !unchanged(env) {
				t.Error("the return must be ready before the change:", p, err)
			}
		}
		return nil
	}
	p := trialPlan(time.Hour)
	p.Restart = true
	reg := operation.Registry{"test.edit": func([]byte) (operation.Operation, error) {
		return &careful{edit{level: operation.Reversible, plan: p}, early}, nil
	}}
	op, _ := reg.New("test.edit", nil)
	o := operation.Execute(context.Background(), env, op, confirmed(t, env, op).WithParams([]byte(`{}`)))
	if o.Status != operation.Done || o.Trial == nil {
		t.Fatalf("%+v", o)
	}
	return env, reg, o
}

func clean(t *testing.T, env *operation.Env) {
	t.Helper()
	for _, p := range append(leftovers, "/usr/local/lib/dast") {
		if _, err := env.FS.Lstat(p); err == nil {
			t.Error("left behind:", p)
		}
	}
}

// restart empties /run, as a start of the computer does.
func restart(t *testing.T, env *operation.Env) {
	if err := os.RemoveAll(env.FS.Host("/run/dast")); err != nil {
		t.Fatal(err)
	}
}

func TestReturnAfterARestart(t *testing.T) {
	asked := 0
	env, reg, _ := startCareful(t, func() error { asked++; return nil })
	if st, err := env.FS.Lstat(operation.StartPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Error("the record must be private", err)
	}
	restart(t, env)
	if err := operation.Return(context.Background(), env, reg); err != nil || !unchanged(env) || asked != 1 {
		t.Fatal("the old state did not return", err, asked)
	}
	clean(t, env)
	// The next start must not touch anything.
	if err := operation.Return(context.Background(), env, reg); err != nil || asked != 1 {
		t.Error(err, asked)
	}
}

func TestNoReturnAfterAnAnswer(t *testing.T) {
	for _, how := range []string{operation.TrialKeep, operation.TrialUndo} {
		env, reg, o := startCareful(t, func() error { t.Error("asked for nothing"); return nil })
		if r := end(t, env, reg, how, o.Trial.ID); r.Status != operation.Done {
			t.Fatal(r)
		}
		clean(t, env)
		restart(t, env)
		if err := operation.Return(context.Background(), env, reg); err != nil || unchanged(env) != (how == operation.TrialUndo) {
			t.Error(how, err)
		}
	}
}

func TestReturnTriesAgain(t *testing.T) {
	env, reg, o := startCareful(t, func() error { return errors.New("too early") })
	restart(t, env)
	again := ""
	env.Watch = func(id string) error { again = id; return nil }
	if err := operation.Return(context.Background(), env, reg); err != nil || again != o.Trial.ID {
		t.Fatal("no second attempt", err)
	}
	if err := operation.Watch(context.Background(), env, reg, again, nil); err != nil || !unchanged(env) {
		t.Error("the second attempt failed", err)
	}
	clean(t, env)
}

func TestRestartNeedsPreparation(t *testing.T) {
	p := trialPlan(time.Hour)
	p.Restart = true
	for name, op := range map[string]operation.Operation{
		"no early step": &edit{level: operation.Reversible, plan: p},
		"no systemd":    &careful{edit{level: operation.Reversible, plan: p}, nil},
	} {
		env := newEnv(t)
		env.Watch = func(string) error { return nil }
		env.Self = func() ([]byte, error) { return nil, nil }
		if o := operation.Execute(context.Background(), env, op, confirmed(t, env, op)); o.Status != operation.Failed || !unchanged(env) {
			t.Error(name, o)
		}
		clean(t, env)
		if p, _ := operation.PendingTrial(env.FS); p != nil {
			t.Error(name, "a trial was left behind")
		}
	}
}

func TestStartUnit(t *testing.T) {
	env, _, _ := startCareful(t, nil)
	s := env.FS.ReadString("/etc/systemd/system/dast-return.service")
	for _, want := range []string{"ConditionPathExists=" + operation.StartPath, "ExecStart=" + operation.StartProgram + " " + operation.StartArg, "DefaultDependencies=no", "network-pre.target"} {
		if !strings.Contains(s, want) {
			t.Error("missing", want)
		}
	}
}

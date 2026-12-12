package operation_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

// edit changes /etc/a and can be told to misbehave.
type edit struct {
	level             operation.Level
	plan              operation.Plan
	apply, verify     func() error
	badRollback, gone bool
}

func (e *edit) ID() string                                     { return "test.edit" }
func (e *edit) Level() operation.Level                         { return e.level }
func (e *edit) Validate(context.Context, *operation.Env) error { return nil }
func (e *edit) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	p := e.plan
	p.State = env.FS.ReadString("/etc/a")
	return p, nil
}
func (e *edit) Apply(_ context.Context, env *operation.Env) error {
	os.WriteFile(env.FS.Host("/etc/a"), []byte("new"), 0o644)
	os.WriteFile(env.FS.Host("/etc/b"), []byte("new"), 0o644)
	if e.apply != nil {
		return e.apply()
	}
	return nil
}
func (e *edit) Verify(context.Context, *operation.Env) error {
	if e.verify != nil {
		return e.verify()
	}
	return nil
}
func (e *edit) Rollback(_ context.Context, env *operation.Env, ref string) error {
	if e.badRollback {
		return nil // claims success without doing anything
	}
	_, err := env.Backups.Restore(ref)
	return err
}

var files = operation.Plan{Files: []operation.FileChange{{Path: "/etc/a"}, {Path: "/etc/b"}}}

func newEnv(t *testing.T) *operation.Env {
	f := fsx.New(t.TempDir())
	os.Mkdir(f.Host("/etc"), 0o755)
	os.WriteFile(f.Host("/etc/a"), []byte("old"), 0o600)
	return &operation.Env{FS: f, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
}

func confirmed(t *testing.T, env *operation.Env, op operation.Operation) operation.Confirmation {
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		t.Fatal(err)
	}
	return operation.Confirmation{Digest: p.Digest()}
}

func unchanged(env *operation.Env) bool {
	return env.FS.ReadString("/etc/a") == "old" && !env.FS.Exists("/etc/b")
}

func TestOutcomes(t *testing.T) {
	boom := func() error { return errors.New("boom password=hunter2") }
	for name, c := range map[string]struct {
		op        *edit
		want      operation.Status
		unchanged bool
	}{
		"success":         {&edit{level: operation.Reversible, plan: files}, operation.Done, false},
		"apply fails":     {&edit{level: operation.Reversible, plan: files, apply: boom}, operation.RolledBack, true},
		"apply panics":    {&edit{level: operation.Reversible, plan: files, apply: func() error { panic("x") }}, operation.RolledBack, true},
		"verify fails":    {&edit{level: operation.Reversible, plan: files, verify: boom}, operation.RolledBack, true},
		"false rollback":  {&edit{level: operation.Reversible, plan: files, verify: boom, badRollback: true}, operation.RollbackFailed, false},
		"nothing to save": {&edit{level: operation.Reversible}, operation.Refused, true},
		"no phrase":       {&edit{level: operation.Destructive, plan: files}, operation.Refused, true},
		"no level":        {&edit{plan: files}, operation.Refused, true},
		"nothing to do":   {&edit{level: operation.Reversible, plan: operation.Plan{Nothing: true}}, operation.Nothing, true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newEnv(t)
			o := operation.Execute(context.Background(), env, c.op, confirmed(t, env, c.op))
			if o.Status != c.want || unchanged(env) != c.unchanged {
				t.Fatalf("%+v, unchanged=%v", o, unchanged(env))
			}
			if strings.Contains(o.Error, "hunter2") {
				t.Fatal("secret in outcome")
			}
		})
	}
}

func TestConfirmationIsBoundToThePlan(t *testing.T) {
	env := newEnv(t)
	op := &edit{level: operation.Reversible, plan: files}
	c := confirmed(t, env, op)
	os.WriteFile(env.FS.Host("/etc/a"), []byte("edited meanwhile"), 0o600)
	for _, c := range []operation.Confirmation{c, {}} {
		if o := operation.Execute(context.Background(), env, op, c); o.Status != operation.Refused {
			t.Fatalf("%+v", o)
		}
	}
	if env.FS.ReadString("/etc/a") != "edited meanwhile" {
		t.Fatal("changed")
	}
}

func TestDestructiveNeedsTypedPhrase(t *testing.T) {
	env := newEnv(t)
	p := files
	p.Phrase = "DELETE a"
	op := &edit{level: operation.Destructive, plan: p}
	c := confirmed(t, env, op)
	for typed, want := range map[string]operation.Status{"": operation.Refused, "delete a": operation.Refused} {
		c.Typed = typed
		if o := operation.Execute(context.Background(), env, op, c); o.Status != want {
			t.Fatalf("%q: %+v", typed, o)
		}
	}
	c.Typed = p.Phrase
	if o := operation.Execute(context.Background(), env, op, c); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
}

func TestDryRunAndLock(t *testing.T) {
	env := newEnv(t)
	op := &edit{level: operation.Reversible, plan: files}
	env.DryRun = true
	if o := operation.Execute(context.Background(), env, op, confirmed(t, env, op)); o.Status != operation.DryRun || !unchanged(env) || env.FS.Exists("/var") {
		t.Fatalf("%+v", o)
	}
	env.DryRun = false
	inner := operation.Status("")
	op.apply = func() error {
		other := &edit{level: operation.Reversible, plan: files}
		inner = operation.Execute(context.Background(), env, other, confirmed(t, env, other)).Status
		return nil
	}
	if o := operation.Execute(context.Background(), env, op, confirmed(t, env, op)); o.Status != operation.Done || inner != operation.Refused {
		t.Fatalf("%+v inner=%s", o, inner)
	}
}

// tool changes something that is not a file.
type tool struct {
	edit
	undone, verifyUndoFails bool
}

func (x *tool) Rollback(context.Context, *operation.Env, string) error { x.undone = true; return nil }
func (x *tool) VerifyUndo(context.Context, *operation.Env) error {
	if x.verifyUndoFails {
		return errors.New("still changed")
	}
	return nil
}
func (x *tool) Report(context.Context, *operation.Env) ([]string, []string, error) {
	return []string{"a"}, []string{"b"}, nil
}

func TestChangesWithoutFiles(t *testing.T) {
	boom := func() error { return errors.New("boom") }
	undo, noUndo := operation.Plan{Undo: "stop it again"}, operation.Plan{NoUndo: "old version is gone"}
	for name, c := range map[string]struct {
		plan   operation.Plan
		fails  bool
		want   operation.Status
		undone bool
	}{
		"undo":            {undo, false, operation.RolledBack, true},
		"undo is checked": {undo, true, operation.RollbackFailed, true},
		"no undo":         {noUndo, false, operation.PartlyDone, false},
	} {
		env := newEnv(t)
		op := &tool{edit: edit{level: operation.Reversible, plan: c.plan, apply: boom}, verifyUndoFails: c.fails}
		o := operation.Execute(context.Background(), env, op, confirmed(t, env, op))
		if o.Status != c.want || op.undone != c.undone || (c.want == operation.PartlyDone) != (len(o.Completed) == 1 && len(o.Missing) == 1) {
			t.Errorf("%s: %+v undone=%v", name, o, op.undone)
		}
	}
	env := newEnv(t) // promises an undo it cannot check
	op := &edit{level: operation.Reversible, plan: undo}
	if o := operation.Execute(context.Background(), env, op, confirmed(t, env, op)); o.Status != operation.Refused {
		t.Errorf("%+v", o)
	}
}

package operation_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/operation"
)

func trialPlan(d time.Duration) operation.Plan { p := files; p.Trial = d; return p }

func startTrial(t *testing.T, d time.Duration) (*operation.Env, operation.Registry, operation.Outcome) {
	env := newEnv(t)
	started := ""
	env.Watch = func(id string) error {
		if !unchanged(env) {
			t.Error("the watcher must start before the change")
		}
		started = id
		return nil
	}
	reg := operation.Registry{"test.edit": func([]byte) (operation.Operation, error) {
		return &edit{level: operation.Reversible, plan: trialPlan(d)}, nil
	}}
	op, _ := reg.New("test.edit", nil)
	o := operation.Execute(context.Background(), env, op, confirmed(t, env, op).WithParams([]byte(`{}`)))
	if o.Status != operation.Done || o.Trial == nil || o.Trial.ID != started {
		t.Fatalf("%+v", o)
	}
	return env, reg, o
}

func end(t *testing.T, env *operation.Env, reg operation.Registry, how, id string) operation.Outcome {
	b, _ := json.Marshal(operation.TrialParams{ID: id})
	op, err := operation.TrialRegistry(reg).New(how, b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		return operation.Outcome{Status: operation.Refused, Error: err.Error()}
	}
	return operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
}

func TestTrialReturnsByItself(t *testing.T) {
	env, reg, o := startTrial(t, time.Second)
	if err := operation.Watch(context.Background(), env, reg, o.Trial.ID, nil); err != nil || !unchanged(env) {
		t.Fatal("the old state did not return", err)
	}
	if p, err := operation.PendingTrial(env.FS); p != nil || err != nil {
		t.Error(p, err)
	}
	if o := end(t, env, reg, operation.TrialKeep, o.Trial.ID); o.Status != operation.Refused {
		t.Error("an ended trial was confirmed", o)
	}
}

func TestTrialConfirmed(t *testing.T) {
	env, reg, o := startTrial(t, time.Hour)
	other := &edit{level: operation.Reversible, plan: files}
	if r := operation.Execute(context.Background(), env, other, confirmed(t, env, other)); r.Status != operation.Refused {
		t.Error("another change was allowed while one waits", r)
	}
	if r := end(t, env, reg, operation.TrialKeep, "other"); r.Status != operation.Refused {
		t.Error("an answer to another trial was accepted", r)
	}
	if r := end(t, env, reg, operation.TrialKeep, o.Trial.ID); r.Status != operation.Done {
		t.Fatal(r)
	}
	if err := operation.Watch(context.Background(), env, reg, o.Trial.ID, nil); err != nil || unchanged(env) {
		t.Error("a confirmed change was taken back", err)
	}
}

func TestTrialUndone(t *testing.T) {
	env, reg, o := startTrial(t, time.Hour)
	if r := end(t, env, reg, operation.TrialUndo, o.Trial.ID); r.Status != operation.Done || !unchanged(env) {
		t.Error(r)
	}
}

func TestTrialNeedsAWatcher(t *testing.T) {
	env := newEnv(t)
	op := &edit{level: operation.Reversible, plan: trialPlan(time.Hour)}
	for _, w := range []func(string) error{nil, func(string) error { return errors.New("cannot start") }} {
		env.Watch = w
		if o := operation.Execute(context.Background(), env, op, confirmed(t, env, op)); o.Status != operation.Failed || !unchanged(env) {
			t.Error("changed without a way back", o)
		}
		if p, _ := operation.PendingTrial(env.FS); p != nil {
			t.Error("a trial was left behind")
		}
	}
	// A failed change is rolled back at once and leaves no trial.
	env.Watch = func(string) error { return nil }
	op.verify = func() error { return errors.New("boom") }
	if o := operation.Execute(context.Background(), env, op, confirmed(t, env, op).WithParams([]byte(`{}`))); o.Status != operation.RolledBack || !unchanged(env) {
		t.Error(o)
	}
	if p, _ := operation.PendingTrial(env.FS); p != nil {
		t.Error("a trial was left behind")
	}
}

// single is a change for one use that ends when used is closed.
type single struct {
	edit
	used chan struct{}
}

func (s *single) Ended(context.Context, *operation.Env) bool {
	select {
	case <-s.used:
		return true
	default:
		return false
	}
}

func TestChangeForOneUse(t *testing.T) {
	for _, how := range []string{"used", "shutdown", "time"} {
		t.Run(how, func(t *testing.T) {
			env := newEnv(t)
			env.Watch = func(string) error { return nil }
			p := trialPlan(time.Hour)
			if how == "time" {
				p = trialPlan(time.Second)
			}
			p.Once = true
			used, stop := make(chan struct{}), make(chan struct{})
			reg := operation.Registry{"test.edit": func([]byte) (operation.Operation, error) {
				return &single{edit{level: operation.Reversible, plan: p}, used}, nil
			}}
			op, _ := reg.New("test.edit", nil)
			o := operation.Execute(context.Background(), env, op, confirmed(t, env, op).WithParams([]byte(`{}`)))
			if o.Status != operation.Done || o.Trial == nil || !o.Trial.Once {
				t.Fatalf("%+v", o)
			}
			if r := end(t, env, reg, operation.TrialKeep, o.Trial.ID); r.Status != operation.Refused {
				t.Error("it can be kept", r)
			}
			switch how {
			case "used":
				close(used)
			case "shutdown":
				close(stop)
			}
			if err := operation.Watch(context.Background(), env, reg, o.Trial.ID, stop); err != nil || !unchanged(env) {
				t.Error("the old state did not return", err)
			}
		})
	}
}

func TestShutdownKeepsOtherTrials(t *testing.T) {
	env, reg, o := startTrial(t, time.Hour)
	stop := make(chan struct{})
	close(stop)
	if err := operation.Watch(context.Background(), env, reg, o.Trial.ID, stop); err != nil || unchanged(env) {
		t.Error("the change was taken back", err)
	}
	if p, _ := operation.PendingTrial(env.FS); p == nil {
		t.Error("the change no longer waits for its confirmation")
	}
}

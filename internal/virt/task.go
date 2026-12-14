package virt

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/germanloera/dast/internal/operation"
)

// task is an operation made of steps. Each step knows how to take itself back,
// so a failure anywhere leaves what was there before.
type task struct {
	id    string
	level operation.Level
	// check looks at the parameters and the system, and fills in the rest.
	check func(context.Context, *operation.Env, *task) error

	plan  operation.Plan
	steps []step
	// verify looks at the result. It is asked after all steps.
	verify func(context.Context) error
	// same tells whether the old state is back. It is needed with steps that
	// can be taken back.
	same func(context.Context) error
	// report tells how far a change got that cannot be taken back.
	out any
	// names are those of disks that this run will make.
	names map[string]bool

	began int
}

type step struct {
	name string
	do   func(context.Context) error
	// undo also has to work if do failed in the middle.
	undo func(context.Context) error
	// late steps delete what is no longer needed. They come after verify.
	late bool
	done bool
}

func (t *task) ID() string             { return t.id }
func (t *task) Level() operation.Level { return t.level }
func (t *task) Result() any            { return t.out }

func (t *task) Validate(ctx context.Context, env *operation.Env) error {
	// The engine plans several times with the same value.
	t.plan, t.steps, t.verify, t.same, t.out, t.names, t.began = operation.Plan{}, nil, nil, nil, nil, map[string]bool{}, 0
	return t.check(ctx, env, t)
}

func (t *task) Plan(context.Context, *operation.Env) (operation.Plan, error) { return t.plan, nil }

func (t *task) step(name string, do, undo func(context.Context) error) {
	t.steps = append(t.steps, step{name: name, do: do, undo: undo})
}

func (t *task) last(name string, do func(context.Context) error) {
	t.steps = append(t.steps, step{name: name, do: do, late: true})
}

func (t *task) run(ctx context.Context, env *operation.Env, late bool) error {
	for i := range t.steps {
		s := &t.steps[i]
		if s.late != late {
			continue
		}
		t.began = i + 1
		if env.Progress != nil {
			fmt.Fprintln(env.Progress, clean(s.name)+" ...")
		}
		if err := s.do(ctx); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		s.done = true
	}
	return nil
}

func (t *task) Apply(ctx context.Context, env *operation.Env) error { return t.run(ctx, env, false) }

func (t *task) Verify(ctx context.Context, env *operation.Env) error {
	if t.verify != nil {
		if err := t.verify(ctx); err != nil {
			return err
		}
	}
	return t.run(ctx, env, true)
}

func (t *task) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	for _, s := range slices.Backward(t.steps[:t.began]) {
		if s.undo != nil {
			if err := s.undo(ctx); err != nil {
				errs = append(errs, fmt.Errorf("take back %q: %w", s.name, err))
			}
		}
	}
	if ref != "" {
		// Libvirt writes the same content in its own words.
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (t *task) VerifyUndo(ctx context.Context, _ *operation.Env) error {
	if t.same == nil {
		return nil
	}
	return t.same(ctx)
}

// Report implements operation.Reporter.
func (t *task) Report(context.Context, *operation.Env) (done, missing []string, err error) {
	for _, s := range t.steps {
		if s.done {
			done = append(done, s.name)
		} else {
			missing = append(missing, s.name)
		}
	}
	return
}

func (t *task) change(subject, action, format string, a ...any) {
	t.plan.Changes = append(t.plan.Changes, operation.Change{Subject: clean(subject), Action: action, Detail: clean(fmt.Sprintf(format, a...))})
}

func (t *task) warn(format string, a ...any) {
	t.plan.Warnings = append(t.plan.Warnings, clean(fmt.Sprintf(format, a...)))
}

// destroys makes the operation ask for a typed confirmation.
func (t *task) destroys(phrase, why string) {
	t.level, t.plan.Phrase, t.plan.NoUndo, t.plan.Undo = operation.Destructive, clean(phrase), why, ""
}

// state binds the plan to what was seen.
func (t *task) state(parts ...string) {
	t.plan.State = operation.Fingerprint(append([]string{t.plan.State}, parts...)...)
}

// make returns the constructor of an operation for a registry.
func change[T any](id string, check func(context.Context, *operation.Env, *task, T) error) func([]byte) (operation.Operation, error) {
	return operation.Build(func(p T) operation.Operation {
		return &task{id: id, level: operation.Reversible, check: func(ctx context.Context, env *operation.Env, t *task) error {
			t.level = operation.Reversible
			return check(ctx, env, t, p)
		}}
	})
}

// reading is an operation that only returns data.
type reading struct {
	id  string
	run func(context.Context, *operation.Env) (any, error)
	out any
}

func ask[T any](id string, run func(context.Context, *operation.Env, T) (any, error)) func([]byte) (operation.Operation, error) {
	return operation.Build(func(p T) operation.Operation {
		return &reading{id: id, run: func(ctx context.Context, env *operation.Env) (any, error) { return run(ctx, env, p) }}
	})
}

func (r *reading) ID() string                                   { return r.id }
func (*reading) Level() operation.Level                         { return operation.ReadOnly }
func (*reading) Validate(context.Context, *operation.Env) error { return nil }
func (*reading) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read from libvirt"}, nil
}
func (r *reading) Apply(ctx context.Context, env *operation.Env) (err error) {
	r.out, err = r.run(ctx, env)
	return
}
func (*reading) Verify(context.Context, *operation.Env) error           { return nil }
func (*reading) Rollback(context.Context, *operation.Env, string) error { return nil }
func (r *reading) Result() any                                          { return r.out }

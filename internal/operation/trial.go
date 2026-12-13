package operation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
)

// TrialPath holds the change that waits for confirmation. It is below /run,
// so a restart of the computer ends the trial. The change stays then, unless
// its plan sets Restart; see restart.go.
const TrialPath = "/run/dast/trial.json"

// DefaultTrial is how long a change that could lock the user out may wait.
const DefaultTrial = 5 * time.Minute

// Trial is a change that returns by itself unless the user confirms it. It is
// readable by everyone, so operations with secrets must be Discreet.
type Trial struct {
	ID        string          `json:"id"`
	Operation string          `json:"operation"`
	Params    json.RawMessage `json:"params"`
	Summary   string          `json:"summary"`
	Backup    string          `json:"backup"`
	Actor     string          `json:"actor"`
	Started   time.Time       `json:"started"`
	Until     time.Time       `json:"until"`
	// Once is set if the change returns in any case. See Plan.Once.
	Once bool `json:"once,omitempty"`
	// Deadline counts seconds since the system started, so that setting the
	// clock does not matter.
	Deadline int64 `json:"deadline"`
}

// Left is the remaining time.
func (t Trial) Left() time.Duration {
	return max(0, time.Duration(t.Deadline-uptime())*time.Second)
}

func uptime() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) // cannot fail for this clock
	return ts.Sec
}

// PendingTrial returns the waiting change, or nil.
func PendingTrial(f fsx.FS) (*Trial, error) {
	b, err := f.ReadFile(TrialPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var t Trial
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", TrialPath, err)
	}
	return &t, nil
}

// arm records the trial and starts the process that ends it. This happens
// before the change, so that the old state returns even if DAST dies halfway.
func arm(env *Env, op Operation, p Plan, params []byte, ref string) (*Trial, error) {
	if env.Watch == nil {
		return nil, errors.New("the automatic return cannot be prepared here")
	}
	if _, ok := op.(Starter); p.Restart && !ok {
		return nil, errors.New("this change cannot be taken back while the computer starts")
	}
	t := &Trial{ID: fsx.RandomID(8), Operation: op.ID(), Params: params, Summary: p.Summary, Backup: ref, Actor: env.Actor, Once: p.Once,
		Started: env.Now().UTC(), Until: env.Now().Add(p.Trial).UTC(), Deadline: uptime() + int64(p.Trial/time.Second)}
	b, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	if err = publish(env, b); err == nil && p.Restart {
		err = armStart(env, b)
	}
	if err == nil {
		err = env.Watch(t.ID)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("the automatic return cannot be prepared: %w", err), forget(env))
	}
	return t, nil
}

// publish writes the record that all users may read.
func publish(env *Env, b []byte) error {
	if err := env.FS.MkdirAll("/run/dast", 0o755); err != nil {
		return err
	}
	return env.FS.WriteAtomic(TrialPath, b, fsx.Meta{Mode: 0o644, UID: os.Geteuid(), GID: os.Getegid()})
}

// forget ends a trial. The record for the next start goes first: once it is
// gone, the change stays after a restart.
func forget(env *Env) error {
	if err := disarmStart(env); err != nil {
		return err
	}
	return env.FS.Remove(TrialPath)
}

// revert takes a trial back. The caller holds the lock.
func revert(ctx context.Context, env *Env, reg Registry, t *Trial) error {
	op, err := reg.New(t.Operation, t.Params)
	if err != nil {
		return err
	}
	err = guard(func() error { return op.Rollback(ctx, env, t.Backup) })
	if u, ok := op.(UndoVerifier); ok && err == nil {
		err = guard(func() error { return u.VerifyUndo(ctx, env) })
	}
	if err == nil && t.Backup != "" {
		diff, derr := env.Backups.Diff(t.Backup)
		if err = derr; err == nil && len(diff) > 0 {
			err = fmt.Errorf("%d files still differ from the backup, first %s", len(diff), diff[0].Path)
		}
	}
	if err != nil {
		return err
	}
	return forget(env)
}

// Watch waits for the end of a trial and then takes the change back, unless it
// was confirmed. It is the body of a process of its own.
//
// A change that is made only once also returns when the computer shuts down,
// which stop announces. Others are kept then, or return at the next start.
func Watch(ctx context.Context, env *Env, reg Registry, id string, stop <-chan struct{}) error {
	log := env.Log.With("category", logging.Operation, "operation", "trial", "trial", id)
	var ender Ender
	ending := false
	pause := func() {
		select {
		case <-stop:
			ending, stop = true, nil
		case <-time.After(time.Second):
		}
	}
	for failed := 0; ; pause() {
		t, err := PendingTrial(env.FS)
		if err != nil {
			return err
		}
		if t == nil || t.ID != id {
			return nil // confirmed or already taken back
		}
		if t.Once && ender == nil {
			op, err := reg.New(t.Operation, t.Params)
			if err != nil {
				return err
			}
			ender, _ = op.(Ender)
		}
		if ending && !t.Once {
			return nil
		}
		if t.Left() > 0 && !ending && (ender == nil || !ender.Ended(ctx, env)) {
			continue
		}
		unlock, err := lock(env)
		if err != nil {
			continue // another operation is just finishing
		}
		// It may have been confirmed while waiting for the lock.
		if t, err = PendingTrial(env.FS); err == nil && t != nil && t.ID == id {
			err = revert(ctx, env, reg, t)
		}
		unlock()
		if err == nil {
			if t != nil && t.Once {
				log.Info("change for one use was taken back", "summary", t.Summary)
			} else if t != nil {
				log.Warn("change was not confirmed in time and was taken back", "summary", t.Summary, "backup", t.Backup)
			}
			return nil
		}
		log.Error("taking back an unconfirmed change failed", "error", err)
		if failed++; failed == 5 {
			return err
		}
	}
}

// Operations that end a trial.
const (
	TrialKeep = "trial.keep"
	TrialUndo = "trial.undo"
)

// TrialParams names the trial, so that an answer cannot hit another one.
type TrialParams struct {
	ID string `json:"id"`
}

type endTrial struct {
	id  string
	p   TrialParams
	reg Registry
	t   *Trial
}

func (e *endTrial) ID() string { return e.id }
func (*endTrial) Level() Level { return Reversible }
func (e *endTrial) Validate(_ context.Context, env *Env) (err error) {
	if e.t, err = PendingTrial(env.FS); err != nil {
		return err
	}
	if e.t == nil || e.t.ID != e.p.ID {
		return errors.New("this change no longer waits for an answer: it was already confirmed or taken back")
	}
	if e.t.Once && e.id == TrialKeep {
		return errors.New("this change is meant for one use only")
	}
	return nil
}

func (e *endTrial) Plan(context.Context, *Env) (Plan, error) {
	if e.id == TrialKeep {
		return Plan{Summary: "Keep: " + e.t.Summary, State: e.t.ID, NoUndo: "the old settings no longer return by themselves; they stay available as backup " + e.t.Backup}, nil
	}
	return Plan{Summary: "Take back: " + e.t.Summary, State: e.t.ID, NoUndo: "the new settings would have to be made again"}, nil
}

func (e *endTrial) Apply(ctx context.Context, env *Env) error {
	if e.id == TrialKeep {
		return forget(env)
	}
	return revert(ctx, env, e.reg, e.t)
}

func (e *endTrial) Verify(_ context.Context, env *Env) error {
	if t, err := PendingTrial(env.FS); err != nil || t != nil {
		return errors.Join(err, errors.New("the change still waits for an answer"))
	}
	return nil
}
func (*endTrial) Rollback(context.Context, *Env, string) error { return nil }

// TrialRegistry returns the operations that end a trial of those in reg.
func TrialRegistry(reg Registry) Registry {
	out := Registry{}
	for _, id := range []string{TrialKeep, TrialUndo} {
		out[id] = Build(func(p TrialParams) Operation { return &endTrial{id: id, p: p, reg: reg} })
	}
	return out
}

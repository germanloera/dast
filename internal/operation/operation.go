// Package operation runs every change DAST makes through one sequence:
// validate, plan, confirm, back up, apply, verify, and roll back on failure.
package operation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
)

// Level is the risk class of an operation.
type Level int

// Levels, from harmless to destructive.
const (
	ReadOnly Level = iota + 1
	Reversible
	Destructive
)

func (l Level) String() string {
	switch l {
	case ReadOnly:
		return "read-only"
	case Reversible:
		return "reversible change"
	case Destructive:
		return "destructive"
	}
	return "unknown"
}

// Env is everything an operation may touch.
type Env struct {
	FS      fsx.FS
	Run     execx.Runner
	Now     func() time.Time
	Log     *slog.Logger
	LogPath string // host path of the log shown by log.read
	Backups backup.Store
	Actor   string
	User    string // login name of the actor, "" if unknown
	DryRun  bool
	// Progress shows the output of long-running tools. It may be nil.
	Progress io.Writer
	// Input and Output connect an Endless operation with the program that
	// asked for it: keys and bytes that are too many for a result. Input is
	// set only for a Streamer.
	Input  io.Reader
	Output io.Writer
	// Watch starts the process that ends a trial. See Trial.
	Watch func(id string) error
	// Self reads this program, for the copy that runs at the next start.
	Self func() ([]byte, error)
}

// FileChange is one file an operation will change.
type FileChange struct {
	Path   string `json:"path"`
	Action string `json:"action"`
	// Secret marks a file with passwords that DAST must not copy. The engine
	// makes no backup of it; the operation itself has to bring it back.
	Secret bool `json:"secret,omitempty"`
}

// Change is something other than a file that an operation will change.
type Change struct {
	Subject string `json:"subject"`
	Action  string `json:"action"`
	Detail  string `json:"detail,omitempty"`
}

// Plan is what the user is asked to confirm.
type Plan struct {
	Summary string `json:"summary"`
	// Files lists all existing state that changes. The engine backs it up.
	Files []FileChange `json:"files,omitempty"`
	// Changes lists packages, accounts, services and the like.
	Changes []Change `json:"changes,omitempty"`
	// Artifacts are additions to DAST's own storage, which need no backup.
	Artifacts []string `json:"artifacts,omitempty"`
	Commands  []string `json:"commands,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	// Undo says how the change is reversed if it is not only a matter of
	// Files. The operation must then implement UndoVerifier.
	Undo string `json:"undo,omitempty"`
	// NoUndo says why the change cannot be reversed. If it fails, the engine
	// reports what was done instead of rolling back.
	NoUndo string `json:"no_undo,omitempty"`
	// Trial, if set, is how long the change waits for a second confirmation
	// before it is taken back. Rollback must then work on a new operation,
	// from its parameters and the backup alone.
	Trial time.Duration `json:"trial,omitempty"`
	// Restart makes a trial also return when the computer restarts before the
	// confirmation. The operation must then be a Starter.
	Restart bool `json:"restart,omitempty"`
	// Once marks a trial that nobody confirms: the change is meant to return,
	// after Trial or as soon as the operation, an Ender, says so.
	Once bool `json:"once,omitempty"`
	// Phrase must be typed to confirm a destructive operation.
	Phrase string `json:"phrase,omitempty"`
	// State fingerprints what the plan was based on, so that a change made
	// between confirmation and execution is noticed.
	State string `json:"state,omitempty"`
	// Nothing is set if the system is already as requested.
	Nothing bool `json:"nothing,omitempty"`
}

// Digest identifies the exact plan.
func (p Plan) Digest() string {
	b, _ := json.Marshal(p) // plain data cannot fail
	return Fingerprint(string(b))
}

// Fingerprint hashes a list of strings unambiguously.
func Fingerprint(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Operation is one administrative action. Plan must not change anything.
// Verify must look at the system again rather than trust Apply.
type Operation interface {
	ID() string
	Level() Level
	Validate(context.Context, *Env) error
	Plan(context.Context, *Env) (Plan, error)
	Apply(context.Context, *Env) error
	Verify(context.Context, *Env) error
	// Rollback undoes Apply. ref is the backup of Plan.Files, or "".
	Rollback(ctx context.Context, env *Env, ref string) error
}

// Resulter is implemented by operations that return data.
type Resulter interface{ Result() any }

// Endless marks a read-only operation that shows something in the terminal until
// the person ends it, such as messages as they come.
type Endless interface{ Endless() }

// Streamer is an Endless that reads Env.Input. It has to end when that ends.
type Streamer interface{ Streams() }

// UndoVerifier checks that Rollback restored state that is not in files.
type UndoVerifier interface {
	VerifyUndo(context.Context, *Env) error
}

// Ender tells when a change that is made only once has served its purpose. It is
// asked every second, always on the same value.
type Ender interface {
	Ended(context.Context, *Env) bool
}

// Starter is an operation whose change can be taken back while the computer
// starts, before the network. The files of the backup are restored already;
// AtStart does what else is needed for the next programs to read them.
// Almost no service runs at that time.
type Starter interface {
	AtStart(context.Context, *Env) error
}

// Discreet is an operation whose parameters hold a secret. ForTrial returns
// them without it, for the record of a trial that all users may read. What
// Rollback needs in addition can be there.
type Discreet interface{ ForTrial() any }

// Reporter tells how far a change got that failed and cannot be undone.
type Reporter interface {
	Report(context.Context, *Env) (done, missing []string, err error)
}

// Confirmation is the user's answer to a plan.
type Confirmation struct {
	Digest string `json:"digest"`
	Typed  string `json:"typed,omitempty"`
	// params of the operation are kept for a trial.
	params []byte
}

// WithParams returns c for an operation that was made from params.
func (c Confirmation) WithParams(params []byte) Confirmation { c.params = params; return c }

// Status summarises an Outcome.
type Status string

// Outcomes. Failed means the system was not changed.
const (
	Done           Status = "done"
	Nothing        Status = "nothing_to_do"
	DryRun         Status = "dry_run"
	Refused        Status = "refused"
	Failed         Status = "failed"
	RolledBack     Status = "rolled_back"
	RollbackFailed Status = "rollback_failed"
	PartlyDone     Status = "partly_done"
)

// Step is one stage of an execution.
type Step struct {
	Name  string `json:"name"`
	Error string `json:"error,omitempty"`
}

// Outcome reports exactly what happened.
type Outcome struct {
	Status   Status `json:"status"`
	Steps    []Step `json:"steps,omitempty"`
	BackupID string `json:"backup_id,omitempty"`
	// Completed and Missing are set for PartlyDone.
	Completed []string        `json:"completed,omitempty"`
	Missing   []string        `json:"missing,omitempty"`
	Error     string          `json:"error,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	// Trial is set if the change still has to be confirmed.
	Trial *Trial `json:"trial,omitempty"`
}

func (o *Outcome) step(name string, err error) bool {
	s := Step{Name: name}
	if err != nil {
		s.Error = logging.Redact(err.Error())
		if o.Error == "" {
			o.Error = s.Error
		}
	}
	o.Steps = append(o.Steps, s)
	return err == nil
}

// Prepare validates an operation and returns its plan.
func Prepare(ctx context.Context, env *Env, op Operation) (Plan, error) {
	if err := op.Validate(ctx, env); err != nil {
		return Plan{}, err
	}
	return op.Plan(ctx, env)
}

// Execute runs an operation that the user has confirmed.
func Execute(ctx context.Context, env *Env, op Operation, c Confirmation) (o Outcome) {
	log := env.Log.With("category", logging.Operation, "operation", op.ID(), "actor", env.Actor)
	refuse := func(err error) Outcome {
		log.Warn("operation refused", "error", err)
		return Outcome{Status: Refused, Error: logging.Redact(err.Error())}
	}
	plan, err := Prepare(ctx, env, op)
	if err != nil {
		return refuse(err)
	}
	if op.Level() == ReadOnly {
		if err := op.Apply(ctx, env); err != nil {
			return Outcome{Status: Failed, Error: logging.Redact(err.Error())}
		}
		return finish(Outcome{Status: Done}, op)
	}
	if plan.Nothing {
		return Outcome{Status: Nothing}
	}
	if env.DryRun {
		return Outcome{Status: DryRun}
	}
	if c.Digest != plan.Digest() {
		return refuse(errors.New("the system changed after the plan was shown, so nothing was done; review the new plan and confirm again"))
	}
	switch {
	case op.Level() != Reversible && op.Level() != Destructive:
		return refuse(errors.New("operation has no valid risk level"))
	case op.Level() == Destructive && (plan.Phrase == "" || c.Typed != plan.Phrase):
		return refuse(errors.New("a destructive operation must be confirmed by typing the requested text"))
	case len(plan.Files) == 0 && len(plan.Artifacts) == 0 && plan.Undo == "" && plan.NoUndo == "":
		return refuse(errors.New("the plan does not say how the change can be reversed"))
	}
	var roots []string
	for _, f := range plan.Files {
		if !f.Secret {
			roots = append(roots, f.Path)
		} else if plan.Undo == "" && plan.NoUndo == "" {
			return refuse(errors.New("the plan does not say how a file without a backup returns"))
		}
	}
	undo, canVerify := op.(UndoVerifier)
	if plan.Undo != "" && !canVerify {
		return refuse(errors.New("the operation cannot check its own reversal"))
	}
	unlock, err := lock(env)
	if err != nil {
		return refuse(err)
	}
	defer unlock()
	_, ending := op.(*endTrial)
	if t, err := PendingTrial(env.FS); !ending && (err != nil || t != nil) {
		if err == nil {
			err = fmt.Errorf("%q still waits for your confirmation; keep it or take it back first", t.Summary)
			if t != nil && t.Once {
				err = fmt.Errorf("%q still waits to be used; take it back first", t.Summary)
			}
		}
		return refuse(err)
	}

	if len(roots) > 0 {
		m, err := env.Backups.CreateFlat(roots, "before "+op.ID())
		if !o.step("back up current state", err) {
			o.Status = Failed
			log.Error("operation failed before any change", "error", err)
			return o
		}
		o.BackupID = m.ID
	}
	var trial *Trial
	if plan.Trial > 0 {
		if d, ok := op.(Discreet); ok {
			c.params, _ = json.Marshal(d.ForTrial()) // parameters came as JSON
		}
		trial, err = arm(env, op, plan, c.params, o.BackupID)
		if !o.step("prepare the automatic return", err) {
			o.Status = Failed
			return o
		}
	}
	log.Info("operation started", "level", op.Level().String(), "summary", plan.Summary, "backup", o.BackupID)

	// From here on the operation finishes or rolls back; it is not cancelled.
	ctx = context.WithoutCancel(ctx)
	ok := o.step("apply", guard(func() error { return op.Apply(ctx, env) })) &&
		o.step("verify", guard(func() error { return op.Verify(ctx, env) }))
	if ok {
		o.Status, o.Trial = Done, trial
		log.Info("operation completed", "backup", o.BackupID, "waits_for_confirmation", trial != nil)
		return finish(o, op)
	}
	if plan.NoUndo != "" {
		o.Status = PartlyDone
		if r, ok := op.(Reporter); ok {
			var done, missing []string
			err := guard(func() (err error) { done, missing, err = r.Report(ctx, env); return })
			o.step("check what was done", err)
			o.Completed, o.Missing = done, missing
		}
		log.Error("operation failed and cannot be undone", "error", o.Error, "completed", len(o.Completed), "missing", len(o.Missing))
		return o
	}
	err = guard(func() error { return op.Rollback(ctx, env, o.BackupID) })
	if err == nil && plan.Undo != "" {
		err = guard(func() error { return undo.VerifyUndo(ctx, env) })
	}
	if err == nil && o.BackupID != "" {
		// Do not trust the rollback either: compare with the backup.
		var diff []backup.Change
		if diff, err = env.Backups.Diff(o.BackupID); err == nil && len(diff) > 0 {
			err = fmt.Errorf("%d files still differ from the backup, first %s", len(diff), diff[0].Path)
		}
	}
	if err == nil && trial != nil {
		err = forget(env)
	}
	if o.step("roll back", err) {
		o.Status = RolledBack
		log.Error("operation failed and was rolled back", "error", o.Error, "backup", o.BackupID)
	} else {
		o.Status = RollbackFailed
		log.Error("operation failed and rollback failed", "error", o.Error, "rollback_error", err, "backup", o.BackupID)
	}
	return o
}

func finish(o Outcome, op Operation) Outcome {
	if r, ok := op.(Resulter); ok {
		b, err := json.Marshal(r.Result())
		if err != nil {
			o.Error = err.Error()
		}
		o.Data = b
	}
	return o
}

// guard turns a panic into an error, so that a defect still rolls back.
func guard(f func() error) (err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("internal error: %v", e)
		}
	}()
	return f()
}

// lock keeps two DAST processes from changing the system at the same time.
func lock(env *Env) (func(), error) {
	dir := path.Dir(env.Backups.Dir)
	if err := env.FS.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	h, err := os.OpenFile(env.FS.Host(path.Join(dir, "lock")), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(h.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		h.Close()
		return nil, errors.New("another DAST operation is running; try again when it has finished")
	}
	return func() { h.Close() }, nil
}

// Registry maps operation IDs to constructors. Only registered operations can
// be requested from the privileged helper.
type Registry map[string]func(params []byte) (Operation, error)

// New builds an operation from untrusted parameters.
func (r Registry) New(id string, params []byte) (Operation, error) {
	f, ok := r[id]
	if !ok {
		return nil, fmt.Errorf("unknown operation %q", id)
	}
	return f(params)
}

// IDs lists the registered operations.
func (r Registry) IDs() []string {
	var out []string
	for k := range r {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Decode parses parameters strictly: unknown fields are errors.
func Decode[T any](b []byte) (T, error) {
	var v T
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, fmt.Errorf("invalid parameters: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return v, errors.New("invalid parameters: unexpected extra content")
	}
	return v, nil
}

// Build makes a registry entry from a constructor with typed parameters.
func Build[T any](f func(T) Operation) func([]byte) (Operation, error) {
	return func(b []byte) (Operation, error) {
		p, err := Decode[T](b)
		if err != nil {
			return nil, err
		}
		return f(p), nil
	}
}

// Merge combines registries. An ID that is used twice is a programming error.
func Merge(rs ...Registry) Registry {
	out := Registry{}
	for _, r := range rs {
		for id, f := range r {
			if out[id] != nil {
				panic("operation registered twice: " + id)
			}
			out[id] = f
		}
	}
	return out
}

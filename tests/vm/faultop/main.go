// Command faultop runs an operation that changes a file and then fails its
// verification. It is copied into test machines only and proves the rollback
// on a real system. It is not part of DAST.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

const target = "/etc/dast-vmtest"

type fault struct{}

func (fault) ID() string                                     { return "test.fault" }
func (fault) Level() operation.Level                         { return operation.Reversible }
func (fault) Validate(context.Context, *operation.Env) error { return nil }
func (fault) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Files: []operation.FileChange{{Path: target}, {Path: target + ".new"}}}, nil
}
func (fault) Apply(_ context.Context, env *operation.Env) error {
	if err := env.FS.WriteAtomic(target, []byte("broken"), fsx.Meta{Mode: 0o777}); err != nil {
		return err
	}
	return env.FS.WriteAtomic(target+".new", []byte("new"), fsx.Meta{Mode: 0o644})
}
func (fault) Verify(context.Context, *operation.Env) error {
	return errors.New("verification fails on purpose")
}
func (fault) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

func main() {
	f := fsx.New("/")
	env := &operation.Env{FS: f, Run: execx.System{}, Now: time.Now, Log: logging.Discard(),
		Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
	p, err := operation.Prepare(context.Background(), env, fault{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(operation.Execute(context.Background(), env, fault{}, operation.Confirmation{Digest: p.Digest()}))
}

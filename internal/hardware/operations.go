package hardware

import (
	"context"

	"github.com/germanloera/dast/internal/operation"
)

// ViewID is the operation that reads the hardware.
const ViewID = "hardware.view"

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID: operation.Build(func(struct{}) operation.Operation { return &look{} }),
	}
}

// look reads the state. Only root may read all messages of the kernel.
type look struct{ out View }

func (*look) ID() string                                             { return ViewID }
func (*look) Level() operation.Level                                 { return operation.ReadOnly }
func (*look) Validate(context.Context, *operation.Env) error         { return nil }
func (*look) Verify(context.Context, *operation.Env) error           { return nil }
func (*look) Rollback(context.Context, *operation.Env, string) error { return nil }
func (l *look) Result() any                                          { return l.out }
func (*look) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Examine the hardware"}, nil
}
func (l *look) Apply(ctx context.Context, env *operation.Env) (err error) {
	l.out, err = Read(ctx, env.Run, env.FS)
	return
}

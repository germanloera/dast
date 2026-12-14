package hardware

import (
	"context"

	"github.com/germanloera/dast/internal/operation"
)

// Operations that only read.
const (
	ViewID     = "hardware.view"
	GraphicsID = "hardware.graphics"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID:     operation.Build(func(struct{}) operation.Operation { return &look{} }),
		GraphicsID: operation.Build(func(struct{}) operation.Operation { return &graphics{} }),
		DriverID:   operation.Build(newDriver),
		KeyViewID:  operation.Build(func(struct{}) operation.Operation { return &keyView{} }),
		KeyID:      operation.Build(func(p KeyParams) operation.Operation { return &key{p: p} }),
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

// graphics reads the state of the graphics drivers.
type graphics struct{ out GraphicsView }

func (*graphics) ID() string                                             { return GraphicsID }
func (*graphics) Level() operation.Level                                 { return operation.ReadOnly }
func (*graphics) Validate(context.Context, *operation.Env) error         { return nil }
func (*graphics) Verify(context.Context, *operation.Env) error           { return nil }
func (*graphics) Rollback(context.Context, *operation.Env, string) error { return nil }
func (g *graphics) Result() any                                          { return g.out }
func (*graphics) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Examine the graphics drivers"}, nil
}
func (g *graphics) Apply(ctx context.Context, env *operation.Env) (err error) {
	g.out, err = ReadGraphics(ctx, env.Run, env.FS)
	return
}

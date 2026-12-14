package storage

import (
	"context"

	"github.com/germanloera/dast/internal/operation"
)

// ViewID is the operation that reads everything that stores data. Only root
// sees all filesystems and volume groups.
const ViewID = "storage.view"

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID:   operation.Build(func(struct{}) operation.Operation { return &look{} }),
		HealthID: operation.Build(func(p HealthParams) operation.Operation { return &health{p: p} }),
		TestID:   operation.Build(func(p TestParams) operation.Operation { return &selfTest{p: p} }),
		MountID:  operation.Build(func(p MountParams) operation.Operation { return &mount{p: p} }),
		FormatID: operation.Build(func(p FormatParams) operation.Operation { return &format{p: p} }),
		TableID:  operation.Build(func(p TableParams) operation.Operation { return &table{p: p} }),
		PartID:   operation.Build(func(p PartParams) operation.Operation { return &part{p: p} }),
		GroupID:  operation.Build(func(p GroupParams) operation.Operation { return &group{p: p} }),
		VolumeID: operation.Build(func(p VolumeParams) operation.Operation { return &volume{p: p} }),
		RaidID:   operation.Build(func(p RaidParams) operation.Operation { return &raid{p: p} }),
		GrowID:   operation.Build(func(p GrowParams) operation.Operation { return &grow{p: p} }),
	}
}

type look struct{ out View }

func (*look) ID() string                                             { return ViewID }
func (*look) Level() operation.Level                                 { return operation.ReadOnly }
func (*look) Validate(context.Context, *operation.Env) error         { return nil }
func (*look) Verify(context.Context, *operation.Env) error           { return nil }
func (*look) Rollback(context.Context, *operation.Env, string) error { return nil }
func (l *look) Result() any                                          { return l.out }
func (*look) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Examine disks and filesystems"}, nil
}
func (l *look) Apply(ctx context.Context, env *operation.Env) (err error) {
	l.out, err = Read(ctx, env.Run, env.FS)
	return
}

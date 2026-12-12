package bootstrap

import (
	"context"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
	"github.com/germanloera/dast/internal/permissions"
)

// handler answers requests in this process: as root, or for a dry run, which
// changes nothing and therefore needs no extra rights.
func handler(env *operation.Env) func(context.Context, permissions.Request) permissions.Response {
	return func(ctx context.Context, r permissions.Request) permissions.Response {
		e := *env
		return permissions.Handle(ctx, &e, builtin.Registry(), r)
	}
}

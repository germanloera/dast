package bootstrap

import (
	"context"

	"github.com/germanloera/dast/internal/archive"
	"github.com/germanloera/dast/internal/audit"
	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/desktop"
	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/journal"
	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/patterns"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/storage"
	"github.com/germanloera/dast/internal/users"
	"github.com/germanloera/dast/internal/virt"
)

// Registry holds every operation of DAST.
func Registry() operation.Registry {
	r := operation.Merge(builtin.Registry(), packages.Registry(), patterns.Registry(), users.Registry(), services.Registry(), sshd.Registry(), guard.Registry(), desktop.Registry(), network.Registry(), firewall.Registry())
	r = operation.Merge(r, hardware.Registry(), storage.Registry(), docker.Registry(), virt.Registry(), journal.Registry(), cockpit.Registry(), audit.Registry(), archive.Registry())
	return operation.Merge(r, operation.TrialRegistry(r))
}

// handler answers requests in this process: as root, or for a dry run, which
// changes nothing and therefore needs no extra rights.
func handler(env *operation.Env) func(context.Context, permissions.Request) permissions.Response {
	return func(ctx context.Context, r permissions.Request) permissions.Response {
		e := *env
		return permissions.Handle(ctx, &e, Registry(), r)
	}
}

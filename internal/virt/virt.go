package virt

import (
	"context"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Operation IDs.
const (
	ViewID     = "virt.view"
	DetailsID  = "virt.details"
	FreeID     = "virt.free"
	VolumesID  = "virt.volumes"
	InstallID  = "virt.install"
	ServiceID  = "virt.service"
	ActionID   = "virt.action"
	RenameID   = "virt.rename"
	DeleteID   = "virt.delete"
	SeedID     = "virt.seed"
	NetworkID  = "virt.network"
	HostID     = "virt.network.host"
	PoolID     = "virt.pool"
	VolumeID   = "virt.volume"
	InspectID  = "virt.image"
	CreateID   = "virt.create"
	EditID     = "virt.edit"
	DiskID     = "virt.disk"
	NICID      = "virt.nic"
	SnapshotID = "virt.snapshot"
	CloneID    = "virt.clone"
	BackupID   = "virt.backup"
	BackupsID  = "virt.backups"
	RestoreID  = "virt.restore"
	ConsoleID  = "virt.console"
	ParcelID   = "virt.parcel"
	SendID     = "virt.send"
	DownloadID = "virt.download"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID:    ask(ViewID, func(ctx context.Context, env *operation.Env, p ViewParams) (any, error) { return look(ctx, env, p.Ask) }),
		DetailsID: ask(DetailsID, details),
		FreeID:    ask(FreeID, suggest),
		VolumesID: ask(VolumesID, poolDetails),
		InspectID: ask(InspectID, inspect),
		InstallID: operation.Build(func(p InstallParams) operation.Operation {
			return &install{Transaction: packages.NewChange(packages.ChangeParams{}), p: p}
		}),
		ServiceID:  change(ServiceID, serve),
		ActionID:   change(ActionID, act),
		RenameID:   change(RenameID, rename),
		DeleteID:   change(DeleteID, destroy),
		SeedID:     change(SeedID, dropSeed),
		NetworkID:  change(NetworkID, changeNetwork),
		HostID:     change(HostID, changeHost),
		PoolID:     change(PoolID, changePool),
		VolumeID:   change(VolumeID, changeVolume),
		CreateID:   change(CreateID, create),
		EditID:     change(EditID, edit),
		DiskID:     change(DiskID, changeDisk),
		NICID:      change(NICID, changeNIC),
		SnapshotID: change(SnapshotID, changeSnapshot),
		CloneID:    change(CloneID, clone),
		BackupID:   change(BackupID, backup),
		BackupsID:  ask(BackupsID, listBackups),
		RestoreID:  change(RestoreID, restore),
		ParcelID:   ask(ParcelID, parcel),
		SendID: operation.Build(func(p SendParams) operation.Operation {
			return &stream{reading{id: SendID, run: func(ctx context.Context, env *operation.Env) (any, error) { return send(ctx, env, p) }}}
		}),
		DownloadID: change(DownloadID, download),
		ConsoleID: operation.Build(func(p IDParams) operation.Operation {
			return &talk{stream{reading{id: ConsoleID, run: func(ctx context.Context, env *operation.Env) (any, error) { return console(ctx, env, p) }}}}
		}),
	}
}

// FileParams names a file to look at.
type FileParams struct {
	Path string `json:"path"`
}

// File is what DAST found in a file for a machine.
type File struct {
	Path    string `json:"path"` // with all links followed
	Format  string `json:"format"`
	Size    int64  `json:"size"`
	Used    int64  `json:"used"`
	Backing string `json:"backing,omitempty"`
	// Users are machines that have it, Blocked says why QEMU cannot read it.
	Users   []string `json:"users,omitempty"`
	Blocked string   `json:"blocked,omitempty"`
}

func inspect(ctx context.Context, env *operation.Env, p FileParams) (any, error) {
	c, err := connect(ctx, env)
	if err != nil {
		return nil, err
	}
	real, i, err := c.source(ctx, p.Path)
	if err != nil {
		return nil, err
	}
	f := File{Path: real, Format: i.Format, Size: i.Size, Used: i.Used, Backing: clean(i.Backing)}
	u, err := c.uses(ctx)
	if f.Users = u.of(env.FS, real, ""); err != nil {
		f.Users = append(f.Users, "perhaps others: "+err.Error())
	}
	if err := reachable(ctx, env, real); err != nil {
		f.Blocked = err.Error()
	}
	return f, nil
}

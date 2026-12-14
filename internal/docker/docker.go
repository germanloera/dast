package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/validation"
)

// Operation IDs.
const (
	ViewID      = "docker.view"
	DetailsID   = "docker.details"
	ValueID     = "docker.value"
	LogsID      = "docker.logs"
	FollowID    = "docker.follow"
	ImageID     = "docker.image"
	FreeID      = "docker.free"
	InstallID   = "docker.install"
	RemoveID    = "docker.remove"
	ServiceID   = "docker.service"
	SettingsID  = "docker.settings"
	CreateID    = "docker.create"
	ActionID    = "docker.container"
	RenameID    = "docker.rename"
	UpdateID    = "docker.update"
	PullID      = "docker.pull"
	ImagesID    = "docker.images.remove"
	VolumeID    = "docker.volume"
	NetworkID   = "docker.network"
	ConnectID   = "docker.connect"
	CheckFileID = "docker.compose.check"
	ComposeID   = "docker.compose"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID: operation.Build(func(p ViewParams) operation.Operation {
			return ask(ViewID, nil, func(ctx context.Context, env *operation.Env) (any, error) { return look(ctx, env, p.Sizes) })
		}),
		DetailsID: operation.Build(func(p IDParams) operation.Operation {
			return ask(DetailsID, p.check, func(ctx context.Context, env *operation.Env) (any, error) { return details(ctx, env, p.ID) })
		}),
		ValueID: operation.Build(func(p ValueParams) operation.Operation {
			return ask(ValueID, p.check, func(ctx context.Context, env *operation.Env) (any, error) { return value(ctx, env, p) })
		}),
		LogsID: operation.Build(func(p LogParams) operation.Operation {
			return ask(LogsID, p.check, func(ctx context.Context, env *operation.Env) (any, error) { return logs(ctx, env, p) })
		}),
		FollowID: operation.Build(func(p LogParams) operation.Operation { return &follow{p: p} }),
		ImageID: operation.Build(func(p ImageParams) operation.Operation {
			return ask(ImageID, nil, func(ctx context.Context, env *operation.Env) (any, error) { return imageNeeds(ctx, env, p.Name) })
		}),
		FreeID: operation.Build(func(struct{}) operation.Operation {
			return ask(FreeID, nil, func(ctx context.Context, env *operation.Env) (any, error) { return suggest(ctx, env) })
		}),
		CheckFileID: operation.Build(func(p FileParams) operation.Operation {
			return ask(CheckFileID, nil, func(ctx context.Context, env *operation.Env) (any, error) { return checkFiles(ctx, env, p.Files) })
		}),
		InstallID: operation.Build(func(p InstallParams) operation.Operation {
			return &install{Transaction: packages.NewChange(packages.ChangeParams{}), p: p}
		}),
		RemoveID: operation.Build(func(struct{}) operation.Operation {
			return &uninstall{Transaction: packages.NewChange(packages.ChangeParams{})}
		}),
		ServiceID:  operation.Build(func(p ServiceParams) operation.Operation { return &daemon{p: p, level: operation.Reversible} }),
		SettingsID: operation.Build(func(p Settings) operation.Operation { return &configure{p: p, level: operation.Reversible} }),
		CreateID:   operation.Build(func(p CreateParams) operation.Operation { return &create{p: p} }),
		ActionID:   operation.Build(func(p ActionParams) operation.Operation { return &action{p: p, level: operation.Reversible} }),
		RenameID:   operation.Build(func(p RenameParams) operation.Operation { return &rename{p: p} }),
		UpdateID:   operation.Build(func(p UpdateParams) operation.Operation { return &update{p: p} }),
		PullID:     operation.Build(func(p ImageParams) operation.Operation { return &pull{p: p} }),
		ImagesID:   operation.Build(func(p ImagesParams) operation.Operation { return &dropImages{p: p, level: operation.Destructive} }),
		VolumeID:   operation.Build(newVolume),
		NetworkID:  operation.Build(newNetwork),
		ConnectID:  operation.Build(func(p ConnectParams) operation.Operation { return &attach{p: p} }),
		ComposeID:  operation.Build(func(p ComposeParams) operation.Operation { return &compose{p: p, level: operation.Reversible} }),
	}
}

// reading is an operation that only returns data.
type reading struct {
	id    string
	valid func() error
	run   func(context.Context, *operation.Env) (any, error)
	out   any
}

func ask(id string, valid func() error, run func(context.Context, *operation.Env) (any, error)) operation.Operation {
	return &reading{id: id, valid: valid, run: run}
}

func (r *reading) ID() string           { return r.id }
func (*reading) Level() operation.Level { return operation.ReadOnly }
func (r *reading) Validate(context.Context, *operation.Env) error {
	if r.valid == nil {
		return nil
	}
	return r.valid()
}
func (*reading) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read from Docker"}, nil
}
func (r *reading) Apply(ctx context.Context, env *operation.Env) (err error) {
	r.out, err = r.run(ctx, env)
	return
}
func (*reading) Verify(context.Context, *operation.Env) error           { return nil }
func (*reading) Rollback(context.Context, *operation.Env, string) error { return nil }
func (r *reading) Result() any                                          { return r.out }

// ViewParams chooses how much is read.
type ViewParams struct {
	Sizes bool `json:"sizes,omitempty"`
}

// IDParams names a container. Names could lead to another one by now, so only
// the complete ID counts.
type IDParams struct {
	ID string `json:"id"`
}

func (p IDParams) check() error {
	if !idRE.MatchString(p.ID) {
		return errors.New("the ID of the container is not complete")
	}
	return nil
}

// Details are what takes time to find out about one container.
type Details struct {
	Container Container  `json:"container"`
	Titles    []string   `json:"titles,omitempty"`
	Processes [][]string `json:"processes,omitempty"`
	Usage     *Usage     `json:"usage,omitempty"`
	// Changed is how many files differ from the image, -1 if unknown.
	Changed int      `json:"changed"`
	Notes   []string `json:"notes,omitempty"`
}

// Usage is what a container uses at the moment.
type Usage struct {
	CPU       float64 `json:"cpu"` // percent of one processor
	Memory    uint64  `json:"memory"`
	Limit     uint64  `json:"limit"`
	Processes int     `json:"processes"`
	Received  uint64  `json:"received"`
	Sent      uint64  `json:"sent"`
}

func details(ctx context.Context, env *operation.Env, id string) (d Details, err error) {
	e, c, err := find(ctx, env, id)
	if err != nil {
		return d, err
	}
	d.Container = c
	if d.Changed, err = e.changes(ctx, id); err != nil {
		d.Changed = -1
		d.Notes = append(d.Notes, "changed files: "+err.Error())
	}
	if c.Status != "running" {
		return d, nil
	}
	var top struct {
		Titles    []string
		Processes [][]string
	}
	if err := e.get(ctx, "/containers/"+id+"/top", nil, &top); err != nil {
		d.Notes = append(d.Notes, "programs: "+err.Error())
	}
	d.Titles, d.Processes = top.Titles, top.Processes
	if u, err := e.usage(ctx, id); err != nil {
		d.Notes = append(d.Notes, "usage: "+err.Error())
	} else {
		d.Usage = &u
	}
	return d, nil
}

// find connects and reads one container with its surroundings.
func find(ctx context.Context, env *operation.Env, id string) (*engine, Container, error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, Container{}, err
	}
	i, err := e.info(ctx)
	if err != nil {
		return nil, Container{}, err
	}
	vols, err := e.volumes(ctx)
	if err != nil {
		return nil, Container{}, err
	}
	c, err := e.inspect(ctx, id, vols, lookPlaces(env, i.Root))
	if notFound(err) {
		err = errors.New("this container does not exist any more")
	}
	return e, c, err
}

// changes counts files that differ from the image. They are lost with the
// container.
func (e *engine) changes(ctx context.Context, id string) (int, error) {
	var l []struct{ Path string }
	err := e.get(ctx, "/containers/"+id+"/changes", nil, &l)
	return len(l), err
}

func (e *engine) usage(ctx context.Context, id string) (u Usage, err error) {
	type cpu struct {
		CPU struct {
			Total uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		System uint64 `json:"system_cpu_usage"`
		Online int    `json:"online_cpus"`
	}
	var s struct {
		Now    cpu `json:"cpu_stats"`
		Before cpu `json:"precpu_stats"`
		Memory struct {
			Usage, Limit uint64
			Stats        map[string]uint64
		} `json:"memory_stats"`
		Pids     struct{ Current int } `json:"pids_stats"`
		Networks map[string]struct {
			Received uint64 `json:"rx_bytes"`
			Sent     uint64 `json:"tx_bytes"`
		}
	}
	if err := e.get(ctx, "/containers/"+id+"/stats", url.Values{"stream": {"false"}}, &s); err != nil {
		return u, err
	}
	u = Usage{Memory: s.Memory.Usage, Limit: s.Memory.Limit, Processes: s.Pids.Current}
	if c := s.Memory.Stats["inactive_file"]; c < u.Memory {
		u.Memory -= c // a cache that the kernel gives back at any time
	}
	if s.Now.System > s.Before.System && s.Now.CPU.Total >= s.Before.CPU.Total {
		u.CPU = float64(s.Now.CPU.Total-s.Before.CPU.Total) / float64(s.Now.System-s.Before.System) * float64(max(1, s.Now.Online)) * 100
	}
	for _, n := range s.Networks {
		u.Received, u.Sent = u.Received+n.Received, u.Sent+n.Sent
	}
	return u, nil
}

// ValueParams asks for the value of one variable.
type ValueParams struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (p ValueParams) check() error { return IDParams{p.ID}.check() }

// value is the only way to the value of a variable.
func value(ctx context.Context, env *operation.Env, p ValueParams) (string, error) {
	e, err := connect(ctx, env)
	if err != nil {
		return "", err
	}
	var r inspected
	if err := e.get(ctx, "/containers/"+p.ID+"/json", nil, &r); err != nil {
		return "", err
	}
	for _, kv := range slices.Backward(r.Config.Env) {
		if n, v, _ := strings.Cut(kv, "="); n == p.Name {
			return v, nil
		}
	}
	return "", errors.New("there is no such variable")
}

// Suggestion is a range for a new network.
type Suggestion struct {
	Subnet string  `json:"subnet"`
	Used   []Range `json:"used"`
}

func suggest(ctx context.Context, env *operation.Env) (s Suggestion, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return s, err
	}
	nets, err := e.networks(ctx)
	if err != nil {
		return s, err
	}
	if s.Used, err = ranges(ctx, env, nets); err != nil {
		return s, err
	}
	p, err := freeSubnet(s.Used, pools(env))
	s.Subnet = p.String()
	return s, err
}

// pools are those of the settings, or the usual ones.
func pools(env *operation.Env) []Pool {
	if s, err := readSettings(env.FS); err == nil && len(s.Pools) > 0 {
		return s.Pools
	}
	return defaultPools()
}

// ValidDNS checks the address of a DNS server.
func ValidDNS(s string) error { return validation.IP(s) }

// Reach says in words who can open a port, and whether that is everybody.
func (p Port) Reach(major int) (string, bool) {
	switch {
	case p.Address == "":
		return "everybody who can reach this computer, also past UFW and firewalld", true
	case p.Address == "::1" || strings.HasPrefix(p.Address, "127."):
		if major > 0 && major < 28 {
			// Seen with 26.1 on Debian 13; 28 closed it.
			return "this computer. Docker before version 28 also lets in computers of the same local network that send data straight to the container", false
		}
		return "only this computer", false
	}
	return "everybody who can reach the address " + p.Address + ", also past UFW and firewalld", true
}

func (p Port) String() string {
	at := p.Address
	if at == "" {
		at = "all addresses"
	}
	return fmt.Sprintf("%s port %d -> %d/%s", at, p.Host, p.Container, p.Proto)
}

// Major is the first part of the version of the engine.
func (e *Engine) Major() int {
	if e == nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.SplitN(e.Version, ".", 2)[0])
	return n
}

// LogParams selects messages of containers.
type LogParams struct {
	IDs   []string `json:"ids"`
	Lines int      `json:"lines,omitempty"` // the last ones of each container
	// Since is in minutes. 0 means from the beginning.
	Since  int    `json:"since,omitempty"`
	Text   string `json:"text,omitempty"`
	Errors bool   `json:"errors,omitempty"` // only what went to the error output
}

// MaxLogLines limits how much is read at once.
const MaxLogLines = 5000

func (p LogParams) check() error {
	if len(p.IDs) == 0 || len(p.IDs) > 50 {
		return errors.New("choose from 1 to 50 containers")
	}
	for _, id := range p.IDs {
		if err := (IDParams{id}).check(); err != nil {
			return err
		}
	}
	if p.Lines < 0 || p.Lines > MaxLogLines || p.Since < 0 || p.Since > 10*365*24*60 || len(p.Text) > 200 {
		return errors.New("the filter is out of range")
	}
	return nil
}

func encodeQuery(p LogParams, now time.Time, follow bool) url.Values {
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "timestamps": {"1"}, "tail": {strconv.Itoa(p.Lines)}}
	if p.Errors {
		q.Set("stdout", "0")
	}
	if p.Text != "" || p.Lines == 0 {
		q.Set("tail", strconv.Itoa(MaxLogLines)) // the filter comes afterwards
	}
	if p.Since > 0 {
		q.Set("since", strconv.FormatInt(now.Add(-time.Duration(p.Since)*time.Minute).Unix(), 10))
	}
	if follow {
		q.Set("follow", "1")
	}
	return q
}

// stateOf is a fingerprint of what matters for a change of a container. Times
// and health move by themselves and are left out.
func stateOf(c Container) string {
	b, _ := json.Marshal([]any{c.ID, c.Name, c.Running(), c.Status == "paused", c.Restart, c.Memory, c.Swap, c.CPUs, c.AutoRemove, c.Mounts, len(c.Networks), c.Project})
	return string(b)
}

package docker

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/operation"
)

// Create is the action that makes a volume or network. Remove deletes one.
const Create = "create"

// VolumeParams names a volume.
type VolumeParams struct {
	Action string `json:"action"` // Create or Remove
	Name   string `json:"name"`
}

func newVolume(p VolumeParams) operation.Operation {
	if p.Action == Remove {
		return &dropVolume{p: p}
	}
	return &makeVolume{p: p}
}

type makeVolume struct {
	p   VolumeParams
	run string
}

func (*makeVolume) ID() string             { return VolumeID }
func (*makeVolume) Level() operation.Level { return operation.Reversible }

// volume finds a volume by its name.
func (e *engine) volume(ctx context.Context, name string) (v Volume, ok bool, err error) {
	l, err := e.volumes(ctx)
	i := slices.IndexFunc(l, func(x Volume) bool { return x.Name == name })
	if i < 0 {
		return v, false, err
	}
	return l[i], true, err
}

func (m *makeVolume) Validate(ctx context.Context, env *operation.Env) error {
	if m.p.Action != Create {
		return fmt.Errorf("unknown action %q", m.p.Action)
	}
	if err := ValidName(m.p.Name); err != nil {
		return err
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if _, ok, err := e.volume(ctx, m.p.Name); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("there is a volume %s already", m.p.Name)
	}
	return nil
}

func (m *makeVolume) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Create the volume " + m.p.Name, Undo: "the new volume is removed",
		Changes: []operation.Change{{Subject: "volume " + m.p.Name, Action: "create", Detail: "empty, in the directory of Docker"}}}, nil
}

func (m *makeVolume) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	m.run = random()
	return e.call(ctx, "POST", "/volumes/create", nil, map[string]any{"Name": m.p.Name, "Labels": map[string]string{labelRun: m.run}}, nil)
}

func (m *makeVolume) Verify(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	v, ok, err := e.volume(ctx, m.p.Name)
	if err == nil && !ok {
		err = errors.New("the volume is not there")
	} else if err == nil && v.run != m.run {
		err = errors.New("somebody else created a volume with this name in the same moment")
	}
	return err
}

func (m *makeVolume) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if v, ok, err := e.volume(ctx, m.p.Name); err != nil || !ok || m.run == "" || v.run != m.run {
		return err
	}
	return e.call(ctx, "DELETE", "/volumes/"+m.p.Name, nil, nil, nil)
}

// VerifyUndo implements operation.UndoVerifier.
func (m *makeVolume) VerifyUndo(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if v, ok, err := e.volume(ctx, m.p.Name); err != nil || ok && m.run != "" && v.run == m.run {
		return errors.Join(err, errors.New("the new volume is still there"))
	}
	return nil
}

type dropVolume struct {
	p VolumeParams
	v Volume
}

func (*dropVolume) ID() string             { return VolumeID }
func (*dropVolume) Level() operation.Level { return operation.Destructive }

func (d *dropVolume) Validate(ctx context.Context, env *operation.Env) (err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	var ok bool
	if d.v, ok, err = e.volume(ctx, d.p.Name); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("there is no volume %s", d.p.Name)
	}
	cs, err := e.containers(ctx, env, nil, "")
	if err != nil {
		return err
	}
	var users []string
	for _, c := range cs {
		if slices.ContainsFunc(c.Mounts, func(m Mount) bool { return m.Type == "volume" && m.Name == d.p.Name }) {
			users = append(users, c.Name)
		}
	}
	if len(users) > 0 {
		return fmt.Errorf("these containers use the volume, even if they do not run: %s. Remove them first", strings.Join(users, ", "))
	}
	return nil
}

func (d *dropVolume) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	v := d.v
	p := operation.Plan{Summary: "Delete the volume " + v.Name, Phrase: v.Name, NoUndo: "all data in the volume is deleted. DAST has no copy of it",
		Changes: []operation.Change{{Subject: "volume " + v.Name, Action: "delete", Detail: "created " + v.Created}},
		State:   operation.Fingerprint(v.Name, v.Created, v.Driver, encode(v.Options))}
	if v.Anonymous {
		p.Phrase = short(v.Name)
	}
	switch {
	case v.Device() != "":
		p.NoUndo = "the volume is only a reference to " + v.Device() + ". The reference is deleted, the files there stay"
	case v.Driver != "local":
		p.NoUndo = "the volume belongs to the driver " + v.Driver + ", which decides what happens to the data"
	}
	if v.Project != "" {
		p.Warnings = []string{"it belongs to the Compose project " + v.Project + ", which starts with an empty one next time"}
	}
	return p, nil
}

func (d *dropVolume) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if path.Base(d.p.Name) != d.p.Name {
		return errors.New("the name of the volume cannot be used")
	}
	return e.call(ctx, "DELETE", "/volumes/"+d.p.Name, nil, nil, nil)
}

func (d *dropVolume) Verify(ctx context.Context, env *operation.Env) error {
	_, missing, err := d.Report(ctx, env)
	if err == nil && len(missing) > 0 {
		err = errors.New(missing[0])
	}
	return err
}

func (*dropVolume) Rollback(context.Context, *operation.Env, string) error { return nil }

// Report implements operation.Reporter.
func (d *dropVolume) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	if _, ok, err := e.volume(ctx, d.p.Name); err != nil {
		return nil, nil, err
	} else if ok {
		return nil, []string{"the volume is still there"}, nil
	}
	return []string{"the volume is deleted"}, nil, nil
}

// --- networks

// NetworkParams describes a network. To remove one, only ID counts.
type NetworkParams struct {
	Action string `json:"action"` // Create or Remove
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	Subnet string `json:"subnet,omitempty"`
	// Internal networks have no connection to the outside.
	Internal bool `json:"internal,omitempty"`
}

func newNetwork(p NetworkParams) operation.Operation {
	if p.Action == Remove {
		return &dropNetwork{p: p}
	}
	return &makeNetwork{p: p}
}

type makeNetwork struct {
	p  NetworkParams
	id string
}

func (*makeNetwork) ID() string             { return NetworkID }
func (*makeNetwork) Level() operation.Level { return operation.Reversible }

func (m *makeNetwork) Validate(ctx context.Context, env *operation.Env) error {
	if m.p.Action != Create {
		return fmt.Errorf("unknown action %q", m.p.Action)
	}
	if err := ValidName(m.p.Name); err != nil {
		return err
	}
	s, err := parseSubnet(m.p.Subnet)
	if err != nil {
		return err
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	nets, err := e.networks(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(nets, func(n Network) bool { return n.Name == m.p.Name }) || m.p.Name == "default" || m.p.Name == "container" {
		return fmt.Errorf("the name %s is taken", m.p.Name)
	}
	used, err := ranges(ctx, env, nets)
	if err != nil {
		return err
	}
	if u, hit := conflict(s, used); hit {
		return fmt.Errorf("%s cannot be used: %s belongs to %s", s, u.Prefix, u.What)
	}
	return nil
}

func (m *makeNetwork) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	out := "its containers reach the outside"
	if m.p.Internal {
		out = "its containers reach only each other"
	}
	return operation.Plan{Summary: "Create the network " + m.p.Name, Undo: "the new network is removed",
		Changes: []operation.Change{{Subject: "network " + m.p.Name, Action: "create", Detail: m.p.Subnet + ", " + out}}}, nil
}

func (m *makeNetwork) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	var r struct{ Id string }
	err = e.call(ctx, "POST", "/networks/create", nil, map[string]any{"Name": m.p.Name, "Driver": "bridge", "Internal": m.p.Internal, "CheckDuplicate": true,
		"IPAM": map[string]any{"Driver": "default", "Config": []map[string]string{{"Subnet": m.p.Subnet}}}}, &r)
	m.id = r.Id
	return err
}

func (e *engine) network(ctx context.Context, id string) (n Network, ok bool, err error) {
	l, err := e.networks(ctx)
	i := slices.IndexFunc(l, func(x Network) bool { return x.ID == id })
	if i < 0 || id == "" {
		return n, false, err
	}
	return l[i], true, err
}

func (m *makeNetwork) Verify(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	n, ok, err := e.network(ctx, m.id)
	if err == nil && (!ok || n.Internal != m.p.Internal || !slices.Contains(n.Subnets, m.p.Subnet)) {
		err = errors.New("the network is not as wanted")
	}
	return err
}

func (m *makeNetwork) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	if m.id == "" {
		return nil
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if err := e.call(ctx, "DELETE", "/networks/"+m.id, nil, nil, nil); !notFound(err) {
		return err
	}
	return nil
}

// VerifyUndo implements operation.UndoVerifier.
func (m *makeNetwork) VerifyUndo(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if _, ok, err := e.network(ctx, m.id); err != nil || ok {
		return errors.Join(err, errors.New("the new network is still there"))
	}
	return nil
}

type dropNetwork struct {
	p NetworkParams
	n Network
}

func (*dropNetwork) ID() string             { return NetworkID }
func (*dropNetwork) Level() operation.Level { return operation.Reversible }

// attached lists containers of a network, also those that do not run. Docker
// itself forgets them and removes the network, and they never start again.
func attached(cs []Container, id, name string) (out []string) {
	for _, c := range cs {
		if slices.ContainsFunc(c.Networks, func(a Attachment) bool { return a.ID == id || a.Network == name }) {
			out = append(out, c.Name)
		}
	}
	return
}

func (d *dropNetwork) Validate(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	n, ok, err := e.network(ctx, d.p.ID)
	switch {
	case err != nil:
		return err
	case !ok:
		return errors.New("there is no such network")
	case n.Builtin():
		return fmt.Errorf("the network %s belongs to Docker itself", n.Name)
	}
	d.n = n
	cs, err := e.containers(ctx, env, nil, "")
	if err != nil {
		return err
	}
	if l := attached(cs, n.ID, n.Name); len(l) > 0 {
		return fmt.Errorf("these containers use the network, even if they do not run: %s. Disconnect or remove them first", strings.Join(l, ", "))
	}
	return nil
}

func (d *dropNetwork) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Remove the network " + d.n.Name, State: operation.Fingerprint(encode(d.n)),
		NoUndo:  "a network made again is a new one, but no data is lost",
		Changes: []operation.Change{{Subject: "network " + d.n.Name, Action: "remove", Detail: strings.Join(d.n.Subnets, ", ") + ", used by no container"}}}
	if d.n.Project != "" {
		p.Warnings = []string{"it belongs to the Compose project " + d.n.Project + ", which makes it again at its next start"}
	}
	return p, nil
}

func (d *dropNetwork) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	return e.call(ctx, "DELETE", "/networks/"+d.n.ID, nil, nil, nil)
}

func (d *dropNetwork) Verify(ctx context.Context, env *operation.Env) error {
	_, missing, err := d.Report(ctx, env)
	if err == nil && len(missing) > 0 {
		err = errors.New(missing[0])
	}
	return err
}

func (*dropNetwork) Rollback(context.Context, *operation.Env, string) error { return nil }

// Report implements operation.Reporter.
func (d *dropNetwork) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	if _, ok, err := e.network(ctx, d.n.ID); err != nil {
		return nil, nil, err
	} else if ok {
		return nil, []string{"the network is still there"}, nil
	}
	return []string{"the network is removed"}, nil, nil
}

// --- connections

// ConnectParams connects a container with a network, or separates them.
type ConnectParams struct {
	Container  string `json:"container"`
	Network    string `json:"network"`
	Disconnect bool   `json:"disconnect,omitempty"`
}

type attach struct {
	p   ConnectParams
	c   Container
	n   Network
	was *Attachment
}

func (*attach) ID() string             { return ConnectID }
func (*attach) Level() operation.Level { return operation.Reversible }

func (a *attach) Validate(ctx context.Context, env *operation.Env) error {
	if err := (IDParams{a.p.Container}).check(); err != nil {
		return err
	}
	e, c, err := find(ctx, env, a.p.Container)
	if err != nil {
		return err
	}
	n, ok, err := e.network(ctx, a.p.Network)
	switch {
	case err != nil:
		return err
	case !ok:
		return errors.New("there is no such network")
	case n.Name == "host" || n.Name == "none":
		return errors.New("containers can get this network only when they are created")
	case c.HostNet:
		return errors.New("the container uses the network of this computer directly, so it cannot have others")
	}
	a.c, a.n, a.was = c, n, nil
	for _, x := range c.Networks {
		if x.ID == n.ID || x.ID == "" && x.Network == n.Name {
			a.was = &x
		}
	}
	return nil
}

func (a *attach) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{State: operation.Fingerprint(stateOf(a.c), a.n.ID, encode(a.was))}
	if !a.p.Disconnect {
		p.Summary = fmt.Sprintf("Connect %s with the network %s", a.c.Name, a.n.Name)
		p.Nothing, p.Undo = a.was != nil, "the connection is removed again"
		p.Changes = []operation.Change{{Subject: "container " + a.c.Name, Action: "connect", Detail: "with " + a.n.Name + " (" + strings.Join(a.n.Subnets, ", ") + ")"}}
		p.Warnings = []string{"containers of one network reach each other on all ports"}
		return p, nil
	}
	p.Summary = fmt.Sprintf("Disconnect %s from the network %s", a.c.Name, a.n.Name)
	p.Nothing, p.Undo = a.was == nil, "the connection returns, with the same names and fixed address"
	p.Changes = []operation.Change{{Subject: "container " + a.c.Name, Action: "disconnect", Detail: "from " + a.n.Name}}
	if len(a.c.Networks) == 1 {
		p.Warnings = append(p.Warnings, "it is its only network. The container then reaches nothing and cannot be reached")
		if len(a.c.Ports) > 0 {
			p.Warnings = append(p.Warnings, "its ports close")
		}
	} else if len(a.c.Ports) > 0 {
		p.Warnings = append(p.Warnings, "its open ports may lead through this network and close for a moment")
	}
	return p, nil
}

func (a *attach) set(ctx context.Context, env *operation.Env, on bool) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if now, err := a.is(ctx, e); err != nil || now == on {
		return err
	}
	if !on {
		return e.call(ctx, "POST", "/networks/"+a.n.ID+"/disconnect", nil, map[string]any{"Container": a.c.ID}, nil)
	}
	b := map[string]any{"Container": a.c.ID}
	if a.was != nil {
		conf := map[string]any{"Aliases": a.was.Aliases}
		if a.was.Fixed != "" {
			conf["IPAMConfig"] = map[string]string{"IPv4Address": a.was.Fixed}
		}
		b["EndpointConfig"] = conf
	}
	return e.call(ctx, "POST", "/networks/"+a.n.ID+"/connect", nil, b, nil)
}

func (a *attach) is(ctx context.Context, e *engine) (bool, error) {
	r, err := e.current(ctx, a.c.ID)
	_, ok := r.NetworkSettings.Networks[a.n.Name]
	return ok, err
}

func (a *attach) check(ctx context.Context, env *operation.Env, on bool) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	now, err := a.is(ctx, e)
	if err == nil && now != on {
		err = fmt.Errorf("the connection with %s is not as wanted", a.n.Name)
	}
	return err
}

func (a *attach) Apply(ctx context.Context, env *operation.Env) error {
	return a.set(ctx, env, !a.p.Disconnect)
}
func (a *attach) Verify(ctx context.Context, env *operation.Env) error {
	return a.check(ctx, env, !a.p.Disconnect)
}
func (a *attach) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	return a.set(ctx, env, a.p.Disconnect)
}

// VerifyUndo implements operation.UndoVerifier.
func (a *attach) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return a.check(ctx, env, a.p.Disconnect)
}

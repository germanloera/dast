package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Part is an installed package that belongs to Docker.
type Part struct {
	Role    string `json:"role"` // engine, program, compose or buildx
	Package string `json:"package"`
	Version string `json:"version"`
}

// Service is the state of the daemon.
type Service struct {
	Active  string `json:"active"`
	Startup string `json:"startup"`
	// Socket tells whether a connection would start the daemon.
	Socket bool `json:"socket,omitempty"`
}

// Running reports whether the daemon is active.
func (s Service) Running() bool { return s.Active == "active" }

// Engine is what the daemon says about itself.
type Engine struct {
	Version     string   `json:"version"`
	API         string   `json:"api"`
	Storage     string   `json:"storage"`
	Root        string   `json:"root"`
	LiveRestore bool     `json:"live_restore,omitempty"`
	Debug       bool     `json:"debug,omitempty"`
	LogDriver   string   `json:"log_driver"`
	Memory      uint64   `json:"memory"`
	CPUs        int      `json:"cpus"`
	Swarm       bool     `json:"swarm,omitempty"`
	Security    []string `json:"security,omitempty"`
	Insecure    []string `json:"insecure,omitempty"` // registries without TLS
	Warnings    []string `json:"warnings,omitempty"`
}

// Port is a port of a container that can be reached from outside of it.
type Port struct {
	Proto     string `json:"proto"`
	Container int    `json:"container"`
	// Address is the address of this computer, "" for all.
	Address string `json:"address,omitempty"`
	Host    int    `json:"host,omitempty"`
}

// Mount is a place in a container whose files are kept outside of it.
type Mount struct {
	Type     string `json:"type"` // volume, bind or tmpfs
	Name     string `json:"name,omitempty"`
	Source   string `json:"source,omitempty"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
	// Anonymous volumes have no name of their own.
	Anonymous bool `json:"anonymous,omitempty"`
	// Device is the directory that a volume stands for, if it is only an
	// alias for one.
	Device string `json:"device,omitempty"`
}

// Attachment is the connection of a container to a network.
type Attachment struct {
	Network string   `json:"network"`
	ID      string   `json:"id"`
	Address string   `json:"address,omitempty"`
	Fixed   string   `json:"fixed,omitempty"` // address that was asked for
	Aliases []string `json:"aliases,omitempty"`
}

// Probe is a result of a health check.
type Probe struct {
	Time   string `json:"time"`
	Code   int    `json:"code"`
	Output string `json:"output,omitempty"`
}

// Container is one container. Values of variables are never in here.
type Container struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Image    string       `json:"image"`
	ImageID  string       `json:"image_id"`
	Status   string       `json:"status"` // running, paused, restarting, exited, created, dead
	Created  string       `json:"created"`
	Started  string       `json:"started,omitempty"`
	Finished string       `json:"finished,omitempty"`
	ExitCode int          `json:"exit_code,omitempty"`
	Error    string       `json:"error,omitempty"`
	OOM      bool         `json:"oom,omitempty"` // ended for lack of memory
	Restarts int          `json:"restarts,omitempty"`
	PID      int          `json:"pid,omitempty"`
	Health   string       `json:"health,omitempty"`
	Probes   []Probe      `json:"probes,omitempty"`
	Ports    []Port       `json:"ports,omitempty"`
	Mounts   []Mount      `json:"mounts,omitempty"`
	Env      []string     `json:"env,omitempty"` // names only
	Networks []Attachment `json:"networks,omitempty"`
	// HostNet is set if the container uses the network of this computer.
	HostNet     bool              `json:"host_net,omitempty"`
	Restart     string            `json:"restart"`
	Retries     int               `json:"retries,omitempty"`
	Memory      int64             `json:"memory,omitempty"`
	Swap        int64             `json:"swap,omitempty"`
	CPUs        int64             `json:"cpus,omitempty"` // billionths
	AutoRemove  bool              `json:"auto_remove,omitempty"`
	ReadOnly    bool              `json:"read_only,omitempty"`
	TTY         bool              `json:"tty,omitempty"`
	User        string            `json:"user,omitempty"`
	Command     string            `json:"command,omitempty"`
	LogDriver   string            `json:"log_driver,omitempty"`
	LogOptions  map[string]string `json:"log_options,omitempty"`
	StopSeconds int               `json:"stop_seconds,omitempty"`
	Project     string            `json:"project,omitempty"`
	Service     string            `json:"service,omitempty"`
	Points      []Point           `json:"points,omitempty"`
	files       string            // of its Compose project
	dir         string
	run         string // mark of the run of DAST that made it
}

// Running tells whether programs of the container exist, even if paused.
func (c Container) Running() bool {
	return c.Status == "running" || c.Status == "paused" || c.Status == "restarting"
}

// Returns tells whether Docker starts the container again by itself.
func (c Container) Returns() bool { return c.Restart != "" && c.Restart != "no" }

// Anonymous lists the volumes without a name.
func (c Container) Anonymous() (out []Mount) {
	for _, m := range c.Mounts {
		if m.Anonymous {
			out = append(out, m)
		}
	}
	return
}

// Image is a stored image.
type Image struct {
	ID      string   `json:"id"`
	Names   []string `json:"names,omitempty"`
	Digests []string `json:"digests,omitempty"`
	Created int64    `json:"created"`
	Size    int64    `json:"size"`
	UsedBy  []string `json:"used_by,omitempty"`
}

// Title is the first name, or the beginning of the ID.
func (i Image) Title() string {
	if len(i.Names) > 0 {
		return i.Names[0]
	}
	return "without a name (" + short(i.ID) + ")"
}

// Volume is a stored volume.
type Volume struct {
	Name      string            `json:"name"`
	Driver    string            `json:"driver"`
	Created   string            `json:"created"`
	Options   map[string]string `json:"options,omitempty"`
	Project   string            `json:"project,omitempty"`
	Anonymous bool              `json:"anonymous,omitempty"`
	// Size is -1 if it was not measured.
	Size   int64    `json:"size"`
	UsedBy []string `json:"used_by,omitempty"`
	run    string
	place  string
}

// Network is a network of Docker.
type Network struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Driver   string   `json:"driver"`
	Internal bool     `json:"internal,omitempty"`
	Subnets  []string `json:"subnets,omitempty"`
	Gateway  string   `json:"gateway,omitempty"`
	Project  string   `json:"project,omitempty"`
	// Link is the bridge in the kernel.
	Link   string   `json:"link,omitempty"`
	UsedBy []string `json:"used_by,omitempty"`
}

// Builtin networks come with Docker and cannot be removed.
func (n Network) Builtin() bool { return slices.Contains([]string{"bridge", "host", "none"}, n.Name) }

// Project is a Compose project that has containers.
type Project struct {
	Name       string   `json:"name"`
	Files      []string `json:"files,omitempty"`
	Dir        string   `json:"dir,omitempty"`
	Containers []string `json:"containers"`
	Running    int      `json:"running"`
}

// View is everything about Docker on this computer.
type View struct {
	Parts []Part `json:"parts,omitempty"`
	// Origin tells where the packages come from.
	Origin  string   `json:"origin,omitempty"`
	Known   bool     `json:"known"` // there is a service
	Service Service  `json:"service"`
	Podman  bool     `json:"podman,omitempty"`
	Snap    bool     `json:"snap,omitempty"`
	Alone   []string `json:"alone,omitempty"` // people with a Docker of their own
	// Trouble says why a running daemon could not be asked.
	Trouble    string      `json:"trouble,omitempty"`
	Engine     *Engine     `json:"engine,omitempty"`
	Containers []Container `json:"containers,omitempty"`
	Images     []Image     `json:"images,omitempty"`
	Volumes    []Volume    `json:"volumes,omitempty"`
	Networks   []Network   `json:"networks,omitempty"`
	Projects   []Project   `json:"projects,omitempty"`
	Members    []string    `json:"members,omitempty"` // of the group docker
	// TCP lists addresses where the daemon listens besides the socket.
	TCP        []Listener `json:"tcp,omitempty"`
	SocketMode string     `json:"socket_mode,omitempty"`
	Settings   Settings   `json:"settings"`
	Damaged    string     `json:"damaged,omitempty"` // why the settings cannot be read
	Notes      []string   `json:"notes,omitempty"`
}

// Has tells whether a part is installed.
func (v View) Has(role string) bool {
	return slices.ContainsFunc(v.Parts, func(p Part) bool { return p.Role == role })
}

// Listener is an address of the daemon on the network.
type Listener struct {
	Address string `json:"address"`
	TLS     bool   `json:"tls"` // clients must prove who they are
}

// Find returns the container with an ID.
func (v View) Find(id string) (Container, bool) {
	for _, c := range v.Containers {
		if c.ID == id {
			return c, true
		}
	}
	return Container{}, false
}

func short(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	return id[:min(12, len(id))]
}

var roles = map[string]string{
	"docker.io": "engine", "docker-ce": "engine", "docker-cli": "program", "docker-ce-cli": "program",
	"docker-compose": "compose", "docker-compose-v2": "compose", "docker-compose-plugin": "compose",
	"docker-buildx": "buildx", "docker-buildx-plugin": "buildx",
}

// look reads the state. sizes also measures volumes, which can take long.
func look(ctx context.Context, env *operation.Env, sizes bool) (View, error) {
	var v View
	have, err := packages.APT{Run: env.Run, FS: env.FS}.Installed(ctx)
	if err != nil {
		return v, err
	}
	for n, role := range roles {
		if p, ok := have[n]; ok && p.Ready() {
			v.Parts = append(v.Parts, Part{role, n, p.Version})
		}
	}
	slices.SortFunc(v.Parts, func(a, b Part) int { return strings.Compare(a.Package, b.Package) })
	switch {
	case have["docker-ce"].Ready():
		v.Origin = "Docker's own repository"
	case have["docker.io"].Ready():
		v.Origin = "the distribution"
	}
	v.Podman = podman(env.FS) || have["podman-docker"].Ready() && !v.Has("engine")
	v.Snap = env.FS.Exists("/snap/docker/current")
	for _, p := range env.FS.Glob("/run/user/*/docker.sock") {
		v.Alone = append(v.Alone, userName(env, path.Base(path.Dir(p))))
	}
	v.Members = members(env)
	if v.Settings, err = readSettings(env.FS); err != nil {
		v.Damaged = err.Error()
	}
	svc, sock, err := units(ctx, env)
	if err != nil {
		return v, err
	}
	v.Known = svc.Known()
	v.Service = Service{svc.Active, svc.Startup, sock.Running()}
	if st, err := env.FS.Stat(socketPath); err == nil && !v.Podman {
		m, _ := env.FS.MetaOf(socketPath)
		group := strconv.Itoa(m.GID)
		for _, l := range strings.Split(env.FS.ReadString("/etc/group"), "\n") {
			if f := strings.Split(l, ":"); len(f) == 4 && f[2] == group {
				group = f[0]
			}
		}
		v.SocketMode = fmt.Sprintf("%04o %s", st.Mode().Perm(), group)
	}
	v.TCP = listeners(env, v.Settings)
	if v.Podman || !v.Known || !svc.Running() {
		return v, nil
	}
	e, err := connect(ctx, env)
	if errors.Is(err, errPodman) {
		v.Podman = true
		return v, nil
	}
	if err != nil {
		v.Trouble = err.Error()
		return v, nil
	}
	if err := e.read(ctx, env, &v, sizes); err != nil {
		return v, err
	}
	return v, nil
}

func userName(env *operation.Env, uid string) string {
	for _, l := range strings.Split(env.FS.ReadString("/etc/passwd"), "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && f[2] == uid {
			return f[0]
		}
	}
	return "user " + uid
}

// members lists who is in the group docker, also as the main group.
func members(env *operation.Env) (out []string) {
	gid := ""
	for _, l := range strings.Split(env.FS.ReadString("/etc/group"), "\n") {
		if f := strings.Split(l, ":"); len(f) == 4 && f[0] == "docker" {
			gid = f[2]
			out = slices.DeleteFunc(strings.Split(f[3], ","), func(s string) bool { return s == "" })
		}
	}
	for _, l := range strings.Split(env.FS.ReadString("/etc/passwd"), "\n") {
		if f := strings.Split(l, ":"); gid != "" && len(f) > 3 && f[3] == gid && !slices.Contains(out, f[0]) {
			out = append(out, f[0])
		}
	}
	return
}

// listeners finds addresses on the network in the settings and in the command
// line of the running daemon.
func listeners(env *operation.Env, s Settings) (out []Listener) {
	hosts, tls := s.hosts, s.tls
	if pid := env.FS.ReadString("/run/docker.pid"); pid != "" {
		args := strings.Split(strings.TrimRight(env.FS.ReadString("/proc/"+strings.TrimSpace(pid)+"/cmdline"), "\x00"), "\x00")
		for i, a := range args {
			switch {
			case (a == "-H" || a == "--host") && i+1 < len(args):
				hosts = append(hosts, args[i+1])
			case strings.HasPrefix(a, "--host="), strings.HasPrefix(a, "-H="):
				_, h, _ := strings.Cut(a, "=")
				hosts = append(hosts, h)
			case strings.HasPrefix(a, "-H") && len(a) > 2:
				hosts = append(hosts, a[2:])
			case a == "--tlsverify" || a == "--tlsverify=true":
				tls = true
			}
		}
	}
	for _, h := range hosts {
		if h, ok := strings.CutPrefix(h, "tcp://"); ok && !slices.ContainsFunc(out, func(l Listener) bool { return l.Address == h }) {
			out = append(out, Listener{h, tls})
		}
	}
	return
}

func (e *engine) info(ctx context.Context) (Engine, error) {
	var i struct {
		Driver, DockerRootDir, LoggingDriver string
		LiveRestoreEnabled, Debug            bool
		MemTotal                             uint64
		NCPU                                 int
		Swarm                                struct{ LocalNodeState string }
		SecurityOptions, Warnings            []string
		RegistryConfig                       struct {
			InsecureRegistryCIDRs []string
			IndexConfigs          map[string]struct{ Secure bool }
		}
	}
	if err := e.get(ctx, "/info", nil, &i); err != nil {
		return Engine{}, err
	}
	out := Engine{Version: e.version, API: strings.TrimPrefix(e.api, "/v"), Storage: i.Driver, Root: i.DockerRootDir, LogDriver: i.LoggingDriver,
		LiveRestore: i.LiveRestoreEnabled, Debug: i.Debug, Memory: i.MemTotal, CPUs: i.NCPU, Swarm: i.Swarm.LocalNodeState != "" && i.Swarm.LocalNodeState != "inactive",
		Security: i.SecurityOptions, Warnings: i.Warnings}
	for n, c := range i.RegistryConfig.IndexConfigs {
		if !c.Secure {
			out.Insecure = append(out.Insecure, n)
		}
	}
	for _, c := range i.RegistryConfig.InsecureRegistryCIDRs {
		if c != "127.0.0.0/8" && c != "::1/128" { // always there
			out.Insecure = append(out.Insecure, c)
		}
	}
	sort.Strings(out.Insecure)
	return out, nil
}

// read fills in what the daemon knows.
func (e *engine) read(ctx context.Context, env *operation.Env, v *View, sizes bool) error {
	i, err := e.info(ctx)
	if err != nil {
		return err
	}
	v.Engine = &i
	if v.Volumes, err = e.volumes(ctx); err != nil {
		return err
	}
	if v.Containers, err = e.containers(ctx, env, v.Volumes, i.Root); err != nil {
		return err
	}
	if v.Images, err = e.images(ctx); err != nil {
		return err
	}
	if v.Networks, err = e.networks(ctx); err != nil {
		return err
	}
	if sizes {
		if err := e.measure(ctx, v.Volumes); err != nil {
			v.Notes = append(v.Notes, "the size of the volumes was not measured: "+err.Error())
		}
	}
	v.link()
	return nil
}

// link notes who uses what.
func (v *View) link() {
	projects := map[string]*Project{}
	for _, c := range v.Containers {
		for i := range v.Images {
			if v.Images[i].ID == c.ImageID {
				v.Images[i].UsedBy = append(v.Images[i].UsedBy, c.Name)
			}
		}
		for i := range v.Volumes {
			if slices.ContainsFunc(c.Mounts, func(m Mount) bool { return m.Type == "volume" && m.Name == v.Volumes[i].Name }) {
				v.Volumes[i].UsedBy = append(v.Volumes[i].UsedBy, c.Name)
			}
		}
		for i := range v.Networks {
			if slices.ContainsFunc(c.Networks, func(a Attachment) bool {
				return a.ID == v.Networks[i].ID || a.ID == "" && a.Network == v.Networks[i].Name
			}) {
				v.Networks[i].UsedBy = append(v.Networks[i].UsedBy, c.Name)
			}
		}
		if c.Project != "" {
			p := projects[c.Project]
			if p == nil {
				p = &Project{Name: c.Project, Dir: c.dir}
				projects[c.Project] = p
			}
			for _, f := range strings.Split(c.files, ",") {
				if path.IsAbs(f) && !slices.Contains(p.Files, f) {
					p.Files = append(p.Files, f)
				}
			}
			p.Containers = append(p.Containers, c.Name)
			if c.Running() {
				p.Running++
			}
		}
	}
	for _, n := range slices.Sorted(maps.Keys(projects)) {
		v.Projects = append(v.Projects, *projects[n])
	}
}

// Labels that Compose puts on what it makes, and the one of DAST.
const (
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
	labelFiles   = "com.docker.compose.project.config_files"
	labelDir     = "com.docker.compose.project.working_dir"
	labelRun     = "dast.run"
	labelAnon    = "com.docker.volume.anonymous"
)

var anonymousRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

type rawMount struct {
	Type, Name, Source, Destination, Driver string
	RW                                      bool
}

// inspected is the part of an answer about a container that DAST uses.
type inspected struct {
	ID, Name, Created, Image, Path string
	Args                           []string
	RestartCount                   int
	State                          struct {
		Status, Error, StartedAt, FinishedAt string
		ExitCode, Pid                        int
		OOMKilled                            bool
		Health                               *struct {
			Status string
			Log    []struct {
				Start    string
				ExitCode int
				Output   string
			}
		}
	}
	HostConfig struct {
		hostAccess
		NetworkMode   string
		PortBindings  map[string][]struct{ HostIp, HostPort string }
		RestartPolicy struct {
			Name              string
			MaximumRetryCount int
		}
		AutoRemove, ReadonlyRootfs   bool
		Memory, MemorySwap, NanoCpus int64
		CpuQuota, CpuPeriod          int64
		Tmpfs                        map[string]string
		LogConfig                    struct {
			Type   string
			Config map[string]string
		}
	}
	Mounts []rawMount
	Config struct {
		User, Image string
		Tty         bool
		Env         []string
		Labels      map[string]string
		StopTimeout *int
	}
	NetworkSettings struct {
		Ports    map[string][]struct{ HostIp, HostPort string }
		Networks map[string]struct {
			NetworkID, IPAddress string
			Aliases              []string
			IPAMConfig           *struct{ IPv4Address string }
		}
	}
}

func (e *engine) containers(ctx context.Context, env *operation.Env, vols []Volume, dataRoot string) ([]Container, error) {
	var list []struct{ ID string }
	if err := e.get(ctx, "/containers/json", url.Values{"all": {"1"}}, &list); err != nil {
		return nil, err
	}
	g := lookPlaces(env, dataRoot)
	out, errs := make([]Container, len(list)), make([]error, len(list))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i, c := range list {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i], errs[i] = e.inspect(ctx, c.ID, vols, g)
		})
	}
	wg.Wait()
	var all []Container
	for i := range out {
		if notFound(errs[i]) {
			continue // it ended and removed itself meanwhile
		} else if errs[i] != nil {
			return nil, errs[i]
		}
		all = append(all, out[i])
	}
	slices.SortFunc(all, func(a, b Container) int { return strings.Compare(a.Name, b.Name) })
	return all, nil
}

var idRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (e *engine) inspect(ctx context.Context, id string, vols []Volume, g places) (Container, error) {
	var r inspected
	if err := e.get(ctx, "/containers/"+id+"/json", nil, &r); err != nil {
		return Container{}, err
	}
	h := &r.HostConfig
	c := Container{ID: r.ID, Name: strings.TrimPrefix(r.Name, "/"), Image: r.Config.Image, ImageID: r.Image, Status: r.State.Status, Created: r.Created,
		Started: date(r.State.StartedAt), Finished: date(r.State.FinishedAt), ExitCode: r.State.ExitCode, Error: r.State.Error, OOM: r.State.OOMKilled,
		Restarts: r.RestartCount, PID: r.State.Pid, HostNet: h.NetworkMode == "host", Restart: h.RestartPolicy.Name, Retries: h.RestartPolicy.MaximumRetryCount,
		Memory: h.Memory, Swap: h.MemorySwap, CPUs: h.NanoCpus, AutoRemove: h.AutoRemove, ReadOnly: h.ReadonlyRootfs, TTY: r.Config.Tty, User: r.Config.User,
		Command: strings.Join(append([]string{r.Path}, r.Args...), " "), LogDriver: h.LogConfig.Type, LogOptions: h.LogConfig.Config,
		Project: r.Config.Labels[labelProject], Service: r.Config.Labels[labelService], files: r.Config.Labels[labelFiles], dir: r.Config.Labels[labelDir],
		run: r.Config.Labels[labelRun], StopSeconds: 10}
	if c.CPUs == 0 && h.CpuQuota > 0 && h.CpuPeriod > 0 {
		c.CPUs = h.CpuQuota * 1e9 / h.CpuPeriod
	}
	if r.Config.StopTimeout != nil {
		c.StopSeconds = *r.Config.StopTimeout
	}
	if r.State.Health != nil && r.State.Health.Status != "none" {
		c.Health = r.State.Health.Status
		for _, l := range r.State.Health.Log {
			c.Probes = append(c.Probes, Probe{date(l.Start), l.ExitCode, cut(Plain(l.Output), 300)})
		}
	}
	for _, kv := range r.Config.Env {
		n, _, _ := strings.Cut(kv, "=")
		c.Env = append(c.Env, n)
	}
	sort.Strings(c.Env)
	// The bindings are what was asked for. While it runs, what came of it
	// counts, with the numbers that Docker chose.
	ports := h.PortBindings
	if len(r.NetworkSettings.Ports) > 0 {
		ports = r.NetworkSettings.Ports
	}
	for p, l := range ports {
		num, proto, _ := strings.Cut(p, "/")
		n, _ := strconv.Atoi(num)
		for _, b := range l {
			hp, _ := strconv.Atoi(b.HostPort)
			a := b.HostIp
			if a == "0.0.0.0" || a == "::" {
				a = ""
			}
			if x := (Port{proto, n, a, hp}); !slices.Contains(c.Ports, x) {
				c.Ports = append(c.Ports, x)
			}
		}
	}
	slices.SortFunc(c.Ports, func(a, b Port) int {
		return strings.Compare(fmt.Sprintf("%05d%s%s%05d", a.Container, a.Proto, a.Address, a.Host), fmt.Sprintf("%05d%s%s%05d", b.Container, b.Proto, b.Address, b.Host))
	})
	for _, m := range r.Mounts {
		x := Mount{Type: m.Type, Name: m.Name, Source: m.Source, Target: m.Destination, ReadOnly: !m.RW}
		if m.Type == "volume" {
			x.Anonymous = anonymousRE.MatchString(m.Name)
			for _, v := range vols {
				if v.Name == m.Name {
					x.Device, x.Anonymous = v.Device(), v.Anonymous
				}
			}
		}
		c.Mounts = append(c.Mounts, x)
	}
	for t := range h.Tmpfs {
		c.Mounts = append(c.Mounts, Mount{Type: "tmpfs", Target: t})
	}
	slices.SortFunc(c.Mounts, func(a, b Mount) int { return strings.Compare(a.Target, b.Target) })
	for n, a := range r.NetworkSettings.Networks {
		if n == "host" || n == "none" {
			continue
		}
		x := Attachment{Network: n, ID: a.NetworkID, Address: a.IPAddress, Aliases: a.Aliases}
		if a.IPAMConfig != nil {
			x.Fixed = a.IPAMConfig.IPv4Address
		}
		c.Networks = append(c.Networks, x)
	}
	slices.SortFunc(c.Networks, func(a, b Attachment) int { return strings.Compare(a.Network, b.Network) })
	c.Points = append(h.points(h.NetworkMode), g.points(c.Mounts)...)
	return c, nil
}

// date shortens a time, and drops the one that stands for never.
func date(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 2000 {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func (e *engine) images(ctx context.Context) ([]Image, error) {
	var raw []struct {
		Id                    string
		RepoTags, RepoDigests []string
		Created, Size         int64
	}
	if err := e.get(ctx, "/images/json", nil, &raw); err != nil {
		return nil, err
	}
	var out []Image
	for _, r := range raw {
		i := Image{ID: r.Id, Digests: r.RepoDigests, Created: r.Created, Size: r.Size}
		for _, t := range r.RepoTags {
			// New versions list a digest as if it were a name.
			if t != "<none>:<none>" && !strings.Contains(t, "@") {
				i.Names = append(i.Names, t)
			}
		}
		sort.Strings(i.Names)
		out = append(out, i)
	}
	slices.SortFunc(out, func(a, b Image) int {
		if (len(a.Names) == 0) != (len(b.Names) == 0) {
			return len(b.Names) - len(a.Names)
		}
		return strings.Compare(a.Title(), b.Title())
	})
	return out, nil
}

type rawVolume struct {
	Name, Driver, CreatedAt, Mountpoint string
	Options, Labels                     map[string]string
}

func (r rawVolume) volume() Volume {
	_, anon := r.Labels[labelAnon]
	return Volume{Name: r.Name, Driver: r.Driver, Created: r.CreatedAt, Options: r.Options, Project: r.Labels[labelProject], Size: -1,
		Anonymous: anon || anonymousRE.MatchString(r.Name), run: r.Labels[labelRun], place: r.Mountpoint}
}

// Device is the directory or share that a volume stands for, or "".
func (v Volume) Device() string { return v.Options["device"] }

func (e *engine) volumes(ctx context.Context) ([]Volume, error) {
	var raw struct{ Volumes []rawVolume }
	if err := e.get(ctx, "/volumes", nil, &raw); err != nil {
		return nil, err
	}
	var out []Volume
	for _, r := range raw.Volumes {
		out = append(out, r.volume())
	}
	slices.SortFunc(out, func(a, b Volume) int {
		if a.Anonymous != b.Anonymous {
			if a.Anonymous {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// measure fills in the sizes. Docker reads every file of every volume.
func (e *engine) measure(ctx context.Context, vols []Volume) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var raw struct {
		Volumes []struct {
			Name      string
			UsageData *struct{ Size int64 }
		}
	}
	if err := e.get(ctx, "/system/df", url.Values{"type": {"volume"}}, &raw); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = errors.New("it would take too long")
		}
		return err
	}
	for _, r := range raw.Volumes {
		for i := range vols {
			if vols[i].Name == r.Name && r.UsageData != nil {
				vols[i].Size = r.UsageData.Size
			}
		}
	}
	return nil
}

func (e *engine) networks(ctx context.Context) ([]Network, error) {
	var raw []struct {
		Name, Id, Driver string
		Internal         bool
		IPAM             struct {
			Config []struct{ Subnet, Gateway string }
		}
		Options, Labels map[string]string
	}
	if err := e.get(ctx, "/networks", nil, &raw); err != nil {
		return nil, err
	}
	var out []Network
	for _, r := range raw {
		n := Network{ID: r.Id, Name: r.Name, Driver: r.Driver, Internal: r.Internal, Project: r.Labels[labelProject]}
		for _, c := range r.IPAM.Config {
			n.Subnets = append(n.Subnets, c.Subnet)
			if n.Gateway == "" {
				n.Gateway = c.Gateway
			}
		}
		if r.Driver == "bridge" {
			if n.Link = r.Options["com.docker.network.bridge.name"]; n.Link == "" {
				n.Link = "br-" + r.Id[:min(12, len(r.Id))]
			}
		}
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b Network) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

var escapes = regexp.MustCompile("\x1b(?:\\[[0-9;:<=>?]*[ -/]*[@-~]|[\\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\\\)?|[ -/]*[0-~])")

// Plain removes what controls a terminal from the output of a container.
func Plain(s string) string { return strings.TrimRight(escapes.ReplaceAllString(s, ""), "\r\n") }

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + " ..."
	}
	return s
}

// identity reads the inode of a file, to tell whether two paths are the same.
func identity(host string) (string, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(host, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
}

// encode turns plain data into text for a fingerprint.
func encode(v any) string {
	b, _ := json.Marshal(v) // plain data cannot fail
	return string(b)
}

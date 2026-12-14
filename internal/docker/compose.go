package docker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// FileParams names the files of a project.
type FileParams struct {
	Files []string `json:"files"`
}

// StackService is a service as its file describes it.
type StackService struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	// Has tells whether the image is on this computer.
	Has     bool     `json:"has"`
	Build   bool     `json:"build,omitempty"`
	Restart string   `json:"restart,omitempty"`
	User    string   `json:"user,omitempty"`
	Ports   []string `json:"ports,omitempty"`
	Places  []string `json:"places,omitempty"`
	Env     []string `json:"env,omitempty"` // names only
	Points  []Point  `json:"points,omitempty"`
}

// Stack is what Compose files describe.
type Stack struct {
	Project  string         `json:"project"`
	Files    []string       `json:"files"`
	Services []StackService `json:"services"`
	Networks []string       `json:"networks,omitempty"`
	Volumes  []string       `json:"volumes,omitempty"`
	Profiles []string       `json:"profiles,omitempty"`
	Notes    []string       `json:"notes,omitempty"`
	// Trouble is what Compose says if it does not accept the files. It may
	// quote them, so it is only shown and never logged.
	Trouble string `json:"trouble,omitempty"`

	raw     string   // everything, for the fingerprint
	secrets []string // values that must not be shown
	subnets map[string][]string
}

// Missing lists images that have to be downloaded first.
func (s Stack) Missing() (out []string) {
	for _, x := range s.Services {
		if !x.Has && !x.Build && !slices.Contains(out, x.Image) {
			out = append(out, x.Image)
		}
	}
	return
}

var projectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// composeCmd is a call of docker compose. Nothing it needs comes from the
// environment of the person, and files from the internet are not followed.
func composeCmd(timeout time.Duration, args ...string) execx.Cmd {
	return execx.Cmd{Name: "docker", Args: append([]string{"--host", "unix://" + socketPath, "compose", "--progress", "plain", "--ansi", "never"}, args...),
		Env: []string{"HOME=/root", "COMPOSE_EXPERIMENTAL_GIT_REMOTE=false", "COMPOSE_EXPERIMENTAL_OCI_REMOTE=false", "COMPOSE_MENU=false"}, Timeout: timeout}
}

func composeThere(ctx context.Context, env *operation.Env) error {
	if _, err := env.Run.Run(ctx, execx.Cmd{Name: "docker", Args: []string{"compose", "version", "--short"}, Env: []string{"HOME=/root"}}); err != nil {
		return errors.New("Compose is not installed. DAST can install it from the menu of Docker")
	}
	return nil
}

var usualFiles = []string{"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}

// withOverride adds the file that Compose would add by itself.
func withOverride(env *operation.Env, files []string) []string {
	if len(files) != 1 || !slices.Contains(usualFiles, path.Base(files[0])) {
		return files
	}
	for _, n := range []string{"compose.override.yml", "compose.override.yaml", "docker-compose.override.yml", "docker-compose.override.yaml"} {
		if f := path.Join(path.Dir(files[0]), n); env.FS.Exists(f) {
			return append(slices.Clone(files), f)
		}
	}
	return files
}

// checkPaths refuses files that somebody else could change in between.
func checkPaths(env *operation.Env, files []string) error {
	if len(files) == 0 || len(files) > 10 {
		return errors.New("choose the file of a project")
	}
	for _, f := range files {
		if !path.IsAbs(f) || path.Clean(f) != f || strings.ContainsAny(f, "\n\r\x00") {
			return fmt.Errorf("%q is not a full path", f)
		}
		st, err := env.FS.Stat(f)
		if err != nil {
			return fmt.Errorf("%s cannot be read: %w", f, err)
		}
		if !st.Mode().IsRegular() || st.Size() > 1<<20 {
			return fmt.Errorf("%s is not a Compose file", f)
		}
		dir, err := env.FS.Stat(path.Dir(f))
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o002 != 0 || dir.Mode().Perm()&0o002 != 0 {
			return fmt.Errorf("every user can change %s. Move it, or take away that right first", f)
		}
	}
	return nil
}

func fileArgs(files []string) (out []string) {
	for _, f := range files {
		out = append(out, "-f", f)
	}
	return
}

func checkFiles(ctx context.Context, env *operation.Env, files []string) (Stack, error) {
	e, err := connect(ctx, env)
	if err != nil {
		return Stack{}, err
	}
	if err := composeThere(ctx, env); err != nil {
		return Stack{}, err
	}
	imgs, err := e.images(ctx)
	if err != nil {
		return Stack{}, err
	}
	i, err := e.info(ctx)
	if err != nil {
		return Stack{}, err
	}
	s, err := readStack(ctx, env, withOverride(env, files), "", imgs, lookPlaces(env, i.Root), i.Version)
	if err != nil || s.Trouble != "" {
		return s, err
	}
	if r, err := env.Run.Run(ctx, composeCmd(time.Minute, append(fileArgs(s.Files), "config", "--profiles")...)); err == nil {
		s.Profiles = strings.Fields(r.Stdout)
	}
	return s, nil
}

// The services, as far as DAST reads them. Compose has resolved variables,
// other files and short forms.
type stackService struct {
	Image       string             `json:"image"`
	Build       json.RawMessage    `json:"build"`
	Provider    json.RawMessage    `json:"provider"`
	Restart     string             `json:"restart"`
	User        string             `json:"user"`
	Environment map[string]*string `json:"environment"`
	Ports       []struct {
		HostIP    string          `json:"host_ip"`
		Target    int             `json:"target"`
		Published json.RawMessage `json:"published"`
		Protocol  string          `json:"protocol"`
	} `json:"ports"`
	Volumes []struct {
		Type     string `json:"type"`
		Source   string `json:"source"`
		Target   string `json:"target"`
		ReadOnly bool   `json:"read_only"`
	} `json:"volumes"`
	Secrets     []struct{ Source, Target string } `json:"secrets"`
	Configs     []struct{ Source, Target string } `json:"configs"`
	Privileged  bool                              `json:"privileged"`
	NetworkMode string                            `json:"network_mode"`
	Pid         string                            `json:"pid"`
	Ipc         string                            `json:"ipc"`
	Uts         string                            `json:"uts"`
	Userns      string                            `json:"userns_mode"`
	CapAdd      []string                          `json:"cap_add"`
	SecurityOpt []string                          `json:"security_opt"`
	Devices     []json.RawMessage                 `json:"devices"`
	DeviceRules []string                          `json:"device_cgroup_rules"`
	Gpus        json.RawMessage                   `json:"gpus"`
	APISocket   bool                              `json:"use_api_socket"`
	PostStart   []struct{ Privileged bool }       `json:"post_start"`
	PreStop     []struct{ Privileged bool }       `json:"pre_stop"`
	Deploy      json.RawMessage                   `json:"deploy"`
}

type stackFile struct {
	Content string `json:"content"`
	File    string `json:"file"`
}

type stackFileList map[string]stackFile

// plainKeys are settings of a service that do not open the computer.
var plainKeys = strings.Fields(`annotations attach blkio_config build cap_drop command configs container_name cpu_count cpu_percent cpu_period cpu_quota
 cpu_shares cpus cpuset deploy depends_on develop dns dns_opt dns_search domainname entrypoint env_file environment expose external_links extra_hosts group_add
 healthcheck hostname image init isolation labels links logging mac_address mem_limit mem_reservation mem_swappiness memswap_limit networks oom_kill_disable
 oom_score_adj pids_limit platform ports profiles pull_policy read_only restart scale secrets shm_size stdin_open stop_grace_period stop_signal storage_opt
 sysctls tmpfs tty ulimits user volumes working_dir`)

// knownKeys are judged one by one.
var knownKeys = strings.Fields(`privileged network_mode pid ipc uts userns_mode cap_add security_opt devices device_cgroup_rules gpus use_api_socket post_start pre_stop provider`)

// readStack lets Compose read the files and judges the result.
func readStack(ctx context.Context, env *operation.Env, files []string, project string, imgs []Image, g places, version string) (Stack, error) {
	s := Stack{Files: files, subnets: map[string][]string{}}
	if err := checkPaths(env, files); err != nil {
		return s, err
	}
	args := fileArgs(files)
	if project != "" {
		args = append(args, "-p", project)
	}
	r, err := env.Run.Run(ctx, composeCmd(time.Minute, append(args, "config", "--format", "json")...))
	if err != nil {
		var ee *execx.ExitError
		if !errors.As(err, &ee) {
			return s, err
		}
		s.Trouble = cut(Plain(strings.TrimSpace(r.Stderr)), 2000)
		if s.Trouble == "" {
			s.Trouble = "Compose does not say why"
		}
		return s, nil
	}
	for _, l := range strings.Split(strings.TrimSpace(r.Stderr), "\n") {
		if _, m, ok := strings.Cut(l, "msg="); ok {
			if q, err := strconv.Unquote(m); err == nil {
				m = q
			}
			s.Notes = append(s.Notes, cut(Plain(m), 300))
		}
	}
	var raw struct {
		Name     string                                `json:"name"`
		Services map[string]map[string]json.RawMessage `json:"services"`
		Networks map[string]struct {
			Name     string `json:"name"`
			External bool   `json:"external"`
			IPAM     struct {
				Config []struct {
					Subnet string `json:"subnet"`
				} `json:"config"`
			} `json:"ipam"`
		} `json:"networks"`
		Volumes map[string]struct {
			Name     string            `json:"name"`
			External bool              `json:"external"`
			Opts     map[string]string `json:"driver_opts"`
		} `json:"volumes"`
		Secrets stackFileList `json:"secrets"`
		Configs stackFileList `json:"configs"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &raw); err != nil {
		return s, errors.New("the description that Compose makes of the files cannot be read")
	}
	if s.Project, s.raw = raw.Name, r.Stdout; !projectRE.MatchString(raw.Name) {
		return s, errors.New("the project has no usable name")
	}
	for _, n := range raw.Networks {
		s.Networks = append(s.Networks, n.Name)
		for _, c := range n.IPAM.Config {
			if c.Subnet != "" && !n.External {
				s.subnets[n.Name] = append(s.subnets[n.Name], c.Subnet)
			}
		}
	}
	for _, v := range raw.Volumes {
		s.Volumes = append(s.Volumes, v.Name)
	}
	slices.Sort(s.Networks)
	slices.Sort(s.Volumes)
	for _, l := range []stackFileList{raw.Secrets, raw.Configs} {
		for _, f := range l {
			s.secrets = append(s.secrets, f.Content)
		}
	}
	s.secrets = append(s.secrets, envFile(env, path.Join(path.Dir(files[0]), ".env"))...)
	for _, name := range slices.Sorted(maps.Keys(raw.Services)) {
		fields := raw.Services[name]
		b, _ := json.Marshal(fields) // it was JSON before
		var x stackService
		if err := json.Unmarshal(b, &x); err != nil {
			return s, fmt.Errorf("the service %s has settings that DAST cannot read", name)
		}
		if set(x.Provider) {
			return s, fmt.Errorf("the service %s runs a program directly on this computer as root. DAST does not start such projects", name)
		}
		out := StackService{Name: name, Image: x.Image, Build: set(x.Build), Restart: x.Restart, User: x.User}
		if out.Image == "" {
			out.Image = s.Project + "-" + name // the name that Compose gives
		}
		out.Has = hasImage(imgs, out.Image)
		for n, v := range x.Environment {
			out.Env = append(out.Env, n)
			if v != nil {
				s.secrets = append(s.secrets, *v)
			}
		}
		slices.Sort(out.Env)
		major, _ := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
		for _, p := range x.Ports {
			pub := strings.Trim(string(p.Published), `"`)
			a := p.HostIP
			if a == "0.0.0.0" || a == "::" {
				a = ""
			}
			who, _ := (Port{Address: a}).Reach(major)
			if pub == "" || pub == "null" || pub == "0" {
				pub = "a free port"
			} else {
				pub = "port " + pub
			}
			out.Ports = append(out.Ports, fmt.Sprintf("%s -> %d/%s, for %s", pub, p.Target, p.Protocol, who))
		}
		var mounts []Mount
		for _, v := range x.Volumes {
			m := Mount{Type: v.Type, Source: v.Source, Target: v.Target, ReadOnly: v.ReadOnly}
			shown := v.Source
			if v.Type == "volume" {
				m.Name, m.Device = raw.Volumes[v.Source].Name, raw.Volumes[v.Source].Opts["device"]
				if shown = "volume " + m.Name; v.Source == "" {
					shown = "a new unnamed volume"
				}
			}
			if v.Type == "tmpfs" {
				shown = "memory"
			}
			if v.ReadOnly {
				shown += " (only reading)"
			}
			mounts = append(mounts, m)
			out.Places = append(out.Places, v.Target+" from "+shown)
		}
		for _, l := range []struct {
			use []struct{ Source, Target string }
			of  stackFileList
		}{{x.Secrets, raw.Secrets}, {x.Configs, raw.Configs}} {
			for _, u := range l.use {
				if f := l.of[u.Source].File; f != "" {
					mounts = append(mounts, Mount{Type: "bind", Source: f, Target: u.Target, ReadOnly: true})
					out.Places = append(out.Places, u.Source+" from "+f+" (only reading)")
				}
			}
		}
		h := hostAccess{Privileged: x.Privileged, PidMode: x.Pid, IpcMode: x.Ipc, UTSMode: x.Uts, UsernsMode: x.Userns, CapAdd: x.CapAdd, SecurityOpt: x.SecurityOpt,
			DeviceCgroupRules: x.DeviceRules, apiSocket: x.APISocket}
		for _, k := range append(x.PostStart, x.PreStop...) {
			h.privilegedHook = h.privilegedHook || k.Privileged
		}
		for _, d := range x.Devices {
			h.Devices = append(h.Devices, struct{ PathOnHost string }{device(d)})
		}
		if set(x.Gpus) || bytes.Contains(x.Deploy, []byte(`"devices"`)) {
			h.DeviceRequests = []json.RawMessage{x.Gpus}
		}
		out.Points = append(h.points(x.NetworkMode), g.points(mounts)...)
		for _, k := range slices.Sorted(maps.Keys(fields)) {
			if !slices.Contains(plainKeys, k) && !slices.Contains(knownKeys, k) && !strings.HasPrefix(k, "x-") && set(fields[k]) {
				out.Points = append(out.Points, Point{PointUnknown, "it uses the setting " + k + ", and DAST cannot tell what that allows"})
			}
		}
		s.Services = append(s.Services, out)
	}
	if len(s.Services) == 0 {
		return s, errors.New("the files describe no service that would start")
	}
	return s, nil
}

func set(b json.RawMessage) bool {
	s := strings.TrimSpace(string(b))
	return s != "" && s != "null" && s != "false" && s != "[]" && s != "{}"
}

// device reads the path from the short or the long form.
func device(b json.RawMessage) string {
	var s string
	var l struct {
		Source string `json:"source"`
	}
	if json.Unmarshal(b, &s) == nil {
		s, _, _ = strings.Cut(s, ":")
		return s
	}
	_ = json.Unmarshal(b, &l)
	return l.Source
}

func hasImage(imgs []Image, name string) bool { return imageID(imgs, name) != "" }

func imageID(imgs []Image, name string) string {
	want, err := parseRef(name)
	if err != nil {
		return ""
	}
	for _, i := range imgs {
		for _, n := range i.Names {
			if r, err := parseRef(n); err == nil && want.Digest == "" && r == want {
				return i.ID
			}
		}
		for _, d := range i.Digests {
			if r, err := parseRef(d); err == nil && want.Digest != "" && r.Digest == want.Digest && r.repo() == want.repo() {
				return i.ID
			}
		}
	}
	return ""
}

// envFile lists the values of a file with variables.
func envFile(env *operation.Env, f string) (out []string) {
	for _, l := range strings.Split(env.FS.ReadString(f), "\n") {
		if _, v, ok := strings.Cut(l, "="); ok {
			out = append(out, strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
	return
}

// hush passes on complete lines without secrets and control sequences.
type hush struct {
	w       io.Writer
	secrets []string
	rest    []byte
}

func (h *hush) Write(b []byte) (int, error) {
	h.rest = append(h.rest, b...)
	for {
		i := bytes.IndexByte(h.rest, '\n')
		if i < 0 {
			return len(b), nil
		}
		fmt.Fprintln(h.w, ui.Clean(Plain(mask(string(h.rest[:i]), h.secrets))))
		h.rest = h.rest[i+1:]
	}
}

// --- changes of a project

// Up and Down are actions of ComposeParams, besides Start, Stop and Restart.
const (
	Up   = "up"
	Down = "down"
)

// ComposeParams says what to do with a project. Files are needed only for Up.
type ComposeParams struct {
	Action  string   `json:"action"`
	Project string   `json:"project"`
	Files   []string `json:"files,omitempty"`
}

type compose struct {
	p      ComposeParams
	level  operation.Level
	view   View
	stack  Stack
	own    []Container // of the project, before
	steps  []step      // what Up would do
	lost   map[string]int
	points []Point
	repl   []string // IDs of containers that Up replaces
}

// step is a line of Compose: an object and what happens to it.
type step struct{ kind, name, what string }

func (*compose) ID() string               { return ComposeID }
func (c *compose) Level() operation.Level { return c.level }

func (c *compose) args(a ...string) []string {
	return append(append([]string{"-p", c.p.Project}, fileArgs(c.p.Files)...), a...)
}

func (v View) of(project string) (out []Container) {
	for _, c := range v.Containers {
		if c.Project == project {
			out = append(out, c)
		}
	}
	return
}

func (c *compose) Validate(ctx context.Context, env *operation.Env) (err error) {
	if !slices.Contains([]string{Up, Down, Start, Stop, Restart}, c.p.Action) {
		return fmt.Errorf("unknown action %q", c.p.Action)
	}
	if !projectRE.MatchString(c.p.Project) {
		return errors.New("the project has no usable name")
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if c.view, err = look(ctx, env, false); err != nil {
		return err
	}
	if c.view.Engine == nil {
		return errors.New(c.view.Trouble)
	}
	if err := composeThere(ctx, env); err != nil {
		return err
	}
	c.own = c.view.of(c.p.Project)
	if c.p.Action != Up {
		if c.p.Files = nil; len(c.own) == 0 {
			return fmt.Errorf("there is no project %s", c.p.Project)
		}
		c.lost = map[string]int{}
		if c.p.Action != Down {
			return nil
		}
		for _, n := range c.view.Networks {
			for _, u := range n.UsedBy {
				if n.Project == c.p.Project && !slices.ContainsFunc(c.own, func(x Container) bool { return x.Name == u }) {
					return fmt.Errorf("the container %s does not belong to the project but uses its network %s. Disconnect it first", u, n.Name)
				}
			}
		}
		for _, x := range c.own {
			if c.lost[x.ID], err = e.changes(ctx, x.ID); err != nil {
				return fmt.Errorf("DAST cannot tell what would be lost in %s: %w", x.Name, err)
			}
		}
		return nil
	}
	return c.checkUp(ctx, env, e)
}

func (c *compose) checkUp(ctx context.Context, env *operation.Env, e *engine) (err error) {
	if c.stack, err = readStack(ctx, env, c.p.Files, c.p.Project, c.view.Images, lookPlaces(env, c.view.Engine.Root), c.view.Engine.Version); err != nil {
		return err
	}
	s := c.stack
	if s.Trouble != "" {
		return errors.New("Compose does not accept the files. Let DAST check them to see why")
	}
	if l := s.Missing(); len(l) > 0 {
		return fmt.Errorf("these images are not on this computer: %s. Download them first", strings.Join(l, ", "))
	}
	c.points = nil
	for _, x := range s.Services {
		if !x.Has {
			return fmt.Errorf("the image of the service %s has to be built first, and DAST does not build images", x.Name)
		}
		if len(x.Env) > 0 && c.view.Engine.Debug {
			return errDebug
		}
		c.points = append(c.points, x.Points...)
	}
	fresh := map[string][]string{}
	for n, l := range s.subnets {
		if !slices.ContainsFunc(c.view.Networks, func(x Network) bool { return x.Name == n }) {
			fresh[n] = l
		}
	}
	if len(fresh) > 0 {
		used, err := ranges(ctx, env, c.view.Networks)
		if err != nil {
			return err
		}
		for n, l := range fresh {
			for _, x := range l {
				p, err := netip.ParsePrefix(x)
				if err != nil {
					return fmt.Errorf("the range %q of the network %s cannot be read", x, n)
				}
				if u, hit := conflict(p, used); hit {
					return fmt.Errorf("the network %s cannot use %s: %s belongs to %s", n, p, u.Prefix, u.What)
				}
			}
		}
	}
	r, err := env.Run.Run(ctx, composeCmd(2*time.Minute, append([]string{"--dry-run"}, c.upArgs()...)...))
	if err != nil {
		return fmt.Errorf("Compose could not carry this out: %s", c.reason(err))
	}
	c.steps = parseSteps(r.Stdout + "\n" + r.Stderr)
	for _, x := range c.steps {
		if x.kind == "Volume" && strings.Contains(x.what, "Recreate") {
			return fmt.Errorf("the volume %s exists but is described differently in the file. Compose would have to delete its data, so DAST does not continue", x.name)
		}
	}
	return nil
}

// upArgs never builds or downloads anything, and leaves containers of services
// that are no longer in the file. Files named .env could ask for both.
func (c *compose) upArgs() []string {
	return c.args("up", "-d", "--no-build", "--pull", "never", "--remove-orphans=false")
}

// reason is an error of Compose without values of variables.
func (c *compose) reason(err error) string {
	var ee *execx.ExitError
	if !errors.As(err, &ee) {
		return err.Error()
	}
	l := strings.Split(strings.TrimSpace(ee.Stderr), "\n")
	return cut(Plain(mask(l[len(l)-1], c.stack.secrets)), 500)
}

var (
	stepRE    = regexp.MustCompile(`(Container|Network|Volume) "?([^\s"]+)"?\s+(.+)$`)
	renamedRE = regexp.MustCompile(`^[0-9a-f]{12}_`)
)

// parseSteps sorts by object. Compose works on several at the same time, and
// a plan must not depend on which line came first.
func parseSteps(s string) (out []step) {
	for _, l := range strings.Split(s, "\n") {
		if m := stepRE.FindStringSubmatch(strings.TrimSpace(Plain(l))); m != nil {
			out = append(out, step{m[1], renamedRE.ReplaceAllString(m[2], ""), strings.TrimSpace(m[3])})
		}
	}
	slices.SortStableFunc(out, func(a, b step) int { return cmp.Or(strings.Compare(a.kind, b.kind), strings.Compare(a.name, b.name)) })
	return
}

func (c *compose) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	verb := map[string]string{Up: "Start or update", Down: "Remove the containers of", Start: "Start", Stop: "Stop", Restart: "Restart"}[c.p.Action]
	p := operation.Plan{Summary: verb + " the project " + c.p.Project}
	c.level, c.repl = operation.Reversible, nil
	var state []string
	for _, x := range c.own {
		state = append(state, stateOf(x), x.ImageID)
	}
	add := func(what, action, detail string) {
		p.Changes = append(p.Changes, operation.Change{Subject: what, Action: action, Detail: detail})
	}
	destructive := func() { c.level, p.Phrase = operation.Destructive, c.p.Project }
	running := 0
	for _, x := range c.own {
		if x.Running() {
			running++
		}
	}
	switch c.p.Action {
	case Up:
		c.planUp(&p, add, destructive)
		state = append(state, c.stack.raw, encode(c.stack.Services))
		for _, x := range c.stack.Services {
			state = append(state, imageID(c.view.Images, x.Image))
		}
	case Start:
		for _, x := range c.own {
			if x.Running() {
				continue
			}
			add("container "+x.Name, "start", "now "+x.Status)
			for _, t := range x.Points {
				p.Warnings = append(p.Warnings, x.Name+": "+t.Text)
			}
		}
		p.Nothing, p.Undo = running == len(c.own), "the containers that were started are stopped again"
	case Stop, Restart:
		for _, x := range c.own {
			if !x.Running() {
				continue
			}
			add("container "+x.Name, c.p.Action, "now "+x.Status)
			if t := memoryOnly(x); t != "" {
				p.Warnings = append(p.Warnings, x.Name+" loses what it keeps only in memory: "+t)
			}
			if x.AutoRemove {
				add("container "+x.Name, "is deleted", lossWords(x))
				p.NoUndo = "containers that delete themselves do not come back"
				destructive()
			}
		}
		if c.p.Action == Restart {
			p.NoUndo = "a restart interrupts what the containers are doing"
			break
		}
		if p.Nothing = running == 0; p.NoUndo == "" {
			p.Undo = "the containers that run now are started again"
		}
	case Down:
		destructive()
		p.NoUndo = "the containers, their logs and what was changed inside them are deleted"
		for _, x := range c.own {
			d := "with its log"
			if n := c.lost[x.ID]; n > 0 {
				d += fmt.Sprintf(" and %d files that were changed inside it", n)
			}
			add("container "+x.Name, "delete", d)
			state = append(state, strconv.Itoa(c.lost[x.ID]))
			for _, m := range x.Mounts {
				if m.Type == "volume" && m.Anonymous {
					add("unnamed volume "+short(m.Name), "stays", "with the data of "+m.Target+" in "+x.Name+". The next start makes a new one")
				}
			}
		}
		for _, n := range c.view.Networks {
			if n.Project == c.p.Project {
				add("network "+n.Name, "remove", "")
			}
		}
		for _, v := range c.view.Volumes {
			if v.Project == c.p.Project && !v.Anonymous {
				add("volume "+v.Name, "stays", "with all data")
			}
		}
	}
	p.State = operation.Fingerprint(state...)
	return p, nil
}

func (c *compose) planUp(p *operation.Plan, add func(string, string, string), destructive func()) {
	p.Summary += " from " + strings.Join(c.p.Files, " and ")
	p.Commands = []string{"docker compose " + strings.Join(c.upArgs(), " ")}
	for _, x := range c.steps {
		if (x.kind == "Network" || x.kind == "Volume") && x.what == "Creating" {
			add(strings.ToLower(x.kind)+" "+x.name, "create", "")
		}
	}
	seen := map[string]bool{}
	for _, x := range c.steps {
		if x.kind != "Container" || seen[x.name] {
			continue
		}
		i := slices.IndexFunc(c.own, func(o Container) bool { return o.Name == x.name })
		switch {
		case x.what == "Creating":
			add("container "+x.name, "create", "")
		case x.what == "Recreate" && i >= 0:
			add("container "+x.name, "replace", "its description changed. Its log and what was changed inside it are deleted, its volumes stay")
			c.repl = append(c.repl, c.own[i].ID)
		case x.what == "Starting" && i >= 0:
			add("container "+x.name, "start", "now "+c.own[i].Status)
		default:
			continue
		}
		seen[x.name] = true
	}
	for _, s := range c.stack.Services {
		for _, t := range s.Ports {
			add("service "+s.Name, "open", t)
		}
		for _, t := range s.Places {
			add("service "+s.Name, "gets", t)
		}
		if r, err := parseRef(s.Image); err == nil && r.Digest == "" && r.Tag == "latest" && !s.Build {
			p.Warnings = append(p.Warnings, s.Name+" uses the name latest, which can stand for another version after every download")
		}
		for _, t := range s.Points {
			p.Warnings = append(p.Warnings, s.Name+": "+t.Text)
		}
	}
	for _, x := range c.own {
		if !slices.ContainsFunc(c.stack.Services, func(s StackService) bool { return s.Name == x.Service }) {
			p.Warnings = append(p.Warnings, "the container "+x.Name+" is not in the files. It stays as it is")
		}
	}
	p.Nothing = len(seen) == 0 && !slices.ContainsFunc(c.steps, func(s step) bool { return s.what == "Creating" })
	p.Undo = "what was created is removed, and containers that were started are stopped again"
	if len(c.repl) > 0 {
		p.Undo, p.NoUndo = "", "replaced containers do not come back"
	}
	if len(c.repl) > 0 || len(c.points) > 0 {
		destructive()
	}
}

func (c *compose) Apply(ctx context.Context, env *operation.Env) error {
	args := c.args(c.p.Action)
	if c.p.Action == Up {
		args = c.upArgs()
	}
	cmd := composeCmd(20*time.Minute, args...)
	if env.Progress != nil {
		cmd.Progress = &hush{w: env.Progress, secrets: c.stack.secrets}
	}
	if _, err := env.Run.Run(ctx, cmd); err != nil {
		return fmt.Errorf("Compose failed: %s", c.reason(err))
	}
	if c.p.Action != Up {
		return nil
	}
	return c.compare(ctx, env)
}

// compare looks at what was really made. If the files changed at the last
// moment, the containers can have more access than the plan said.
func (c *compose) compare(ctx context.Context, env *operation.Env) error {
	e, now, err := c.now(ctx, env)
	if err != nil {
		return err
	}
	for _, x := range now {
		for _, t := range x.Points {
			if slices.Contains(c.points, t) || slices.ContainsFunc(c.own, func(o Container) bool { return o.ID == x.ID }) {
				continue
			}
			return errors.Join(fmt.Errorf("the container %s is not what the plan showed: %s. It was stopped", x.Name, t.Text), e.do(ctx, x, "kill"))
		}
	}
	return nil
}

func (c *compose) now(ctx context.Context, env *operation.Env) (*engine, []Container, error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	vols, err := e.volumes(ctx)
	if err != nil {
		return nil, nil, err
	}
	cs, err := e.containers(ctx, env, vols, c.view.Engine.Root)
	return e, View{Containers: cs}.of(c.p.Project), err
}

func (c *compose) was(id string) (Container, bool) { return View{Containers: c.own}.Find(id) }

func (c *compose) Verify(ctx context.Context, env *operation.Env) error {
	e, now, err := c.now(ctx, env)
	if err != nil {
		return err
	}
	switch c.p.Action {
	case Stop:
		for _, x := range now {
			if x.Running() {
				return fmt.Errorf("%s still runs", x.Name)
			}
		}
		return nil
	case Down:
		if len(now) > 0 {
			return fmt.Errorf("%s is still there", now[0].Name)
		}
		vols, err := e.volumes(ctx)
		for _, v := range c.view.Volumes {
			if err == nil && !slices.ContainsFunc(vols, func(x Volume) bool { return x.Name == v.Name }) {
				err = fmt.Errorf("the volume %s is gone, although it should stay", v.Name)
			}
		}
		return err
	}
	errs := make([]error, len(now))
	var wg sync.WaitGroup
	for i, x := range now {
		// Containers of services that are no longer in the file stay as they
		// are, and the others count from their last start.
		if c.p.Action == Up && !slices.ContainsFunc(c.stack.Services, func(s StackService) bool { return s.Name == x.Service }) {
			continue
		}
		before := 0
		if o, ok := c.was(x.ID); ok && o.Running() && c.p.Action != Restart {
			before = o.Restarts
		}
		wg.Go(func() { errs[i] = e.lasting(ctx, x.ID, before) })
	}
	wg.Wait()
	if c.p.Action == Up {
		for _, s := range c.stack.Services {
			if !slices.ContainsFunc(now, func(x Container) bool { return x.Service == s.Name }) && c.expects(s.Name) {
				errs = append(errs, fmt.Errorf("the service %s has no container", s.Name))
			}
		}
	}
	return errors.Join(errs...)
}

// expects tells whether Compose announced a container for a service. With a
// scale of 0 there is none.
func (c *compose) expects(service string) bool {
	return slices.ContainsFunc(c.steps, func(s step) bool {
		return s.kind == "Container" && strings.HasPrefix(s.name, c.p.Project+"-"+service+"-")
	})
}

func (c *compose) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	e, now, err := c.now(ctx, env)
	if err != nil {
		return err
	}
	var errs []error
	if c.p.Action == Stop {
		h, _ := gather(c.own)
		return h.bring(ctx, e)
	}
	for _, x := range now {
		o, known := c.was(x.ID)
		switch {
		case !known && c.p.Action == Up:
			errs = append(errs, e.call(ctx, "DELETE", "/containers/"+x.ID, url.Values{"force": {"1"}, "v": {"1"}}, nil, nil))
		case known && !o.Running() && x.Running():
			errs = append(errs, e.do(ctx, x, Stop))
		}
	}
	nets, vols, err := c.made(ctx, e)
	errs = append(errs, err)
	for _, n := range nets {
		errs = append(errs, e.call(ctx, "DELETE", "/networks/"+n, nil, nil, nil))
	}
	for _, v := range vols {
		errs = append(errs, e.call(ctx, "DELETE", "/volumes/"+v, nil, nil, nil))
	}
	return errors.Join(errs...)
}

// made lists networks and volumes of the project that were not there before.
func (c *compose) made(ctx context.Context, e *engine) (nets, vols []string, err error) {
	if c.p.Action != Up {
		return nil, nil, nil
	}
	nl, err := e.networks(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range nl {
		if n.Project == c.p.Project && !slices.ContainsFunc(c.view.Networks, func(x Network) bool { return x.ID == n.ID }) {
			nets = append(nets, n.ID)
		}
	}
	vl, err := e.volumes(ctx)
	for _, v := range vl {
		if v.Project == c.p.Project && !slices.ContainsFunc(c.view.Volumes, func(x Volume) bool { return x.Name == v.Name }) {
			vols = append(vols, v.Name)
		}
	}
	return
}

// VerifyUndo implements operation.UndoVerifier.
func (c *compose) VerifyUndo(ctx context.Context, env *operation.Env) error {
	e, now, err := c.now(ctx, env)
	if err != nil {
		return err
	}
	if len(now) != len(c.own) {
		return fmt.Errorf("the project has %d containers instead of %d", len(now), len(c.own))
	}
	for _, x := range now {
		if o, ok := c.was(x.ID); !ok || o.Running() != x.Running() {
			return fmt.Errorf("the container %s is %s", x.Name, x.Status)
		}
	}
	nets, vols, err := c.made(ctx, e)
	if err == nil && len(nets)+len(vols) > 0 {
		err = errors.New("new networks or volumes are still there")
	}
	return err
}

// Report implements operation.Reporter.
func (c *compose) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	_, now, err := c.now(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	for _, x := range now {
		s := "the container " + x.Name + " is " + x.Status
		if want := c.p.Action != Down && c.p.Action != Stop; want == x.Running() && c.p.Action != Down {
			done = append(done, s)
		} else {
			missing = append(missing, s)
		}
	}
	for _, x := range c.own {
		if _, ok := (View{Containers: now}).Find(x.ID); !ok {
			done = append(done, "the old container "+x.Name+" is deleted")
		}
	}
	return
}

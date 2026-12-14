package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/operation"
)

// Place is a directory, file or volume that a new container gets.
type Place struct {
	// Volume is a name, Source a path of this computer. One of them is set.
	Volume   string `json:"volume,omitempty"`
	Source   string `json:"source,omitempty"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// Variable is a variable of a new container. The value may be a secret.
type Variable struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CreateParams describes a new container. There is no way to ask for a
// privileged one.
type CreateParams struct {
	Image   string     `json:"image"`
	Name    string     `json:"name"`
	Ports   []Port     `json:"ports,omitempty"`
	Places  []Place    `json:"places,omitempty"`
	Env     []Variable `json:"env,omitempty"`
	Network string     `json:"network,omitempty"` // "" for the usual one
	Restart string     `json:"restart,omitempty"`
	// Memory is in bytes, CPUs in billionths. 0 means no limit.
	Memory   int64    `json:"memory,omitempty"`
	CPUs     int64    `json:"cpus,omitempty"`
	ReadOnly bool     `json:"read_only,omitempty"`
	User     string   `json:"user,omitempty"`
	Command  []string `json:"command,omitempty"`
	Start    bool     `json:"start,omitempty"`
}

// Policies are the choices for the start after a failure or a new start of the
// computer.
var Policies = []string{"no", "on-failure", "unless-stopped", "always"}

// minMemory is the least that Docker accepts.
const minMemory = 6 << 20

var (
	nameRE   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}$`)
	envRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	userRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?$`)
	targetRE = regexp.MustCompile(`^/[^\x00-\x1f\x7f]*$`)
)

// ValidName checks the name of a container, volume or network.
func ValidName(s string) error {
	if !nameRE.MatchString(s) {
		return errors.New("use 2 to 63 letters, digits, dots, dashes and underscores, beginning with a letter or digit")
	}
	return nil
}

// ValidVariable checks the name of a variable.
func ValidVariable(s string) error {
	if !envRE.MatchString(s) {
		return errors.New("a variable has a name of letters, digits and underscores that does not begin with a digit")
	}
	return nil
}

// ValidUser checks a user inside a container.
func ValidUser(s string) error {
	if s != "" && !userRE.MatchString(s) {
		return errors.New("enter a name or number, or both user and group as 1000:1000")
	}
	return nil
}

// ValidTarget checks a path inside a container.
func ValidTarget(s string) error {
	if !targetRE.MatchString(s) || path.Clean(s) != s {
		return errors.New("enter a full path inside the container, such as /data")
	}
	for _, d := range []string{"/", "/proc", "/sys", "/dev", "/etc", "/bin", "/usr", "/lib"} {
		if s == d || d != "/" && d != "/etc" && d != "/usr" && below(s, d) {
			return fmt.Errorf("%s belongs to the container itself", s)
		}
	}
	return nil
}

func validPort(p Port) error {
	if p.Container < 1 || p.Container > 65535 || p.Host < 1 || p.Host > 65535 {
		return errors.New("a port is a number from 1 to 65535")
	}
	if p.Proto != "tcp" && p.Proto != "udp" {
		return errors.New("a port uses tcp or udp")
	}
	if p.Address != "" {
		if _, err := netip.ParseAddr(p.Address); err != nil {
			return fmt.Errorf("%q is not an address", p.Address)
		}
	}
	return nil
}

func validLimits(memory, cpus int64, e Engine) error {
	switch {
	case memory != 0 && memory < minMemory:
		return errors.New("a container needs at least 6 MiB of memory")
	case memory > 0 && uint64(memory) > e.Memory:
		return errors.New("this computer has less memory than that")
	case cpus < 0 || cpus > int64(e.CPUs)*1e9:
		return fmt.Errorf("this computer has %d processors", e.CPUs)
	case cpus > 0 && cpus < 1e7:
		return errors.New("a container needs at least 0.01 processors")
	}
	return nil
}

type create struct {
	p       CreateParams
	view    View
	image   imageDetails
	sources []string // real paths, in the order of the places
	inodes  []string
	run     string
	id      string
}

func (*create) ID() string             { return CreateID }
func (*create) Level() operation.Level { return operation.Reversible }

func (c *create) Validate(ctx context.Context, env *operation.Env) (err error) {
	p := &c.p
	if err := ValidName(p.Name); err != nil {
		return err
	}
	if err := ValidUser(p.User); err != nil {
		return err
	}
	if p.Restart == "" {
		p.Restart = "no"
	}
	if !slices.Contains(Policies, p.Restart) {
		return fmt.Errorf("unknown restart policy %q", p.Restart)
	}
	if len(p.Ports) > 50 || len(p.Places) > 50 || len(p.Env) > 200 || len(p.Command) > 100 {
		return errors.New("too many entries")
	}
	seen := map[string]bool{}
	for i, x := range p.Ports {
		if err := validPort(x); err != nil {
			return err
		}
		for _, y := range p.Ports[:i] {
			if clash(x, y) {
				return fmt.Errorf("port %d is there twice", x.Host)
			}
		}
	}
	for _, x := range p.Env {
		if err := ValidVariable(x.Name); err != nil {
			return err
		}
		if seen[x.Name] || strings.ContainsRune(x.Value, 0) {
			return fmt.Errorf("the variable %s is there twice or cannot be used", x.Name)
		}
		seen[x.Name] = true
	}
	for _, x := range p.Places {
		if err := ValidTarget(x.Target); err != nil {
			return err
		}
		if seen[x.Target] {
			return fmt.Errorf("%s is there twice", x.Target)
		}
		seen[x.Target] = true
		if (x.Volume == "") == (x.Source == "") {
			return errors.New("choose a volume or a directory")
		}
	}
	if _, err := connect(ctx, env); err != nil {
		return err
	}
	if c.view, err = look(ctx, env, false); err != nil {
		return err
	}
	if c.view.Engine == nil {
		return errors.New(c.view.Trouble)
	}
	if err := validLimits(p.Memory, p.CPUs, *c.view.Engine); err != nil {
		return err
	}
	if len(p.Env) > 0 && c.view.Engine.Debug {
		return errDebug
	}
	for _, x := range c.view.Containers {
		if x.Name == p.Name {
			return fmt.Errorf("there is a container with the name %s already", p.Name)
		}
		for _, a := range x.Ports {
			for _, b := range p.Ports {
				if p.Start && x.Running() && clash(a, b) {
					return fmt.Errorf("the container %s uses port %d already", x.Name, b.Host)
				}
			}
		}
	}
	if err := c.network(); err != nil {
		return err
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if c.image, err = e.image(ctx, p.Image); err != nil {
		return err
	}
	return c.places(env)
}

// errDebug: in this mode the daemon writes every request to the journal,
// including the values of variables.
var errDebug = errors.New("Docker runs in debug mode and would write the values of the variables to its log. Remove \"debug\" from " + configPath + " and restart Docker first")

func (c *create) network() error {
	p := &c.p
	if p.Network == "none" {
		if len(p.Ports) > 0 {
			return errors.New("a container without a network cannot offer ports")
		}
		return nil
	}
	if p.Network == "" {
		p.Network = "bridge"
	}
	i := slices.IndexFunc(c.view.Networks, func(n Network) bool { return n.Name == p.Network })
	if i < 0 || c.view.Networks[i].Driver != "bridge" {
		return fmt.Errorf("there is no network %s for containers", p.Network)
	}
	if c.view.Networks[i].Internal && len(p.Ports) > 0 {
		return fmt.Errorf("the network %s has no connection to the outside, so ports do not work in it", p.Network)
	}
	return nil
}

// places checks what the container gets from this computer.
func (c *create) places(env *operation.Env) error {
	g := lookPlaces(env, c.view.Engine.Root)
	c.sources, c.inodes = nil, nil
	for _, x := range c.p.Places {
		dir := x.Source
		if x.Volume != "" {
			if err := ValidName(x.Volume); err != nil {
				return err
			}
			if i := slices.IndexFunc(c.view.Volumes, func(v Volume) bool { return v.Name == x.Volume }); i >= 0 {
				dir = c.view.Volumes[i].Device()
			}
			if !path.IsAbs(dir) {
				c.sources, c.inodes = append(c.sources, x.Volume), append(c.inodes, "")
				continue
			}
		}
		real, guard, err := g.check(dir, x.ReadOnly)
		if err != nil {
			return err
		}
		if guard != "" {
			return fmt.Errorf("DAST does not give %s to a container, because it is or leads to %s of this computer. A program in the container could take over the system", dir, guard)
		}
		st, err := env.FS.Stat(real)
		if err != nil {
			return fmt.Errorf("%s does not exist; create it first", dir)
		}
		if !st.IsDir() && !st.Mode().IsRegular() {
			return fmt.Errorf("%s is neither a directory nor a file", dir)
		}
		id, err := identity(env.FS.Host(real))
		if err != nil {
			return err
		}
		if x.Volume != "" {
			real = x.Volume
		}
		c.sources, c.inodes = append(c.sources, real), append(c.inodes, id)
	}
	return nil
}

// clash tells whether two ports cannot be open at the same time.
func clash(a, b Port) bool {
	return a.Host == b.Host && a.Proto == b.Proto && (a.Address == b.Address || a.Address == "" || b.Address == "")
}

// limitLogs tells whether a new container needs a limit for its log.
func limitLogs(v View) bool {
	return v.Engine.LogDriver == "json-file" && v.Damaged == "" && v.Settings.LogSize == 0
}

func (c *create) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	p, v := c.p, c.view
	out := operation.Plan{Summary: "Create the container " + p.Name, Undo: "the new container is removed, with the volumes that were created for it"}
	if p.Start {
		out.Summary += " and start it"
	}
	add := func(what, action, format string, a ...any) {
		out.Changes = append(out.Changes, operation.Change{Subject: what, Action: action, Detail: fmt.Sprintf(format, a...)})
	}
	add("container "+p.Name, "create", "from %s (%s)", p.Image, short(c.image.ID))
	for _, x := range p.Ports {
		who, _ := x.Reach(v.Engine.Major())
		add(fmt.Sprintf("port %d/%s", x.Host, x.Proto), "open", "leads to port %d of the container, for %s", x.Container, who)
	}
	var used []string
	for i, x := range p.Places {
		used = append(used, x.Target)
		how := map[bool]string{true: "can read", false: "can change"}[x.ReadOnly]
		if x.Volume == "" {
			add("directory "+c.sources[i], "share", "the container %s it as %s", how, x.Target)
			continue
		}
		verb := "create"
		if slices.ContainsFunc(v.Volumes, func(y Volume) bool { return y.Name == x.Volume }) {
			verb = "use"
		}
		add("volume "+x.Volume, verb, "the container %s it as %s", how, x.Target)
	}
	for _, t := range c.image.Volumes {
		if !slices.Contains(used, t) {
			add("unnamed volume", "create", "for %s, because the image asks for it. A named volume is easier to find again", t)
		}
	}
	for _, x := range p.Env {
		add("variable "+x.Name, "set", "its value is not shown")
	}
	net := map[string]string{"none": "no network", "bridge": "the usual network"}[p.Network]
	if net == "" {
		net = "the network " + p.Network
	}
	add("network", "use", "%s", net)
	limit := func(n int64, s string) string {
		if n == 0 {
			return "no limit"
		}
		return s
	}
	add("limits", "set", "memory: %s, processors: %s", limit(p.Memory, fmt.Sprintf("%d MiB", p.Memory>>20)), limit(p.CPUs, CPUs(p.CPUs)))
	add("start", "set", "%s", RestartWords(p.Restart))
	if p.ReadOnly {
		add("files of the container", "protect", "only its volumes and /tmp, which is kept in memory, can be written")
	}
	if len(p.Command) > 0 {
		add("command", "set", "%s", strings.Join(p.Command, " "))
	}
	if limitLogs(v) {
		add("log", "limit", "3 files of 10 MiB")
	}
	switch user := strings.SplitN(p.User+c.user(), ":", 2)[0]; user {
	case "", "0", "root":
		out.Warnings = append(out.Warnings, "its programs run as root inside the container. If the image allows it, enter another user")
	}
	if r, err := parseRef(p.Image); err == nil && r.Digest == "" && r.Tag == "latest" {
		out.Warnings = append(out.Warnings, "the name latest can stand for another version after every download")
	}
	if len(p.Env) > 0 {
		out.Warnings = append(out.Warnings, "whoever may use Docker can read the values of the variables, and Docker stores them unencrypted")
	}
	state := []string{c.image.ID, strings.Join(c.image.Volumes, "\n"), encode(c.inodes)}
	for _, x := range v.Volumes {
		if slices.ContainsFunc(p.Places, func(y Place) bool { return y.Volume == x.Name }) {
			state = append(state, x.Name, x.Created, encode(x.Options))
		}
	}
	for _, n := range v.Networks {
		if n.Name == p.Network {
			state = append(state, n.ID)
		}
	}
	out.State = operation.Fingerprint(state...)
	return out, nil
}

func (c *create) user() string {
	if c.p.User != "" {
		return ""
	}
	return c.image.User
}

// CPUs writes a limit for processors.
func CPUs(n int64) string { return strconv.FormatFloat(float64(n)/1e9, 'f', -1, 64) }

// RestartWords explains a restart policy.
func RestartWords(p string) string {
	switch p {
	case "always":
		return "always: after failures and with the computer, even if it was stopped by hand before"
	case "unless-stopped":
		return "unless-stopped: after failures and with the computer, but not if it was stopped by hand"
	case "on-failure":
		return "on-failure: after failures, and with the computer if it was running"
	}
	return "no: only when somebody starts it"
}

// body is the request for the daemon. It is the only place for the values.
func (c *create) body() map[string]any {
	p := c.p
	env := []string{}
	for _, x := range p.Env {
		env = append(env, x.Name+"="+x.Value)
	}
	exposed, bound := map[string]any{}, map[string]any{}
	for _, x := range p.Ports {
		k := fmt.Sprintf("%d/%s", x.Container, x.Proto)
		exposed[k] = struct{}{}
		l, _ := bound[k].([]map[string]string)
		at := []string{x.Address}
		if x.Address == "" {
			// An empty address would mean what the daemon is set to.
			at = []string{"0.0.0.0"}
			if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
				at = append(at, "::")
			}
		}
		for _, a := range at {
			l = append(l, map[string]string{"HostIp": a, "HostPort": strconv.Itoa(x.Host)})
		}
		bound[k] = l
	}
	mounts := []map[string]any{}
	for i, x := range p.Places {
		m := map[string]any{"Type": "bind", "Source": c.sources[i], "Target": x.Target, "ReadOnly": x.ReadOnly}
		if x.Volume != "" {
			m["Type"], m["VolumeOptions"] = "volume", map[string]any{"Labels": map[string]string{labelRun: c.run}}
		}
		mounts = append(mounts, m)
	}
	host := map[string]any{"PortBindings": bound, "Mounts": mounts, "NetworkMode": p.Network, "Memory": p.Memory, "NanoCpus": p.CPUs,
		"ReadonlyRootfs": p.ReadOnly, "RestartPolicy": map[string]any{"Name": p.Restart}}
	if p.ReadOnly && !slices.ContainsFunc(p.Places, func(x Place) bool { return x.Target == "/tmp" }) {
		host["Tmpfs"] = map[string]string{"/tmp": "mode=1777"}
	}
	if limitLogs(c.view) {
		host["LogConfig"] = map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "10m", "max-file": "3"}}
	}
	b := map[string]any{"Image": p.Image, "Env": env, "User": p.User, "ExposedPorts": exposed, "Labels": map[string]string{labelRun: c.run}, "HostConfig": host}
	if len(p.Command) > 0 {
		b["Cmd"] = p.Command
	}
	return b
}

// mask removes secrets from a text that others may read.
func mask(s string, secrets []string) string {
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, v := range secrets {
		if len(v) < 3 {
			continue // it would replace half of the text
		}
		s = strings.ReplaceAll(s, v, "***")
		if b, err := json.Marshal(v); err == nil && len(b) > 2 {
			s = strings.ReplaceAll(s, string(b[1:len(b)-1]), "***")
		}
	}
	return s
}

func (c *create) masked(err error) error {
	if err == nil {
		return nil
	}
	var l []string
	for _, x := range c.p.Env {
		l = append(l, x.Value)
	}
	return errors.New(mask(err.Error(), l))
}

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

func (c *create) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	c.run = random()
	var r struct{ Id string }
	if err := e.call(ctx, "POST", "/containers/create", url.Values{"name": {c.p.Name}}, c.body(), &r); err != nil {
		return c.masked(err)
	}
	if c.id = r.Id; !idRE.MatchString(c.id) {
		return errors.New("Docker did not name the new container")
	}
	var made inspected
	if err := e.get(ctx, "/containers/"+c.id+"/json", nil, &made); err != nil {
		return c.masked(err)
	}
	if made.Image != c.image.ID {
		return fmt.Errorf("the name %s stands for another image since the plan was shown", c.p.Image)
	}
	if !c.p.Start {
		return nil
	}
	if err := c.same(env, 0); err != nil {
		return err
	}
	if err := e.call(ctx, "POST", "/containers/"+c.id+"/start", nil, nil, nil); err != nil {
		return c.masked(err)
	}
	s, err := e.current(ctx, c.id)
	if err != nil {
		return err
	}
	return c.same(env, s.State.Pid)
}

// same checks that the shared directories are still those that were checked.
// Somebody could have replaced one by a link meanwhile.
func (c *create) same(env *operation.Env, pid int) error {
	for i, want := range c.inodes {
		if want == "" {
			continue
		}
		p := c.sources[i]
		if v := c.p.Places[i].Volume; v == "" {
			if got, err := identity(env.FS.Host(p)); err != nil || got != want {
				return fmt.Errorf("%s was replaced since the plan was shown", p)
			}
		}
		if pid == 0 {
			continue
		}
		if got, err := inside(env.FS.Host(fmt.Sprintf("/proc/%d/root", pid)), c.p.Places[i].Target); err == nil && got != want {
			return fmt.Errorf("the container got something else than %s", p)
		}
	}
	return nil
}

// inside reads the inode of a path as the programs of a container see it.
func inside(root, p string) (string, error) {
	d, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(d)
	f, err := unix.Openat2(d, strings.TrimPrefix(p, "/"), &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT})
	if err != nil {
		return "", err
	}
	defer unix.Close(f)
	var st unix.Stat_t
	if err := unix.Fstat(f, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
}

// current reads one container as Docker describes it.
func (e *engine) current(ctx context.Context, id string) (r inspected, err error) {
	err = e.get(ctx, "/containers/"+id+"/json", nil, &r)
	return
}

// lasting waits a moment and tells whether a started container keeps running.
// A program that ends by itself without an error did its work.
func (e *engine) lasting(ctx context.Context, id string, restarts int) error {
	for begin := time.Now(); ; time.Sleep(pause) {
		r, err := e.current(ctx, id)
		if err != nil {
			return err
		}
		name, s := strings.TrimPrefix(r.Name, "/"), r.State
		hint := ". Its messages can tell why"
		switch {
		case s.Status == "exited" && s.ExitCode == 0 && r.HostConfig.RestartPolicy.Name != "always" && r.HostConfig.RestartPolicy.Name != "unless-stopped":
			return nil
		case s.OOMKilled:
			return fmt.Errorf("%s ended because it needs more memory than it may use", name)
		case s.Status == "restarting" || r.RestartCount > restarts:
			return fmt.Errorf("%s ends again and again, last with code %d%s", name, s.ExitCode, hint)
		case s.Status != "running" && s.Status != "paused":
			return fmt.Errorf("%s ended with code %d%s", name, s.ExitCode, hint)
		case s.Health != nil && s.Health.Status == "unhealthy":
			return fmt.Errorf("%s fails its health check%s", name, hint)
		}
		if t := time.Since(begin); t > settle && (s.Health == nil || s.Health.Status != "starting") || t > patience/3 {
			return nil
		}
	}
}

func (c *create) Verify(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if !c.p.Start {
		_, err := e.current(ctx, c.id)
		return err
	}
	if err := e.lasting(ctx, c.id, 0); err != nil {
		return fmt.Errorf("%w. DAST removes it again; to read them, create it without starting it and start it on its own screen", err)
	}
	x, err := e.inspect(ctx, c.id, nil, places{fs: env.FS})
	if err != nil {
		return err
	}
	for _, want := range c.p.Ports {
		if x.Running() && !slices.ContainsFunc(x.Ports, func(p Port) bool { return p == want }) {
			return fmt.Errorf("port %d is not open", want.Host)
		}
	}
	return nil
}

// ours lists what this very run created.
func (e *engine) ours(ctx context.Context, run string) (containers, volumes []string, err error) {
	if run == "" {
		return nil, nil, nil
	}
	f := url.Values{"all": {"1"}, "filters": {encode(map[string][]string{"label": {labelRun + "=" + run}})}}
	var cs []struct{ Id string }
	if err := e.get(ctx, "/containers/json", f, &cs); err != nil {
		return nil, nil, err
	}
	for _, c := range cs {
		containers = append(containers, c.Id)
	}
	vs, err := e.volumes(ctx)
	for _, v := range vs {
		if v.run == run {
			volumes = append(volumes, v.Name)
		}
	}
	return containers, volumes, err
}

func (c *create) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	cs, vs, err := e.ours(ctx, c.run)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range cs {
		if err := e.call(ctx, "DELETE", "/containers/"+id, url.Values{"force": {"1"}, "v": {"1"}}, nil, nil); !notFound(err) {
			errs = append(errs, c.masked(err))
		}
	}
	for _, v := range vs {
		if err := e.call(ctx, "DELETE", "/volumes/"+v, nil, nil, nil); !notFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *create) VerifyUndo(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	cs, vs, err := e.ours(ctx, c.run)
	if err == nil && len(cs)+len(vs) > 0 {
		err = errors.New("the new container or its volumes are still there")
	}
	return err
}

// Result implements operation.Resulter.
func (c *create) Result() any { return c.id }

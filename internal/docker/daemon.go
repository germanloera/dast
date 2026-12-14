package docker

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/services"
)

// --- installation

// InstallParams chooses what comes with the engine.
type InstallParams struct {
	Compose bool `json:"compose,omitempty"`
	Buildx  bool `json:"buildx,omitempty"`
}

// install adds the engine or missing parts. The package transaction does the
// work; this picks the names and checks that the daemon answers.
type install struct {
	packages.Transaction
	p      InstallParams
	config []byte // new daemon.json, if ranges must be avoided
	pools  string
	taken  []Range
}

func (*install) ID() string { return InstallID }

// candidate returns the first package that the repositories offer.
func candidate(pol map[string]packages.Policy, names ...string) string {
	for _, n := range names {
		v := pol[n].Candidate
		if v == "" {
			continue
		}
		if n == "docker-compose" { // older releases have version 1 under this name
			_, after, ok := strings.Cut(v, ":")
			if !ok {
				after = v
			}
			major, _, _ := strings.Cut(after, ".")
			if x, _ := strconv.Atoi(major); x < 2 {
				continue
			}
		}
		return n
	}
	return ""
}

func (i *install) Validate(ctx context.Context, env *operation.Env) error {
	v, err := look(ctx, env, false)
	switch {
	case err != nil:
		return err
	case v.Podman:
		return errors.New("Podman imitates Docker on this computer. Remove the package podman-docker first if you want Docker itself")
	case v.Snap:
		return errors.New("Docker is installed as a snap. Two of them would disturb each other")
	case v.Known && !v.Has("engine"):
		return errors.New("there is a Docker that did not come from a package. DAST does not replace it")
	}
	groups := map[string][]string{"engine": {"docker.io"}, "program": {"docker-cli"}, "compose": {"docker-compose-v2", "docker-compose"}, "buildx": {"docker-buildx"}}
	if strings.HasPrefix(v.Origin, "Docker's") {
		groups = map[string][]string{"compose": {"docker-compose-plugin"}, "buildx": {"docker-buildx-plugin"}}
	}
	var all, want []string
	for _, g := range groups {
		all = append(all, g...)
	}
	slices.Sort(all)
	pol, err := packages.APT{Run: env.Run, FS: env.FS}.Policies(ctx, all...)
	if err != nil {
		return err
	}
	for _, r := range []string{"engine", "program", "compose", "buildx"} {
		if v.Has(r) || groups[r] == nil || r == "compose" && !i.p.Compose || r == "buildx" && !i.p.Buildx {
			continue
		}
		n := candidate(pol, groups[r]...)
		// Where the program has no package of its own, docker.io contains it.
		if n == "" && r != "program" {
			return fmt.Errorf("the repositories offer no package for %s", map[string]string{"engine": "Docker", "compose": "Compose 2", "buildx": "Buildx"}[r])
		}
		if n != "" {
			want = append(want, n)
		}
	}
	if len(want) == 0 {
		return errors.New("everything is installed already")
	}
	i.Transaction = packages.NewChange(packages.ChangeParams{Action: packages.Install, Names: want, Missing: true})
	i.config = nil
	if slices.Contains(want, "docker.io") && len(v.Settings.entries) == 0 && v.Damaged == "" {
		used, err := ranges(ctx, env, nil)
		if err != nil {
			return err
		}
		var free []Pool
		if i.taken, free = hidden(used); len(i.taken) > 0 && len(free) > 0 {
			s, _ := v.Settings.with(Settings{Pools: free})
			i.config, i.pools = s.encode(), PoolWords(free)
		}
	}
	return i.Transaction.Validate(ctx, env)
}

func (i *install) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := i.Transaction.Plan(ctx, env)
	if err != nil || p.Nothing {
		return p, err
	}
	p.Warnings = append(p.Warnings,
		"whoever may use Docker controls this computer like root. DAST adds nobody to the group docker",
		"Docker changes the rules of the network. Ports that a container opens for everybody can be reached even if UFW or firewalld forbids them")
	if i.config != nil {
		for _, f := range []string{path.Dir(configPath), configPath} {
			if !env.FS.Exists(f) {
				p.Files = append(p.Files, operation.FileChange{Path: f, Action: "create"})
			}
		}
		if len(p.Files) == 0 {
			p.Files = []operation.FileChange{{Path: configPath, Action: "change"}}
		}
		for _, t := range i.taken {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s belongs to %s. Docker would not notice and could take it, so DAST tells Docker to use other addresses", t.Prefix, t.What))
		}
		p.Changes = append(p.Changes, operation.Change{Subject: "addresses for containers", Action: "set", Detail: i.pools})
		p.State = operation.Fingerprint(p.State, string(i.config))
	}
	return p, nil
}

func (i *install) Apply(ctx context.Context, env *operation.Env) error {
	if i.config != nil {
		if err := env.FS.MkdirAll(path.Dir(configPath), 0o755); err != nil {
			return err
		}
		if err := env.FS.WriteAtomic(configPath, i.config, fsx.Meta{Mode: 0o644}); err != nil {
			return err
		}
	}
	return i.Transaction.Apply(ctx, env)
}

func (i *install) Verify(ctx context.Context, env *operation.Env) error {
	if err := i.Transaction.Verify(ctx, env); err != nil {
		return err
	}
	if _, err := wait(ctx, env); err != nil {
		return fmt.Errorf("the packages are installed, but %w", err)
	}
	return nil
}

func (i *install) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	err := i.Transaction.Rollback(ctx, env, ref)
	if ref != "" {
		_, rerr := env.Backups.Restore(ref)
		err = errors.Join(err, rerr)
	}
	return err
}

// uninstall removes the packages. Images, containers and volumes stay.
type uninstall struct {
	packages.Transaction
	keep []string
}

func (*uninstall) ID() string { return RemoveID }

func (u *uninstall) Validate(ctx context.Context, env *operation.Env) error {
	v, err := look(ctx, env, false)
	if err != nil {
		return err
	}
	if len(v.Parts) == 0 {
		return errAbsent
	}
	if v.Known && v.Engine == nil && v.Service.Active != "inactive" && v.Service.Active != "failed" {
		return errors.New("Docker does not answer, so DAST cannot tell whether containers are running. Restart or stop it first")
	}
	var run []string
	for _, c := range v.Containers {
		if c.Running() {
			run = append(run, c.Name)
		}
	}
	if len(run) > 0 {
		return fmt.Errorf("these containers are running: %s. Stop them first; some would go on without anything to control them", strings.Join(run, ", "))
	}
	// Containers outlive a stopped daemon if live-restore is on.
	if v.Engine == nil && shims(env) {
		return errors.New("containers are still running without Docker. Start Docker and stop them first")
	}
	u.keep = nil
	if v.Engine != nil {
		u.keep = []string{fmt.Sprintf("%d containers, %d images and %d volumes", len(v.Containers), len(v.Images), len(v.Volumes))}
	}
	var names []string
	for _, p := range v.Parts {
		names = append(names, p.Package)
	}
	u.Transaction = packages.NewChange(packages.ChangeParams{Action: packages.Remove, Names: names})
	return u.Transaction.Validate(ctx, env)
}

// shims looks for the processes that hold running containers.
func shims(env *operation.Env) bool {
	for _, f := range env.FS.Glob("/proc/[0-9]*/comm") {
		if strings.HasPrefix(env.FS.ReadString(f), "containerd-shim") {
			return true
		}
	}
	return false
}

func (u *uninstall) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := u.Transaction.Plan(ctx, env)
	what := "images, containers and volumes"
	if len(u.keep) > 0 {
		what = u.keep[0]
	}
	p.Warnings = append(p.Warnings, what+" stay in "+root+" and are there again after a new installation. Settings stay in "+path.Dir(configPath),
		"purging the packages later deletes all of that, including the data in the volumes")
	return p, err
}

// --- containers while the daemon restarts

// kept is a container that should run again afterwards.
type kept struct {
	ID, Name string
	Paused   bool
}

type herd []kept

// gather sorts the running containers. Those that delete themselves when they
// stop cannot come back.
func gather(cs []Container) (h herd, lost []Container) {
	for _, c := range cs {
		switch {
		case !c.Running():
		case c.AutoRemove:
			lost = append(lost, c)
		default:
			h = append(h, kept{c.ID, c.Name, c.Status == "paused"})
		}
	}
	return
}

// bring starts those that did not come back by themselves.
func (h herd) bring(ctx context.Context, e *engine) error {
	var errs []error
	for _, k := range h {
		s, err := e.state(ctx, k.ID)
		if err == nil && s != "running" && s != "paused" && s != "restarting" {
			err = e.call(ctx, "POST", "/containers/"+k.ID+"/start", nil, nil, nil)
		}
		if err == nil && k.Paused && s != "paused" {
			err = e.call(ctx, "POST", "/containers/"+k.ID+"/pause", nil, nil, nil)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s does not run again: %w", k.Name, err))
		}
	}
	return errors.Join(errs...)
}

// check tells which of them do not run.
func (h herd) check(ctx context.Context, e *engine) error {
	var down []string
	for _, k := range h {
		s, err := e.state(ctx, k.ID)
		if err != nil {
			return err
		}
		if want := map[bool]string{true: "paused", false: "running"}[k.Paused]; s != want && s != "restarting" {
			down = append(down, k.Name+" ("+s+")")
		}
	}
	if len(down) > 0 {
		return fmt.Errorf("these containers do not run as before: %s", strings.Join(down, ", "))
	}
	return nil
}

func (h herd) names() string {
	var out []string
	for _, k := range h {
		out = append(out, k.Name)
	}
	return strings.Join(out, ", ")
}

// state asks for the state of one container.
func (e *engine) state(ctx context.Context, id string) (string, error) {
	var r struct{ State struct{ Status string } }
	err := e.get(ctx, "/containers/"+id+"/json", nil, &r)
	return r.State.Status, err
}

// interruption describes what a stop of the daemon does to the containers. It
// returns the text to type if something is lost for good.
func interruption(p *operation.Plan, cs []Container, again bool) (phrase string) {
	for _, c := range cs {
		if !c.Running() {
			if again && c.Restart == "always" && c.Status == "exited" {
				p.Changes = append(p.Changes, operation.Change{Subject: "container " + c.Name, Action: "starts", Detail: "its restart policy is always, although it is stopped now"})
			}
			continue
		}
		x := operation.Change{Subject: "container " + c.Name, Action: "stops", Detail: "starts again with Docker by itself"}
		switch {
		case c.AutoRemove:
			x.Action, x.Detail = "stops and is deleted", "it was made to delete itself, with "+lossWords(c)
			phrase = "STOP DOCKER"
		case !c.Returns() && again:
			x.Detail = "DAST starts it again"
		case !c.Returns():
			x.Detail = "stays stopped until somebody starts it"
		}
		p.Changes = append(p.Changes, x)
		if t := memoryOnly(c); t != "" && !c.AutoRemove {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s loses what it keeps only in memory: %s", c.Name, t))
		}
	}
	return
}

// memoryOnly lists directories whose content ends with the programs.
func memoryOnly(c Container) string {
	var out []string
	for _, m := range c.Mounts {
		if m.Type == "tmpfs" {
			out = append(out, m.Target)
		}
	}
	return strings.Join(out, ", ")
}

// lossWords names what goes with a container that deletes itself.
func lossWords(c Container) string {
	s := "all changes inside it and its log"
	for _, m := range c.Anonymous() {
		s += ", and the data in " + m.Target + " (unnamed volume " + short(m.Name) + ")"
	}
	return s
}

// --- daemon

// ServiceParams says what to do with the daemon.
type ServiceParams struct {
	Action string `json:"action"` // as in package services
}

type daemon struct {
	p      ServiceParams
	level  operation.Level
	before View
	herd   herd
	phrase string
}

func (*daemon) ID() string               { return ServiceID }
func (d *daemon) Level() operation.Level { return d.level }

func (d *daemon) Validate(ctx context.Context, env *operation.Env) (err error) {
	if !slices.Contains([]string{services.Start, services.Stop, services.Restart, services.Enable, services.Disable}, d.p.Action) {
		return fmt.Errorf("unknown action %q", d.p.Action)
	}
	if d.before, err = look(ctx, env, false); err != nil {
		return err
	}
	switch {
	case d.before.Podman:
		return errPodman
	case !d.before.Known:
		return errAbsent
	case d.before.Service.Startup == "masked":
		return errors.New("Docker is masked, which means an administrator blocked it on purpose")
	}
	return nil
}

// unitNames are handled together: a service without its socket would be started
// again by the next connection.
func unitNames(env *operation.Env) []string {
	if env.FS.Exists("/run/systemd/system") {
		return []string{"docker.socket", "docker.service"}
	}
	return []string{"docker"}
}

// control runs an action for the service and the socket.
func control(ctx context.Context, env *operation.Env, action string) error {
	m, n := services.New(env.Run, env.FS), unitNames(env)
	if len(n) > 1 && (action == services.Start || action == services.Restart) {
		// Three starts within a minute are allowed. Without this the next
		// one, perhaps the one that undoes a change, would be refused.
		_ = m.Do(ctx, "reset-failed", n...)
	}
	return m.Do(ctx, action, n...)
}

func (d *daemon) enabled() bool {
	return d.before.Service.Startup == "enabled" || d.before.Service.Startup == "enabled-runtime"
}

func (d *daemon) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	v, s := d.before, d.before.Service
	on := s.Running() || s.Socket
	p := operation.Plan{Commands: []string{services.New(env.Run, env.FS).Command(d.p.Action, unitNames(env)...)}}
	p.Summary = map[string]string{services.Start: "Start Docker", services.Stop: "Stop Docker", services.Restart: "Restart Docker",
		services.Enable: "Start Docker with the computer", services.Disable: "No longer start Docker with the computer"}[d.p.Action]
	d.level, d.phrase = operation.Reversible, ""
	var lost []Container
	d.herd, lost = gather(v.Containers)
	state := []string{s.Active, s.Startup, strconv.FormatBool(s.Socket)}
	for _, c := range v.Containers {
		state = append(state, c.ID, strconv.FormatBool(c.Running()), c.Restart, strconv.FormatBool(c.AutoRemove))
	}
	p.State = operation.Fingerprint(state...)
	p.Undo = "Docker returns to its present state, and the containers that run now are started again"
	switch d.p.Action {
	case services.Start:
		p.Nothing = s.Running()
		p.Changes = []operation.Change{{Subject: "Docker", Action: "start"}}
		p.Warnings = []string{"containers whose restart policy asks for it start as well"}
	case services.Enable, services.Disable:
		p.Nothing = d.enabled() == (d.p.Action == services.Enable)
		p.Changes = []operation.Change{{Subject: "Docker", Action: d.p.Action, Detail: "now " + s.Startup}}
		p.Undo = "the old choice returns"
		if d.p.Action == services.Disable {
			p.Warnings = []string{"after the next start of the computer no container runs until somebody starts Docker"}
		}
	default:
		p.Nothing = d.p.Action == services.Stop && !on
		p.Changes = []operation.Change{{Subject: "Docker", Action: d.p.Action}}
		live := v.Engine != nil && v.Engine.LiveRestore
		switch {
		case v.Engine == nil && s.Running():
			d.phrase = "STOP DOCKER"
			p.Warnings = append(p.Warnings, "Docker does not answer, so DAST cannot say which containers are running. They may stop, and some may not come back")
		case live && d.p.Action == services.Stop:
			p.Warnings = append(p.Warnings, "the running containers go on without Docker, but nobody can control them until it starts again")
		case !live:
			d.phrase = interruption(&p, v.Containers, d.p.Action == services.Restart)
		}
		if d.p.Action == services.Restart {
			p.Undo, p.NoUndo = "", "a restart interrupts what the containers are doing"
			if live {
				p.NoUndo = "the containers go on, but running work of Docker itself is interrupted"
			}
		} else if len(lost) > 0 {
			p.Undo, p.NoUndo = "", "containers that delete themselves do not come back"
		}
	}
	if d.phrase != "" {
		d.level, p.Phrase = operation.Destructive, d.phrase
	}
	return p, nil
}

func (d *daemon) Apply(ctx context.Context, env *operation.Env) error {
	if err := control(ctx, env, d.p.Action); err != nil {
		return err
	}
	if d.p.Action != services.Start && d.p.Action != services.Restart {
		return nil
	}
	e, err := wait(ctx, env)
	if err != nil {
		return err
	}
	return d.herd.bring(ctx, e)
}

func (d *daemon) Verify(ctx context.Context, env *operation.Env) error {
	svc, sock, err := units(ctx, env)
	if err != nil {
		return err
	}
	switch d.p.Action {
	case services.Stop:
		if svc.Running() || sock.Running() {
			return errors.New("Docker is still active")
		}
	case services.Enable, services.Disable:
		if svc.Enabled() != (d.p.Action == services.Enable) || sock.Known() && sock.Enabled() != (d.p.Action == services.Enable) {
			return fmt.Errorf("Docker is still %s", svc.Startup)
		}
	default:
		e, err := connect(ctx, env)
		if err != nil {
			return err
		}
		time.Sleep(settle)
		return d.herd.check(ctx, e)
	}
	return nil
}

func (d *daemon) back(ctx context.Context, env *operation.Env) error {
	switch d.p.Action {
	case services.Enable:
		return control(ctx, env, services.Disable)
	case services.Disable:
		return control(ctx, env, services.Enable)
	case services.Start:
		return control(ctx, env, services.Stop)
	}
	if !d.before.Service.Running() {
		return nil
	}
	if err := control(ctx, env, services.Start); err != nil {
		return err
	}
	e, err := wait(ctx, env)
	if err != nil {
		return err
	}
	return d.herd.bring(ctx, e)
}

func (d *daemon) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	return d.back(ctx, env)
}

// VerifyUndo implements operation.UndoVerifier.
func (d *daemon) VerifyUndo(ctx context.Context, env *operation.Env) error {
	svc, _, err := units(ctx, env)
	if err != nil {
		return err
	}
	if svc.Running() != d.before.Service.Running() || svc.Enabled() != d.enabled() {
		return fmt.Errorf("Docker is %s and %s", svc.Active, svc.Startup)
	}
	if !svc.Running() || len(d.herd) == 0 {
		return nil
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	return d.herd.check(ctx, e)
}

// Report implements operation.Reporter.
func (d *daemon) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	return report(ctx, env, d.herd)
}

func report(ctx context.Context, env *operation.Env, h herd) (done, missing []string, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		missing = []string{"Docker does not run: " + err.Error()}
		if len(h) > 0 {
			missing = append(missing, "these containers may be stopped: "+h.names())
		}
		return nil, missing, nil
	}
	done = []string{"Docker runs"}
	for _, k := range h {
		if err := (herd{k}).check(ctx, e); err != nil {
			missing = append(missing, "container "+k.Name+" does not run as before")
		} else {
			done = append(done, "container "+k.Name+" runs")
		}
	}
	return done, missing, nil
}

// --- settings

type configure struct {
	p       Settings
	level   operation.Level
	before  View
	next    Settings
	herd    herd
	restart bool
	online  bool // the daemon runs and has to follow
	soft    bool // containers go on
	begun   bool // the daemon was told about the new file
}

func (*configure) ID() string               { return SettingsID }
func (c *configure) Level() operation.Level { return c.level }

func (c *configure) Validate(ctx context.Context, env *operation.Env) (err error) {
	p := c.p
	if len(p.Others) > 0 {
		return errors.New("these settings cannot be changed here")
	}
	if p.LogSize < 0 || p.LogSize > 10000 || p.LogSize > 0 && (p.LogFiles < 1 || p.LogFiles > 100) || p.LogSize == 0 && p.LogFiles != 0 {
		return errors.New("choose a size of at most 10000 MiB and 1 to 100 files for the logs")
	}
	if len(p.DNS) > 5 || len(p.Pools) > 20 {
		return errors.New("too many entries")
	}
	for _, d := range p.DNS {
		if err := ValidDNS(d); err != nil {
			return err
		}
	}
	for i, l := range p.Pools {
		if err := l.valid(); err != nil {
			return err
		}
		a, _ := parsePool(l.Base)
		for _, x := range p.Pools[:i] {
			if b, _ := parsePool(x.Base); a.Overlaps(b) {
				return fmt.Errorf("%s and %s overlap", x.Base, l.Base)
			}
		}
	}
	if c.before, err = look(ctx, env, false); err != nil {
		return err
	}
	switch v := c.before; {
	case v.Podman:
		return errPodman
	case !v.Known:
		return errAbsent
	case v.Damaged != "":
		return errors.New(v.Damaged)
	case v.Service.Running() && v.Engine == nil:
		return fmt.Errorf("DAST cannot see which containers are running, so it does not change the settings: %s", v.Trouble)
	case (p.LogSize != v.Settings.LogSize || p.LogFiles != v.Settings.LogFiles) && v.Settings.driver != "" && v.Settings.driver != "json-file" && v.Settings.driver != "local":
		return fmt.Errorf("Docker gives the logs to %s, which has limits of its own", v.Settings.driver)
	case p.LiveRestore && v.Engine != nil && v.Engine.Swarm:
		return errors.New("containers cannot go on while Docker restarts if this computer is part of a swarm")
	}
	return nil
}

func (c *configure) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	v := c.before
	p := operation.Plan{Summary: "Change the settings of Docker"}
	c.next, p.Changes = v.Settings.with(c.p)
	if len(p.Changes) == 0 {
		p.Nothing = true
		return p, nil
	}
	if !slices.Equal(c.p.Pools, v.Settings.Pools) && len(c.p.Pools) > 0 {
		used, err := ranges(ctx, env, nil)
		if err != nil {
			return p, err
		}
		for _, l := range c.p.Pools {
			b, _ := parsePool(l.Base)
			if u, hit := conflict(b, used); hit {
				return p, fmt.Errorf("%s cannot be used for containers: %s belongs to %s", l.Base, u.Prefix, u.What)
			}
		}
		p.Warnings = append(p.Warnings, "networks that exist already keep their addresses")
	}
	for _, f := range []string{path.Dir(configPath), configPath} {
		if f == configPath && v.Settings.exists {
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "change"})
		} else if !env.FS.Exists(f) {
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "create"})
		}
	}
	if len(v.Settings.Others) > 0 {
		p.Warnings = append(p.Warnings, "these settings stay as they are: "+strings.Join(v.Settings.Others, ", "))
	}
	if c.p.LogSize != v.Settings.LogSize || c.p.LogFiles != v.Settings.LogFiles {
		p.Warnings = append(p.Warnings, "containers that exist already keep their old limit for logs. It changes when they are created again")
	}
	onlyLive := len(p.Changes) == 1 && c.p.LiveRestore != v.Settings.LiveRestore
	systemd := env.FS.Exists("/run/systemd/system")
	c.online = v.Service.Running()
	c.restart = c.online && !(onlyLive && systemd)
	// Switched on first, it protects the containers from the restart that
	// the other settings need.
	c.soft = c.p.LiveRestore && (v.Settings.LiveRestore || systemd)
	var lost []Container
	c.herd, lost = gather(v.Containers)
	state := []string{v.Settings.text, strconv.FormatBool(c.online)}
	for _, x := range v.Containers {
		state = append(state, x.ID, strconv.FormatBool(x.Running()), x.Restart)
	}
	p.State = operation.Fingerprint(state...)
	c.level = operation.Reversible
	p.Undo = "the old file returns, Docker restarts, and the containers that run now are started again"
	m := services.New(env.Run, env.FS)
	switch {
	case !c.online:
		p.Undo = "the old file returns"
		p.Warnings = append(p.Warnings, "Docker does not run. The settings count from its next start")
	case !c.restart:
		p.Commands = []string{m.Command("reload", "docker")}
		p.Warnings = append(p.Warnings, "Docker reads this setting without a restart. No container stops")
	case c.soft:
		p.Commands = []string{m.Command(services.Restart, unitNames(env)...)}
		p.Warnings = append(p.Warnings, "Docker restarts. The running containers go on")
	default:
		p.Commands = []string{m.Command(services.Restart, unitNames(env)...)}
		if s := interruption(&p, v.Containers, true); s != "" {
			c.level, p.Phrase = operation.Destructive, s
		}
		if len(lost) > 0 {
			p.Undo += ", except those that delete themselves"
		}
	}
	return p, nil
}

// activate makes the daemon use the file as it is now.
func (c *configure) activate(ctx context.Context, env *operation.Env, live bool) error {
	if !c.online {
		return nil
	}
	c.begun = true
	m := services.New(env.Run, env.FS)
	e, err := connect(ctx, env)
	if err == nil && env.FS.Exists("/run/systemd/system") && (live || !c.restart) {
		if err := m.Do(ctx, "reload", "docker"); err != nil {
			return err
		}
		for range 20 {
			if i, err := e.info(ctx); err != nil {
				return err
			} else if i.LiveRestore == live {
				break
			}
			time.Sleep(pause)
		}
	}
	if c.restart || err != nil {
		if err := control(ctx, env, services.Restart); err != nil {
			return err
		}
		if e, err = wait(ctx, env); err != nil {
			return err
		}
	}
	return c.herd.bring(ctx, e)
}

func (c *configure) Apply(ctx context.Context, env *operation.Env) error {
	data := c.next.encode()
	if err := validate(ctx, env, data); err != nil {
		return err
	}
	if err := env.FS.MkdirAll(path.Dir(configPath), 0o755); err != nil {
		return err
	}
	meta := fsx.Meta{Mode: 0o644}
	if c.before.Settings.exists {
		var err error
		if meta, err = env.FS.MetaOf(configPath); err != nil {
			return err
		}
	}
	if err := env.FS.WriteAtomic(configPath, data, meta); err != nil {
		return err
	}
	return c.activate(ctx, env, c.p.LiveRestore)
}

func (c *configure) Verify(ctx context.Context, env *operation.Env) error {
	s, err := readSettings(env.FS)
	if err != nil {
		return err
	}
	if _, left := s.with(c.p); len(left) > 0 {
		return fmt.Errorf("the file does not have the new settings (%s)", left[0].Subject)
	}
	if !c.online {
		return nil
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	i, err := e.info(ctx)
	if err != nil {
		return err
	}
	if i.LiveRestore != c.p.LiveRestore {
		return errors.New("Docker did not take over the new settings")
	}
	time.Sleep(settle)
	return c.herd.check(ctx, e)
}

func (c *configure) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	if _, err := env.Backups.Restore(ref); err != nil || !c.begun {
		return err
	}
	return c.activate(ctx, env, c.before.Settings.LiveRestore)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *configure) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if !c.online {
		return nil
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	return c.herd.check(ctx, e)
}

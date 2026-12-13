package docker

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
)

// Actions for a container.
const (
	Start   = "start"
	Stop    = "stop"
	Restart = "restart"
	Pause   = "pause"
	Resume  = "resume"
	Remove  = "remove"
)

// ActionParams says what to do with a container.
type ActionParams struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	// Volumes also deletes the volumes without a name, with Remove.
	Volumes bool `json:"volumes,omitempty"`
}

type action struct {
	p       ActionParams
	level   operation.Level
	c       Container
	changed int
}

func (*action) ID() string               { return ActionID }
func (a *action) Level() operation.Level { return a.level }

func (a *action) Validate(ctx context.Context, env *operation.Env) error {
	if err := (IDParams{a.p.ID}).check(); err != nil {
		return err
	}
	if !slices.Contains([]string{Start, Stop, Restart, Pause, Resume, Remove}, a.p.Action) {
		return fmt.Errorf("unknown action %q", a.p.Action)
	}
	e, c, err := find(ctx, env, a.p.ID)
	if err != nil {
		return err
	}
	a.c = c
	s := c.Status
	switch a.p.Action {
	case Start:
		if s == "paused" {
			return errors.New("the container is paused; resume it instead")
		}
		if s == "dead" || s == "removing" {
			return errors.New("the container is broken or being removed, so it cannot start")
		}
	case Pause, Resume:
		if s != "running" && s != "paused" {
			return errors.New("the container does not run")
		}
	case Remove:
		if c.Running() {
			return errors.New("the container is running. Stop it first")
		}
		if a.changed, err = e.changes(ctx, c.ID); err != nil {
			return fmt.Errorf("DAST cannot tell what would be lost: %w", err)
		}
	}
	return nil
}

func (a *action) Plan(_ context.Context, _ *operation.Env) (operation.Plan, error) {
	c := a.c
	verb := map[string]string{Start: "Start", Stop: "Stop", Restart: "Restart", Pause: "Pause", Resume: "Resume", Remove: "Remove"}[a.p.Action]
	p := operation.Plan{Summary: verb + " the container " + c.Name, State: stateOf(c),
		Changes: []operation.Change{{Subject: "container " + c.Name, Action: a.p.Action, Detail: "from " + c.Image + ", now " + c.Status}}}
	a.level = operation.Reversible
	ending := func() {
		if c.StopSeconds < 0 {
			p.Warnings = append(p.Warnings, "it may take as long as it wants to end. DAST ends it by force after 10 minutes")
		} else {
			p.Warnings = append(p.Warnings, fmt.Sprintf("its programs are asked to end, and ended by force after %d seconds", c.StopSeconds))
		}
		if t := memoryOnly(c); t != "" {
			p.Warnings = append(p.Warnings, "what it keeps only in memory is lost: "+t)
		}
	}
	switch a.p.Action {
	case Start:
		p.Nothing = c.Running()
		p.Undo = "it is stopped again"
		for _, x := range c.Points {
			p.Warnings = append(p.Warnings, x.Text)
		}
		for _, x := range c.Ports {
			if who, all := x.Reach(0); all {
				p.Warnings = append(p.Warnings, fmt.Sprintf("port %d opens for %s", x.Host, who))
			}
		}
	case Stop:
		p.Nothing = !c.Running()
		ending()
		p.Undo = "it is started again"
		if c.Returns() {
			p.Warnings = append(p.Warnings, "restart policy "+RestartWords(c.Restart))
		}
		if c.AutoRemove {
			a.level, p.Phrase, p.Undo, p.NoUndo = operation.Destructive, c.Name, "", "this container deletes itself when it ends"
			p.Changes = append(p.Changes, operation.Change{Subject: "container " + c.Name, Action: "is deleted", Detail: lossWords(c)})
		}
	case Restart:
		p.NoUndo = "a restart interrupts what the container is doing"
		if c.Running() {
			ending()
		}
	case Pause:
		p.Nothing, p.Undo = c.Status == "paused", "it is resumed"
		p.Warnings = []string{"its programs stand still and answer nobody, but stay in memory"}
	case Resume:
		p.Nothing, p.Undo = c.Status == "running", "it is paused again"
	case Remove:
		a.level, p.Phrase = operation.Destructive, c.Name
		p.NoUndo = "the container, its log and what was changed inside it are deleted"
		p.State = operation.Fingerprint(p.State, strconv.Itoa(a.changed))
		if a.changed > 0 {
			p.Changes = append(p.Changes, operation.Change{Subject: "files changed inside it", Action: "delete", Detail: fmt.Sprintf("%d files or directories differ from the image", a.changed)})
		}
		for _, m := range c.Mounts {
			switch {
			case m.Type == "volume" && m.Anonymous && a.p.Volumes:
				p.Changes = append(p.Changes, operation.Change{Subject: "unnamed volume " + short(m.Name), Action: "delete", Detail: "with all data of " + m.Target})
			case m.Type == "volume":
				p.Changes = append(p.Changes, operation.Change{Subject: "volume " + shortVolume(m), Action: "stays", Detail: "with the data of " + m.Target})
			case m.Type == "bind":
				p.Changes = append(p.Changes, operation.Change{Subject: m.Source, Action: "stays", Detail: "it belongs to this computer"})
			}
		}
		if c.Project != "" {
			p.Warnings = append(p.Warnings, "it belongs to the Compose project "+c.Project+", which makes a new one at its next start")
		}
	}
	return p, nil
}

func shortVolume(m Mount) string {
	if m.Anonymous {
		return short(m.Name) + " (without a name)"
	}
	return m.Name
}

// do sends an action and waits as long as the container may take to end.
func (e *engine) do(ctx context.Context, c Container, action string) error {
	q, wait := url.Values{}, time.Duration(c.StopSeconds)*time.Second
	if c.StopSeconds < 0 {
		q.Set("t", "600")
		wait = 10 * time.Minute
	}
	if action == Resume {
		action = "unpause"
	}
	ctx, cancel := context.WithTimeout(ctx, wait+time.Minute)
	defer cancel()
	return e.call(ctx, "POST", "/containers/"+c.ID+"/"+action, q, nil, nil)
}

func (a *action) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if a.p.Action != Remove {
		return e.do(ctx, a.c, a.p.Action)
	}
	q := url.Values{}
	if a.p.Volumes {
		q.Set("v", "1")
	}
	return e.call(ctx, "DELETE", "/containers/"+a.c.ID, q, nil, nil)
}

func (a *action) Verify(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if a.p.Action == Start || a.p.Action == Restart {
		// Each start by hand sets the number of restarts to 0.
		return e.lasting(ctx, a.c.ID, 0)
	}
	s, err := e.state(ctx, a.c.ID)
	if a.p.Action == Remove || a.p.Action == Stop && a.c.AutoRemove {
		for range 20 {
			if err != nil || a.p.Action == Remove {
				break
			}
			time.Sleep(pause) // it deletes itself a moment later
			_, err = e.state(ctx, a.c.ID)
		}
		if err == nil {
			err = errors.New("the container is still there")
		} else if notFound(err) {
			err = nil
		}
		return err
	}
	if err != nil {
		return err
	}
	want := map[string]string{Pause: "paused", Resume: "running"}[a.p.Action]
	if want != "" && s != want || want == "" && (Container{Status: s}).Running() {
		return fmt.Errorf("the container is %s", s)
	}
	return nil
}

func (a *action) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	s, err := e.state(ctx, a.c.ID)
	if err != nil || s == a.c.Status {
		return err
	}
	now := Container{Status: s}
	switch a.p.Action {
	case Start:
		return e.do(ctx, a.c, Stop)
	case Pause:
		return e.do(ctx, a.c, Resume)
	case Resume:
		return e.do(ctx, a.c, Pause)
	}
	if !now.Running() {
		if err := e.do(ctx, a.c, Start); err != nil {
			return err
		}
	}
	if a.c.Status == "paused" && s != "paused" {
		return e.do(ctx, a.c, Pause)
	}
	return nil
}

// VerifyUndo implements operation.UndoVerifier.
func (a *action) VerifyUndo(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	s, err := e.state(ctx, a.c.ID)
	if err == nil && ((Container{Status: s}).Running() != a.c.Running() || (s == "paused") != (a.c.Status == "paused")) {
		err = fmt.Errorf("the container is %s", s)
	}
	return err
}

// Report implements operation.Reporter.
func (a *action) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	s, err := e.state(ctx, a.c.ID)
	if notFound(err) {
		return []string{"the container is gone"}, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, []string{"the container " + a.c.Name + " is " + s}, nil
}

// --- rename

// RenameParams gives a container a new name.
type RenameParams struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type rename struct {
	p RenameParams
	c Container
}

func (*rename) ID() string             { return RenameID }
func (*rename) Level() operation.Level { return operation.Reversible }

func (r *rename) Validate(ctx context.Context, env *operation.Env) (err error) {
	if err := (IDParams{r.p.ID}).check(); err != nil {
		return err
	}
	if err := ValidName(r.p.Name); err != nil {
		return err
	}
	_, r.c, err = find(ctx, env, r.p.ID)
	return err
}

func (r *rename) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Rename the container " + r.c.Name, State: stateOf(r.c), Undo: "the old name returns", Nothing: r.c.Name == r.p.Name,
		Changes:  []operation.Change{{Subject: "container " + r.c.Name, Action: "rename", Detail: "to " + r.p.Name}},
		Warnings: []string{"other containers that look for it by its old name no longer find it"}}
	if r.c.Project != "" {
		p.Warnings = append(p.Warnings, "it belongs to the Compose project "+r.c.Project+". Compose still finds it, but may give it the old name again")
	}
	return p, nil
}

func (r *rename) to(ctx context.Context, env *operation.Env, name string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if s, err := e.current(ctx, r.c.ID); err != nil || s.Name == "/"+name {
		return err
	}
	return e.call(ctx, "POST", "/containers/"+r.c.ID+"/rename", url.Values{"name": {name}}, nil, nil)
}

func (r *rename) is(ctx context.Context, env *operation.Env, name string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	s, err := e.current(ctx, r.c.ID)
	if err == nil && s.Name != "/"+name {
		err = fmt.Errorf("the container is called %s", strings.TrimPrefix(s.Name, "/"))
	}
	return err
}

func (r *rename) Apply(ctx context.Context, env *operation.Env) error {
	return r.to(ctx, env, r.p.Name)
}
func (r *rename) Verify(ctx context.Context, env *operation.Env) error {
	return r.is(ctx, env, r.p.Name)
}
func (r *rename) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	return r.to(ctx, env, r.c.Name)
}

// VerifyUndo implements operation.UndoVerifier.
func (r *rename) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return r.is(ctx, env, r.c.Name)
}

// --- restart policy and limits

// UpdateParams are the settings that can change without a new container.
type UpdateParams struct {
	ID      string `json:"id"`
	Restart string `json:"restart"`
	// Memory is in bytes, CPUs in billionths. 0 means no limit.
	Memory int64 `json:"memory,omitempty"`
	CPUs   int64 `json:"cpus,omitempty"`
}

type update struct {
	p UpdateParams
	c Container
}

func (*update) ID() string             { return UpdateID }
func (*update) Level() operation.Level { return operation.Reversible }

func (u *update) Validate(ctx context.Context, env *operation.Env) error {
	p := u.p
	if err := (IDParams{p.ID}).check(); err != nil {
		return err
	}
	if !slices.Contains(Policies, p.Restart) {
		return fmt.Errorf("unknown restart policy %q", p.Restart)
	}
	e, c, err := find(ctx, env, p.ID)
	if err != nil {
		return err
	}
	u.c = c
	i, err := e.info(ctx)
	if err != nil {
		return err
	}
	switch {
	case p.Memory == 0 && c.Memory != 0, p.CPUs == 0 && c.CPUs != 0:
		return errors.New("Docker can change a limit, but not remove it. Create the container again without it")
	case c.AutoRemove && p.Restart != "no":
		return errors.New("this container deletes itself when it ends, so it cannot start again by itself")
	}
	if err := validLimits(p.Memory, p.CPUs, i); err != nil {
		return err
	}
	if p.Memory != c.Memory && c.Status == "running" {
		s, err := e.usage(ctx, c.ID)
		if err != nil {
			return fmt.Errorf("DAST cannot tell how much memory the container uses: %w", err)
		}
		if uint64(p.Memory) < s.Memory+s.Memory/10 {
			return fmt.Errorf("the container uses %d MiB now. With a limit of %d MiB it would be ended by force", s.Memory>>20, p.Memory>>20)
		}
	}
	return nil
}

func (u *update) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	c, n := u.c, u.p
	p := operation.Plan{Summary: "Change the container " + c.Name, State: stateOf(c), Undo: "the old values return"}
	note := func(what, from, to string) {
		p.Changes = append(p.Changes, operation.Change{Subject: what, Action: "change", Detail: from + " -> " + to})
	}
	old := c.Restart
	if old == "" {
		old = "no"
	}
	if n.Restart != old {
		note("start by itself", old, RestartWords(n.Restart))
	}
	if n.Memory != c.Memory {
		from := "no limit"
		if c.Memory > 0 {
			from = fmt.Sprintf("%d MiB", c.Memory>>20)
		}
		note("memory", from, fmt.Sprintf("%d MiB", n.Memory>>20))
		p.Warnings = append(p.Warnings, "programs that need more memory than that are ended by force")
	}
	if n.CPUs != c.CPUs {
		from := "no limit"
		if c.CPUs > 0 {
			from = CPUs(c.CPUs)
		}
		note("processors", from, CPUs(n.CPUs))
	}
	if n.Memory != c.Memory && c.Memory == 0 || n.CPUs != c.CPUs && c.CPUs == 0 {
		p.Undo, p.NoUndo = "", "Docker can change a limit, but not remove it from an existing container"
	}
	if c.Project != "" {
		p.Warnings = append(p.Warnings, "it belongs to the Compose project "+c.Project+", whose file does not change with it")
	}
	p.Nothing = len(p.Changes) == 0
	return p, nil
}

func (u *update) set(ctx context.Context, env *operation.Env, restart string, retries int, memory, swap, cpus int64) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	b := map[string]any{"RestartPolicy": map[string]any{"Name": restart, "MaximumRetryCount": retries}}
	if memory > 0 {
		b["Memory"], b["MemorySwap"] = memory, swap
	}
	if cpus > 0 {
		b["NanoCpus"] = cpus
	}
	return e.call(ctx, "POST", "/containers/"+u.c.ID+"/update", nil, b, nil)
}

func (u *update) Apply(ctx context.Context, env *operation.Env) error {
	p, c := u.p, u.c
	retries := 0
	if p.Restart == c.Restart {
		retries = c.Retries
	}
	// Memory and swap space together are a second limit. It keeps its
	// distance, or gets the one that Docker uses for new containers.
	swap := 2 * p.Memory
	if c.Swap < 0 {
		swap = -1
	} else if c.Memory > 0 && c.Swap >= c.Memory {
		swap = p.Memory + c.Swap - c.Memory
	}
	mem, cpus := p.Memory, p.CPUs
	if mem == c.Memory {
		mem = 0
	}
	if cpus == c.CPUs {
		cpus = 0
	}
	return u.set(ctx, env, p.Restart, retries, mem, swap, cpus)
}

func (u *update) is(ctx context.Context, env *operation.Env, restart string, memory, cpus int64) (wrong []string, err error) {
	_, c, err := find(ctx, env, u.c.ID)
	if err != nil {
		return nil, err
	}
	if c.Restart != restart && !(c.Restart == "" && restart == "no") {
		wrong = append(wrong, "restart policy")
	}
	if c.Memory != memory {
		wrong = append(wrong, "memory")
	}
	if c.CPUs != cpus {
		wrong = append(wrong, "processors")
	}
	if c.Running() != u.c.Running() {
		wrong = append(wrong, "the container is "+c.Status)
	}
	return
}

func (u *update) Verify(ctx context.Context, env *operation.Env) error {
	w, err := u.is(ctx, env, u.p.Restart, u.p.Memory, u.p.CPUs)
	if err == nil && len(w) > 0 {
		err = errors.New("not as wanted: " + strings.Join(w, ", "))
	}
	return err
}

func (u *update) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	restart := u.c.Restart
	if restart == "" {
		restart = "no"
	}
	cpus := u.c.CPUs
	if cpus == u.p.CPUs {
		cpus = 0 // it may have been set in another way, as a share of time
	}
	return u.set(ctx, env, restart, u.c.Retries, u.c.Memory, u.c.Swap, cpus)
}

// VerifyUndo implements operation.UndoVerifier.
func (u *update) VerifyUndo(ctx context.Context, env *operation.Env) error {
	w, err := u.is(ctx, env, u.c.Restart, u.c.Memory, u.c.CPUs)
	if err == nil && len(w) > 0 {
		err = errors.New("not as before: " + strings.Join(w, ", "))
	}
	return err
}

// Report implements operation.Reporter.
func (u *update) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	missing, err = u.is(ctx, env, u.p.Restart, u.p.Memory, u.p.CPUs)
	return nil, missing, err
}

package patterns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Operation IDs.
const (
	InstallID = "patterns.install"
	RemoveID  = "patterns.remove"
	SaveID    = "patterns.save"
	DeleteID  = "patterns.delete"
)

// Params selects a pattern and some of its packages: optional ones to
// install, or the ones to remove.
type Params struct {
	ID         string   `json:"id"`
	Packages   []string `json:"packages,omitempty"`
	Recommends bool     `json:"recommends,omitempty"`
}

// apply installs or removes a pattern. The package transaction does the work;
// this adds what is special about patterns.
type apply struct {
	packages.Transaction
	id  string
	p   Params
	def Definition
	// keep lists packages another pattern uses.
	keep []string
}

func newInstall(p Params) operation.Operation {
	return &apply{Transaction: packages.NewChange(packages.ChangeParams{}), id: InstallID, p: p}
}
func newRemove(p Params) operation.Operation {
	return &apply{Transaction: packages.NewChange(packages.ChangeParams{}), id: RemoveID, p: p}
}

func (a *apply) ID() string { return a.id }

func (a *apply) Validate(ctx context.Context, env *operation.Env) error {
	defs, _ := Load(env.FS) // a damaged file only matters if it is the chosen one
	all, err := Resolve(ctx, packages.APT{Run: env.Run, FS: env.FS}, defs...)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(s Status) bool { return s.ID == a.p.ID })
	if i < 0 {
		return fmt.Errorf("there is no usable pattern %q", a.p.ID)
	}
	s := all[i]
	a.def = s.Definition
	c := packages.ChangeParams{Action: packages.Install, Recommends: a.p.Recommends}
	if a.id == InstallID {
		c.Names, err = a.toInstall(ctx, env, s)
	} else {
		c.Action = packages.Remove
		c.Names, err = a.toRemove(all)
	}
	if err != nil {
		return err
	}
	a.Transaction = packages.NewChange(c)
	return a.Transaction.Validate(ctx, env)
}

func (a *apply) toInstall(ctx context.Context, env *operation.Env, s Status) ([]string, error) {
	if m := s.Missing(); len(m) > 0 {
		return nil, fmt.Errorf("not available from the configured repositories: %s", strings.Join(m, ", "))
	}
	if want := s.Requirements.Architectures; len(want) > 0 {
		r, err := env.Run.Run(ctx, execx.Cmd{Name: "dpkg", Args: []string{"--print-architecture"}})
		if err != nil {
			return nil, err
		}
		if arch := strings.TrimSpace(r.Stdout); !slices.Contains(want, arch) {
			return nil, fmt.Errorf("this pattern does not support the architecture %s", arch)
		}
	}
	if len(s.Conflicts) > 0 {
		have, err := packages.APT{Run: env.Run, FS: env.FS}.Installed(ctx)
		if err != nil {
			return nil, err
		}
		for _, n := range s.Conflicts {
			if have[n].Ready() {
				return nil, fmt.Errorf("%s is installed and conflicts with this pattern; remove it first if you want to change", n)
			}
		}
	}
	var names []string
	for _, c := range s.Choices {
		if !c.Optional && !slices.Contains(names, c.Package) {
			names = append(names, c.Package)
		}
	}
	for _, n := range a.p.Packages {
		if !slices.ContainsFunc(s.Choices, func(c Choice) bool { return c.Optional && c.Package == n }) {
			return nil, fmt.Errorf("%s is not an optional package of this pattern", n)
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names, nil
}

func (a *apply) toRemove(all []Status) ([]string, error) {
	can, keep := Removable(all, a.p.ID)
	a.keep = keep
	if len(a.p.Packages) == 0 {
		return nil, errors.New("choose at least one package to remove")
	}
	for _, n := range a.p.Packages {
		if !slices.Contains(can, n) {
			return nil, fmt.Errorf("%s is not installed, not part of this pattern, or used by another installed pattern", n)
		}
	}
	return a.p.Packages, nil
}

func (a *apply) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, err := a.Transaction.Plan(ctx, env)
	if err != nil || p.Nothing {
		return p, err
	}
	if a.id == RemoveID {
		p.Summary = "Remove pattern " + a.def.Name + ". " + p.Summary
		if len(a.keep) > 0 {
			p.Warnings = append(p.Warnings, "kept because another installed pattern uses them: "+strings.Join(a.keep, ", "))
		}
		return p, nil
	}
	p.Summary = "Install pattern " + a.def.Name + ". " + p.Summary
	p.Warnings = append(p.Warnings, a.def.Warnings...)
	if want := a.def.Requirements.MemoryMiB; want > 0 {
		if have := memoryMiB(env.FS.ReadString("/proc/meminfo")); have > 0 && have < want {
			p.Warnings = append(p.Warnings, fmt.Sprintf("this computer has %d MiB of memory; %d MiB are recommended", have, want))
		}
	}
	if a.def.Requirements.Virtualization && !env.FS.Exists("/dev/kvm") {
		p.Warnings = append(p.Warnings, "hardware virtualization is not available (no /dev/kvm); virtual machines will be very slow. It may be switched off in the firmware setup")
	}
	return p, nil
}

func memoryMiB(meminfo string) int {
	for _, l := range strings.Split(meminfo, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			n, _ := strconv.Atoi(f[1])
			return n / 1024
		}
	}
	return 0
}

func (a *apply) Verify(ctx context.Context, env *operation.Env) error {
	if err := a.Transaction.Verify(ctx, env); err != nil || a.id == RemoveID {
		return err
	}
	for _, t := range a.def.Check.Tools {
		if _, err := env.Run.Look(t); err != nil {
			return fmt.Errorf("after the installation, %q is still missing", t)
		}
	}
	if !env.FS.Exists("/run/systemd/system") {
		return nil
	}
	for _, s := range a.def.Check.Services {
		var err error
		for range 10 { // a service may need a moment
			if _, err = env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"is-active", "--quiet", "--", s}}); err == nil {
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil {
			return fmt.Errorf("the packages are installed, but %s is not running", s)
		}
	}
	return nil
}

// --- custom patterns

// DeleteParams names a custom pattern.
type DeleteParams struct {
	ID string `json:"id"`
}

// store writes or deletes a pattern file.
type store struct {
	def    Definition
	remove bool
}

func (s *store) ID() string {
	if s.remove {
		return DeleteID
	}
	return SaveID
}
func (*store) Level() operation.Level { return operation.Reversible }
func (s *store) file() string         { return path.Join(Dir, s.def.ID+".json") }

func (s *store) content() []byte {
	b, _ := json.MarshalIndent(s.def, "", "  ") // plain data cannot fail
	return append(b, '\n')
}

func (s *store) Validate(context.Context, *operation.Env) error {
	if s.remove {
		if !idRE.MatchString(s.def.ID) {
			return fmt.Errorf("invalid ID %q", s.def.ID)
		}
		return nil
	}
	if err := s.def.Validate(); err != nil {
		return err
	}
	if slices.ContainsFunc(builtins(), func(d Definition) bool { return d.ID == s.def.ID }) {
		return fmt.Errorf("the ID %q belongs to a pattern that comes with DAST", s.def.ID)
	}
	return nil
}

func (s *store) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Save software pattern " + s.def.Name}
	old, err := env.FS.ReadFile(s.file())
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return p, err
	}
	act := "replace content"
	switch {
	case s.remove:
		p.Summary, act, p.Nothing = "Delete software pattern "+s.def.ID, "remove", missing
		p.Warnings = []string{"installed packages stay installed"}
	case missing:
		act = "create"
		for _, d := range []string{path.Dir(Dir), Dir} {
			if !env.FS.Exists(d) {
				p.Files = append(p.Files, operation.FileChange{Path: d, Action: "create"})
			}
		}
	case string(old) == string(s.content()):
		p.Nothing = true
	}
	p.Files = append(p.Files, operation.FileChange{Path: s.file(), Action: act})
	p.State = operation.Fingerprint(string(old))
	return p, nil
}

func (s *store) Apply(_ context.Context, env *operation.Env) error {
	if s.remove {
		return env.FS.Remove(s.file())
	}
	if err := env.FS.MkdirAll(Dir, 0o755); err != nil {
		return err
	}
	return env.FS.WriteAtomic(s.file(), s.content(), fsx.Meta{Mode: 0o644})
}

func (s *store) Verify(_ context.Context, env *operation.Env) error {
	defs, err := Load(env.FS)
	found := slices.ContainsFunc(defs, func(d Definition) bool { return d.Custom && d.ID == s.def.ID })
	if found == s.remove {
		return errors.Join(errors.New("the pattern list does not show the change"), err)
	}
	return nil
}

func (s *store) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		InstallID: operation.Build(newInstall),
		RemoveID:  operation.Build(newRemove),
		SaveID:    operation.Build(func(d Definition) operation.Operation { return &store{def: d} }),
		DeleteID: operation.Build(func(p DeleteParams) operation.Operation {
			return &store{def: Definition{ID: p.ID}, remove: true}
		}),
	}
}

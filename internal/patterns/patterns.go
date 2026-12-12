// Package patterns installs groups of packages that belong to one purpose.
package patterns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	data "github.com/germanloera/dast/data/patterns"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// Dir holds patterns made by the administrator.
const Dir = "/etc/dast/patterns"

// Entry is one piece of software, under the names it has in different
// distributions. The first one that is available is used.
type Entry struct {
	Any []string `json:"any"`
	// Foreign names an additional architecture that must be enabled, such as
	// i386. The repositories offer some packages without it that then cannot
	// be installed.
	Foreign string `json:"foreign_architecture,omitempty"`
}

// Definition describes a pattern. It is data only and cannot run anything.
type Definition struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	Description  string       `json:"description"`
	Required     []Entry      `json:"required"`
	Optional     []Entry      `json:"optional,omitempty"`
	Conflicts    []string     `json:"conflicts,omitempty"`
	Requirements Requirements `json:"requirements,omitzero"`
	Warnings     []string     `json:"warnings,omitempty"`
	Check        Check        `json:"check,omitzero"`
	// Custom is set for patterns from Dir.
	Custom bool `json:"-"`
}

// Requirements of the computer. Unmet ones lead to a warning, except for the
// architecture.
type Requirements struct {
	Architectures  []string `json:"architectures,omitempty"`
	MemoryMiB      int      `json:"memory_mib,omitempty"`
	Virtualization bool     `json:"virtualization,omitempty"`
}

// Check names what must work after the installation.
type Check struct {
	Tools    []string `json:"tools,omitempty"`
	Services []string `json:"services,omitempty"`
}

var (
	idRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	toolRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,120}\.(service|socket|timer)$`)
)

// Validate checks a definition, which may come from anywhere.
func (d Definition) Validate() error {
	text := func(what, s string, limit int) error {
		if strings.ContainsFunc(s, unicode.IsControl) || len(s) > limit {
			return fmt.Errorf("the %s is too long or contains control characters", what)
		}
		return nil
	}
	switch {
	case !idRE.MatchString(d.ID):
		return fmt.Errorf("invalid ID %q: use small letters, digits and dashes", d.ID)
	case strings.TrimSpace(d.Name) == "":
		return errors.New("the pattern needs a name")
	case len(d.Required) == 0:
		return errors.New("the pattern needs at least one required package")
	case len(d.Required)+len(d.Optional)+len(d.Conflicts) > 300 || len(d.Warnings) > 20 || len(d.Check.Tools)+len(d.Check.Services) > 50:
		return errors.New("the pattern is too large")
	}
	if err := errors.Join(text("name", d.Name, 60), text("description", d.Description, 300)); err != nil {
		return err
	}
	for _, w := range d.Warnings {
		if err := text("warning", w, 500); err != nil {
			return err
		}
	}
	for _, e := range append(slices.Concat(d.Required, d.Optional), Entry{Any: append([]string{"dpkg"}, d.Conflicts...)}) {
		if len(e.Any) == 0 {
			return errors.New("an entry has no package name")
		}
		if e.Foreign != "" && !idRE.MatchString(e.Foreign) {
			return fmt.Errorf("invalid architecture %q", e.Foreign)
		}
		for _, n := range e.Any {
			if err := packages.ValidName(n); err != nil {
				return err
			}
		}
	}
	for _, t := range d.Check.Tools {
		if !toolRE.MatchString(t) {
			return fmt.Errorf("invalid tool name %q", t)
		}
	}
	for _, s := range d.Check.Services {
		if !serviceRE.MatchString(s) {
			return fmt.Errorf("invalid service name %q", s)
		}
	}
	return nil
}

// MaxFile limits pattern files.
const MaxFile = 256 << 10

// Parse reads and checks a definition.
func Parse(b []byte) (Definition, error) {
	if len(b) > MaxFile {
		return Definition{}, errors.New("the file is too large for a pattern")
	}
	d, err := operation.Decode[Definition](b)
	if err == nil {
		err = d.Validate()
	}
	return d, err
}

func builtins() []Definition {
	files, _ := fs.Glob(data.FS, "*.json")
	var out []Definition
	for _, f := range files {
		b, err := data.FS.ReadFile(f)
		if err == nil {
			var d Definition
			if d, err = Parse(b); err == nil {
				out = append(out, d)
				continue
			}
		}
		panic(f + ": " + err.Error()) // checked by the tests
	}
	return out
}

// Load returns all patterns by name. Files that cannot be used are reported
// and left out.
func Load(f fsx.FS) ([]Definition, error) {
	out := builtins()
	var errs []error
	for _, p := range f.Glob(Dir + "/*.json") {
		b, err := f.ReadFile(p)
		var d Definition
		if err == nil {
			d, err = Parse(b)
		}
		if err == nil && d.ID+".json" != path.Base(p) {
			err = fmt.Errorf("the ID %q does not match the file name", d.ID)
		}
		if err == nil && slices.ContainsFunc(out, func(o Definition) bool { return o.ID == d.ID }) {
			err = fmt.Errorf("the ID %q is already used", d.ID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		d.Custom = true
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, errors.Join(errs...)
}

// Choice is an entry applied to this computer.
type Choice struct {
	Entry     Entry
	Package   string // the chosen name, "" if nothing is available
	Installed bool
	Optional  bool
}

// Status is a pattern applied to this computer.
type Status struct {
	Definition
	Choices []Choice
}

// Installed reports whether all required software is present.
func (s Status) Installed() bool {
	for _, c := range s.Choices {
		if !c.Optional && !c.Installed {
			return false
		}
	}
	return true
}

// Missing lists required software the repositories do not offer.
func (s Status) Missing() []string {
	var out []string
	for _, c := range s.Choices {
		if !c.Optional && c.Package == "" {
			out = append(out, strings.Join(c.Entry.Any, " or "))
		}
	}
	return out
}

// Resolve applies patterns to this computer.
func Resolve(ctx context.Context, a packages.APT, defs ...Definition) ([]Status, error) {
	var names []string
	for _, d := range defs {
		for _, e := range slices.Concat(d.Required, d.Optional) {
			names = append(names, e.Any...)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	pol, err := a.Policies(ctx, names...)
	if err != nil {
		return nil, err
	}
	have, err := a.Installed(ctx)
	if err != nil {
		return nil, err
	}
	foreign, err := a.ForeignArchitectures(ctx)
	if err != nil {
		return nil, err
	}
	choose := func(e Entry, optional bool) Choice {
		c := Choice{Entry: e, Optional: optional}
		for _, n := range e.Any {
			if have[n].Ready() {
				c.Package, c.Installed = n, true
				return c
			}
		}
		if e.Foreign != "" && !slices.Contains(foreign, e.Foreign) {
			return c
		}
		for _, n := range e.Any {
			if pol[n].Candidate != "" {
				c.Package = n
				return c
			}
		}
		return c
	}
	var out []Status
	for _, d := range defs {
		s := Status{Definition: d}
		for _, e := range d.Required {
			s.Choices = append(s.Choices, choose(e, false))
		}
		for _, e := range d.Optional {
			s.Choices = append(s.Choices, choose(e, true))
		}
		out = append(out, s)
	}
	return out, nil
}

// Removable returns the installed packages of the pattern that no other
// installed pattern lists, and the ones that stay for that reason.
func Removable(all []Status, id string) (remove, keep []string) {
	used := map[string]bool{}
	for _, s := range all {
		if s.ID != id && s.Installed() {
			for _, c := range s.Choices {
				if c.Installed {
					used[c.Package] = true
				}
			}
		}
	}
	for _, s := range all {
		if s.ID != id {
			continue
		}
		for _, c := range s.Choices {
			if !c.Installed || slices.Contains(remove, c.Package) || slices.Contains(keep, c.Package) {
				continue
			}
			if used[c.Package] {
				keep = append(keep, c.Package)
			} else {
				remove = append(remove, c.Package)
			}
		}
	}
	return remove, keep
}

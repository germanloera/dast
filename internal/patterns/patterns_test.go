package patterns

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

func TestBuiltins(t *testing.T) {
	if n := len(builtins()); n != 16 { // panics if one is invalid
		t.Errorf("%d patterns", n)
	}
}

func TestParseRejects(t *testing.T) {
	const good = `{"id":"mine","name":"Mine","description":"","required":[{"any":["tmux"]}]}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string][2]string{
		"unknown field": {`"name"`, `"script":"id","name"`},
		"path as ID":    {`"mine"`, `"../x"`},
		"option":        {`"tmux"`, `"--purge"`},
		"removal":       {`"tmux"`, `"tmux-"`},
		"no package":    {`"tmux"`, ``},
		"control":       {`"Mine"`, `"a\u001b[2J"`},
		"service":       {`"name"`, `"check":{"services":["--now"]},"name"`},
		"tool path":     {`"name"`, `"check":{"tools":["../sh"]},"name"`},
	} {
		s := strings.Replace(good, r[0], r[1], 1)
		if s == good {
			t.Fatal(name)
		}
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

// machine answers queries for a small set of packages. have and offered are
// lists of names.
type machine struct {
	execx.Fake
	have, offered []string
	foreign       string
}

func (m *machine) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	var b strings.Builder
	switch {
	case c.Name == "dpkg" && c.Args[0] == "--print-foreign-architectures":
		return execx.Result{Stdout: m.foreign}, nil
	case c.Name == "dpkg":
		return execx.Result{Stdout: "amd64\n"}, nil
	case c.Name == "dpkg-query":
		for _, n := range append([]string{"dpkg"}, m.have...) {
			b.WriteString(n + "\tamd64\t1\tii \tno\tno\toptional\t1\tx\n")
		}
	case c.Name == "apt-cache":
		for _, n := range c.Args[2:] {
			inst, cand := "(none)", "(none)"
			if slices.Contains(m.have, n) {
				inst, cand = "1", "1"
			}
			if slices.Contains(m.offered, n) {
				cand = "1"
			}
			b.WriteString(n + ":\n  Installed: " + inst + "\n  Candidate: " + cand + "\n")
		}
	case slices.Contains(c.Args, "-s"):
		i := slices.Index(c.Args, "--")
		for _, n := range c.Args[i+1:] {
			if slices.Contains(c.Args, "remove") {
				b.WriteString("Remv " + n + " [1]\n")
			} else if !slices.Contains(m.have, n) {
				b.WriteString("Inst " + n + " (1 Debian:13/stable [amd64])\n")
			}
		}
	}
	return execx.Result{Stdout: b.String()}, nil
}

func env(t *testing.T, m *machine) *operation.Env {
	f := fsx.New(t.TempDir())
	if err := os.MkdirAll(f.Host("/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &operation.Env{FS: f, Run: m, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
}

func def(id string, required, optional string) Definition {
	d := Definition{ID: id, Name: id}
	for _, w := range strings.Fields(required) {
		d.Required = append(d.Required, Entry{Any: strings.Split(w, "|")})
	}
	for _, w := range strings.Fields(optional) {
		d.Optional = append(d.Optional, Entry{Any: strings.Split(w, "|")})
	}
	return d
}

func plan(t *testing.T, e *operation.Env, id string, params any) (operation.Operation, operation.Plan, error) {
	t.Helper()
	b, _ := json.Marshal(params)
	op, err := Registry().New(id, b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := operation.Prepare(context.Background(), e, op)
	return op, p, err
}

func TestResolveAndRemovable(t *testing.T) {
	m := &machine{have: []string{"b2", "shared", "extra"}, offered: []string{"a1", "a2"}}
	s, err := Resolve(context.Background(), packages.APT{Run: m}, def("one", "a0|a2|a1 b1|b2", "gone shared"), def("two", "shared", ""), def("three", "extra a1", ""))
	if err != nil {
		t.Fatal(err)
	}
	c := s[0].Choices
	if c[0].Package != "a2" || c[0].Installed || c[1].Package != "b2" || !c[1].Installed || c[2].Package != "" || s[0].Installed() || !s[1].Installed() || len(s[0].Missing()) != 0 {
		t.Errorf("%+v", s)
	}
	if r, k := Removable(s, "one"); !slices.Equal(r, []string{"b2"}) || !slices.Equal(k, []string{"shared"}) {
		t.Errorf("remove %v keep %v", r, k)
	}
	// "three" is not completely installed, so it does not hold back "extra".
	if r, _ := Removable(s, "three"); !slices.Equal(r, []string{"extra"}) {
		t.Errorf("%v", r)
	}
}

func TestForeignArchitecture(t *testing.T) {
	d := def("x", "a1", "a2")
	d.Optional[0].Foreign = "i386"
	for _, f := range []string{"", "i386\n"} {
		s, err := Resolve(context.Background(), packages.APT{Run: &machine{offered: []string{"a1", "a2"}, foreign: f}}, d)
		if err != nil || (s[0].Choices[1].Package == "a2") != (f != "") {
			t.Errorf("%q: %+v %v", f, s, err)
		}
	}
}

func TestCustomPatternLifeCycle(t *testing.T) {
	m := &machine{offered: []string{"tmux", "htop", "ncdu"}, have: []string{"rsync"}}
	e := env(t, m)
	run := func(id string, params any) operation.Outcome {
		t.Helper()
		op, p, err := plan(t, e, id, params)
		if err != nil {
			t.Fatal(err)
		}
		return operation.Execute(context.Background(), e, op, operation.Confirmation{Digest: p.Digest()})
	}
	d := def("mine", "tmux rsync", "htop")
	if o := run(SaveID, d); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	if _, p, err := plan(t, e, InstallID, Params{ID: "mine", Packages: []string{"htop"}}); err != nil || len(p.Changes) != 2 || p.Undo == "" {
		t.Errorf("%+v %v", p, err)
	}
	for name, x := range map[string]struct {
		id string
		p  Params
	}{
		"foreign package":     {InstallID, Params{ID: "mine", Packages: []string{"ncdu"}}},
		"unknown pattern":     {InstallID, Params{ID: "other"}},
		"remove foreign":      {RemoveID, Params{ID: "mine", Packages: []string{"dpkg"}}},
		"remove nothing":      {RemoveID, Params{ID: "mine"}},
		"remove not existing": {RemoveID, Params{ID: "mine", Packages: []string{"tmux"}}},
	} {
		if _, p, err := plan(t, e, x.id, x.p); err == nil {
			t.Errorf("accepted %s: %+v", name, p)
		}
	}
	if _, p, err := plan(t, e, RemoveID, Params{ID: "mine", Packages: []string{"rsync"}}); err != nil || len(p.Changes) != 1 {
		t.Errorf("%+v %v", p, err)
	}
	d.Conflicts = []string{"rsync"}
	run(SaveID, d)
	if _, _, err := plan(t, e, InstallID, Params{ID: "mine"}); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Error(err)
	}
	if o := run(DeleteID, DeleteParams{"mine"}); o.Status != operation.Done || e.FS.Exists(Dir+"/mine.json") {
		t.Errorf("%+v", o)
	}
	if _, _, err := plan(t, e, SaveID, def("docker", "tmux", "")); err == nil {
		t.Error("replaced a pattern that comes with DAST")
	}
	os.WriteFile(e.FS.Host(Dir+"/bad.json"), []byte("{"), 0o644)
	if defs, err := Load(e.FS); err == nil || len(defs) != 16 {
		t.Errorf("%d %v", len(defs), err)
	}
}

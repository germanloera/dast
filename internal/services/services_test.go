package services

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

type unit struct{ load, active, file, extra string }

// fake behaves like systemd for a few units.
type fake struct {
	units  map[string]*unit
	broken string // a unit that fails right after it is started
	badcfg bool
	calls  []string
}

func (f *fake) Look(n string) (string, error) { return "/usr/bin/" + n, nil }
func (f *fake) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	if c.Name == "sshd" {
		if f.badcfg {
			return execx.Result{}, &execx.ExitError{Name: "sshd", Code: 255, Stderr: "bad option"}
		}
		return execx.Result{}, nil
	}
	i := slices.Index(c.Args, "--")
	if slices.Contains(c.Args, "show") {
		var b strings.Builder
		for _, n := range c.Args[i+1:] {
			u := f.units[n]
			if u == nil {
				u = &unit{"not-found", "inactive", "", ""}
			}
			fmt.Fprintf(&b, "Id=%s\nLoadState=%s\nActiveState=%s\nUnitFileState=%s\n%s\n", n, u.load, u.active, u.file, u.extra)
		}
		return execx.Result{Stdout: b.String()}, nil
	}
	action, name := c.Args[i-1], c.Args[i+1]
	f.calls = append(f.calls, action+" "+name)
	u := f.units[name]
	switch action {
	case "start", "restart":
		u.active = "active"
		if f.broken == name {
			u.active = "failed"
		}
	case "stop":
		u.active = "inactive"
		for n, d := range f.units {
			if strings.Contains(u.extra, "RequiredBy="+n) {
				d.active = "inactive"
			}
		}
	case "enable":
		u.file = "enabled"
	case "disable":
		u.file = "disabled"
	}
	return execx.Result{}, nil
}

func newFake() *fake {
	return &fake{units: map[string]*unit{
		"ssh.service": {"loaded", "active", "enabled", ""}, "app.service": {"loaded", "active", "enabled", ""},
		"db.service": {"loaded", "active", "enabled", "RequiredBy=app.service\n"}, "off.service": {"loaded", "inactive", "disabled", ""},
		"mask.service": {"masked", "inactive", "masked", ""}, "static.service": {"loaded", "inactive", "static", "RefuseManualStart=yes\n"},
		"dbus.service": {"loaded", "active", "static", "RefuseManualStop=yes\n"}, "job.service": {"loaded", "inactive", "static", "Type=oneshot\nResult=success\n"},
	}}
}

func newEnv(t *testing.T, r execx.Runner, dirs ...string) *operation.Env {
	pause = 0
	f := fsx.New(t.TempDir())
	for _, d := range append(dirs, "/etc") {
		os.MkdirAll(f.Host(d), 0o755)
	}
	return &operation.Env{FS: f, Run: r, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
}

func plan(t *testing.T, env *operation.Env, p Params) (operation.Operation, operation.Plan, error) {
	t.Helper()
	b, _ := json.Marshal(p)
	op, err := Registry().New(ChangeID, b)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := operation.Prepare(context.Background(), env, op)
	return op, pl, err
}

func TestSystemd(t *testing.T) {
	for name, c := range map[string]struct {
		p      Params
		status operation.Status
		active string
		file   string
		phrase string
		broken bool
	}{
		"start":           {Params{"off", Start, false}, operation.Done, "active", "disabled", "", false},
		"start fails":     {Params{"off", Start, false}, operation.RolledBack, "failed", "disabled", "", true},
		"stop":            {Params{"app", Stop, false}, operation.Done, "inactive", "enabled", "", false},
		"restart":         {Params{"app", Restart, false}, operation.Done, "active", "enabled", "", false},
		"restart fails":   {Params{"app", Restart, false}, operation.PartlyDone, "failed", "enabled", "", true},
		"enable now":      {Params{"off", Enable, true}, operation.Done, "active", "enabled", "", false},
		"enable fails":    {Params{"off", Enable, true}, operation.RolledBack, "failed", "disabled", "", true},
		"disable":         {Params{"app", Disable, false}, operation.Done, "active", "disabled", "", false},
		"disable now":     {Params{"app", Disable, true}, operation.Done, "inactive", "disabled", "", false},
		"stop SSH":        {Params{"ssh", Stop, false}, operation.Done, "inactive", "enabled", "STOP ssh", false},
		"restart SSH":     {Params{"ssh", Restart, false}, operation.Done, "active", "enabled", "", false},
		"already running": {Params{"app", Start, false}, "", "active", "enabled", "", false},
	} {
		f := newFake()
		if c.broken {
			f.broken = c.p.Name + ".service"
		}
		env := newEnv(t, f, "/run/systemd/system")
		op, p, err := plan(t, env, c.p)
		if err != nil || p.Phrase != c.phrase {
			t.Errorf("%s: %+v %v", name, p, err)
			continue
		}
		if len(f.calls) > 0 {
			t.Errorf("%s: planning ran %v", name, f.calls)
		}
		if c.status == "" {
			if !p.Nothing {
				t.Errorf("%s: %+v", name, p)
			}
			continue
		}
		o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest(), Typed: p.Phrase})
		if u := f.units[c.p.Name+".service"]; o.Status != c.status || u.active != c.active || u.file != c.file {
			t.Errorf("%s: %+v, unit %+v", name, o, u)
		}
	}
}

func TestRefused(t *testing.T) {
	for _, p := range []Params{{"mask", Start, false}, {"static", Start, false}, {"static", Enable, false}, {"dbus", Stop, false}, {"dbus", Restart, false},
		{"nothing", Start, false}, {"app", "kill", false}, {"--now", Stop, false}, {"a b", Stop, false}, {"../x", Stop, false}} {
		if _, pl, err := plan(t, newEnv(t, newFake(), "/run/systemd/system"), p); err == nil {
			t.Errorf("accepted %+v: %+v", p, pl)
		}
	}
}

func TestDependentsAreShownAndRestored(t *testing.T) {
	f := newFake()
	env := newEnv(t, f, "/run/systemd/system")
	op, p, err := plan(t, env, Params{Name: "db", Action: Stop})
	if err != nil || len(p.Changes) != 2 || p.Changes[1].Subject != "app" {
		t.Fatalf("%+v %v", p, err)
	}
	ctx := context.Background()
	if err := op.Apply(ctx, env); err != nil || f.units["app.service"].active != "inactive" {
		t.Fatal(err)
	}
	if err := op.Rollback(ctx, env, ""); err != nil {
		t.Fatal(err)
	}
	if err := op.(operation.UndoVerifier).VerifyUndo(ctx, env); err != nil || f.units["app.service"].active != "active" {
		t.Fatal(err)
	}
}

func TestFaultyConfigurationKeepsServiceRunning(t *testing.T) {
	f := newFake()
	f.badcfg = true
	env := newEnv(t, f, "/run/systemd/system")
	op, p, _ := plan(t, env, Params{Name: "ssh", Action: Restart})
	o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
	if len(f.calls) != 0 || !strings.Contains(o.Error, "has errors") || len(o.Completed) != 1 {
		t.Fatalf("%v %+v", f.calls, o)
	}
}

// scripts behaves like service and update-rc.d on a sysvinit system.
type scripts struct {
	fs      fsx.FS
	running map[string]bool
	calls   []string
}

func (s *scripts) Look(n string) (string, error) { return "/usr/sbin/" + n, nil }
func (s *scripts) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	name, action := c.Args[0], c.Args[1]
	if action == "status" {
		if !s.running[name] {
			return execx.Result{}, &execx.ExitError{Name: "service", Code: 3}
		}
		return execx.Result{}, nil
	}
	s.calls = append(s.calls, c.Name+" "+strings.Join(c.Args, " "))
	switch action {
	case "start", "restart":
		s.running[name] = true
	case "stop":
		s.running[name] = false
	case "enable", "defaults":
		os.Remove(s.fs.Host("/etc/rc2.d/K01" + name))
		os.WriteFile(s.fs.Host("/etc/rc2.d/S01"+name), nil, 0o755)
	case "disable":
		os.Remove(s.fs.Host("/etc/rc2.d/S01" + name))
		os.WriteFile(s.fs.Host("/etc/rc2.d/K01"+name), nil, 0o755)
	}
	return execx.Result{}, nil
}

func TestInitScripts(t *testing.T) {
	env := newEnv(t, nil, "/etc/init.d", "/etc/rc2.d")
	s := &scripts{fs: env.FS, running: map[string]bool{"cron": true}}
	env.Run = s
	for _, n := range []string{"cron", "web", "README", "rcS"} {
		os.WriteFile(filepath.Join(env.FS.Host("/etc/init.d"), n), []byte("# Short-Description: does "+n+"\n"), 0o755)
	}
	os.WriteFile(env.FS.Host("/etc/rc2.d/S01cron"), nil, 0o755)
	l, err := New(s, env.FS).List(context.Background())
	if err != nil || len(l) != 2 || !l[0].Running() || !l[0].Enabled() || l[0].Description != "does cron" || l[1].Running() || l[1].Enabled() {
		t.Fatalf("%+v %v", l, err)
	}
	for _, p := range []Params{{"cron", Disable, true}, {"web", Enable, true}, {"cron", Enable, false}, {"cron", Start, false}, {"web", Restart, false}} {
		op, pl, err := plan(t, env, p)
		if err != nil {
			t.Fatal(err)
		}
		if o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: pl.Digest()}); o.Status != operation.Done {
			t.Fatalf("%+v: %+v", p, o)
		}
	}
	want := "update-rc.d cron disable|service cron stop|update-rc.d web defaults|service web start|update-rc.d cron enable|service cron start|service web restart"
	if got := strings.Join(s.calls, "|"); got != want {
		t.Errorf("ran %s", got)
	}
	if _, _, err := plan(t, env, Params{"rcS", Stop, false}); err == nil {
		t.Error("rcS is not a service")
	}
}

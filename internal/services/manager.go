// Package services controls system services through systemd, or through init
// scripts on systems without it.
package services

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Service is the state of one service.
type Service struct {
	Name        string
	Description string
	Active      string // active, inactive, failed, activating, deactivating
	Sub         string
	Startup     string // enabled, disabled, static, masked, ...
	PID         string
	Since       string
	Result      string
	File        string
	Memory      string
	OneShot     bool // ends after its work, so it is not active afterwards
	NoStart     bool // must not be started by hand
	NoStop      bool // must not be stopped by hand
	TriggeredBy []string
	// Dependents stop together with this service.
	Dependents []string
	Requires   []string
	exists     bool
}

// Running reports whether the service is active.
func (s Service) Running() bool { return s.Active == "active" || s.Active == "reloading" }

// Known reports whether there is such a service.
func (s Service) Known() bool { return s.exists }

// Enabled reports whether the service starts with the system.
func (s Service) Enabled() bool { return s.Startup == "enabled" || s.Startup == "enabled-runtime" }

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.\\@-]{0,200}$`)

// ValidName checks the form of a service name.
func ValidName(s string) error {
	if !nameRE.MatchString(s) {
		return fmt.Errorf("invalid service name %q", s)
	}
	return nil
}

// Manager reads and controls services.
type Manager interface {
	List(context.Context) ([]Service, error)
	// Get returns the present state of the named services.
	Get(ctx context.Context, names ...string) ([]Service, error)
	// Do runs start, stop, restart, enable or disable. Several names, such as
	// a service and its socket, are handled in one step.
	Do(ctx context.Context, action string, names ...string) error
	// Command shows what Do runs.
	Command(action string, names ...string) string
	// Log returns recent messages. partial is set if rights are missing.
	Log(ctx context.Context, name string) (lines []string, partial bool, err error)
}

// New returns the manager of this system.
func New(run execx.Runner, fs fsx.FS) Manager {
	if fs.Exists("/run/systemd/system") {
		return systemd{run}
	}
	return sysv{run, fs}
}

// --- systemd

type systemd struct{ run execx.Runner }

const properties = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,Type,RemainAfterExit,RefuseManualStart,RefuseManualStop," +
	"MainPID,MemoryCurrent,ActiveEnterTimestamp,InactiveEnterTimestamp,FragmentPath,TriggeredBy,Result,RequiredBy,BoundBy,ConsistsOf,Requires"

func (m systemd) out(ctx context.Context, args ...string) (string, error) {
	r, err := m.run.Run(ctx, execx.Cmd{Name: "systemctl", Args: append(args, "--no-pager"), Timeout: 30 * time.Second})
	return r.Stdout, err
}

func (m systemd) List(ctx context.Context) ([]Service, error) {
	files, err := m.out(ctx, "list-unit-files", "--type=service", "--no-legend", "--plain")
	if err != nil {
		return nil, err
	}
	units, err := m.out(ctx, "list-units", "--all", "--type=service", "--no-legend", "--plain")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, l := range strings.Split(files+"\n"+units, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && strings.HasSuffix(f[0], ".service") && !strings.HasSuffix(f[0], "@.service") && ValidName(f[0]) == nil {
			names = append(names, f[0])
		}
	}
	slices.Sort(names)
	all, err := m.Get(ctx, slices.Compact(names)...)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{} // several names can lead to one service
	var out []Service
	for _, s := range all {
		if s.exists && !seen[s.Name] {
			seen[s.Name] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// unitName completes a name that does not say what kind of unit it is.
func unitName(n string) string {
	if !slices.Contains([]string{".service", ".socket", ".timer", ".target", ".path", ".mount", ".slice", ".device", ".swap", ".scope"}, path.Ext(n)) {
		n += ".service"
	}
	return n
}

func unitNames(names []string) (out []string) {
	for _, n := range names {
		out = append(out, unitName(n))
	}
	return
}

func (m systemd) Get(ctx context.Context, names ...string) ([]Service, error) {
	args := []string{"show", "--property=" + properties, "--"}
	for _, n := range names {
		if err := ValidName(n); err != nil {
			return nil, err
		}
		args = append(args, unitName(n))
	}
	// "--no-pager" must come before "--".
	r, err := m.run.Run(ctx, execx.Cmd{Name: "systemctl", Args: append([]string{"--no-pager"}, args...), Timeout: 30 * time.Second})
	if err != nil {
		return nil, err
	}
	var out []Service
	for _, b := range strings.Split(strings.TrimSpace(r.Stdout), "\n\n") {
		kv := map[string]string{}
		for _, l := range strings.Split(b, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				kv[k] = v
			}
		}
		s := Service{Name: strings.TrimSuffix(kv["Id"], ".service"), Description: kv["Description"], Active: kv["ActiveState"], Sub: kv["SubState"],
			Startup: kv["UnitFileState"], PID: kv["MainPID"], Since: kv["ActiveEnterTimestamp"], Result: kv["Result"], File: kv["FragmentPath"],
			Memory: kv["MemoryCurrent"], OneShot: kv["Type"] == "oneshot" && kv["RemainAfterExit"] != "yes", NoStart: kv["RefuseManualStart"] == "yes",
			NoStop: kv["RefuseManualStop"] == "yes", TriggeredBy: strings.Fields(kv["TriggeredBy"]), Requires: strings.Fields(kv["Requires"]),
			exists: kv["LoadState"] == "loaded" || kv["LoadState"] == "masked"}
		if kv["LoadState"] == "masked" {
			s.Startup = "masked"
		}
		for _, k := range []string{"RequiredBy", "BoundBy", "ConsistsOf"} {
			for _, d := range strings.Fields(kv[k]) {
				if strings.HasSuffix(d, ".service") && !slices.Contains(s.Dependents, d) {
					s.Dependents = append(s.Dependents, d)
				}
			}
		}
		sort.Strings(s.Dependents)
		out = append(out, s)
	}
	if len(out) != len(names) {
		return nil, errors.New("unexpected answer from systemctl")
	}
	return out, nil
}

func (m systemd) Command(action string, names ...string) string {
	return "systemctl " + action + " " + strings.Join(unitNames(names), " ")
}

func (m systemd) Do(ctx context.Context, action string, names ...string) error {
	// systemd itself limits how long starting and stopping may take.
	_, err := m.run.Run(ctx, execx.Cmd{Name: "systemctl", Args: append([]string{"--no-pager", "--no-ask-password", action, "--"}, unitNames(names)...), Timeout: 10 * time.Minute})
	return err
}

const logLines = "200"

func (m systemd) Log(ctx context.Context, name string) ([]string, bool, error) {
	if err := ValidName(name); err != nil {
		return nil, false, err
	}
	r, err := m.run.Run(ctx, execx.Cmd{Name: "journalctl", Args: []string{"--no-pager", "-o", "short-iso", "-n", logLines, "-u", name + ".service"}, Timeout: 30 * time.Second})
	partial := strings.Contains(r.Stderr, "not seeing messages") || strings.Contains(r.Stderr, "ermission")
	if err != nil && !partial {
		return nil, false, err
	}
	return splitLog(r.Stdout), partial, nil
}

func splitLog(s string) []string {
	if s = strings.TrimRight(s, "\n"); s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// --- init scripts

type sysv struct {
	run execx.Runner
	fs  fsx.FS
}

// Scripts that belong to the start of the system and are not services.
var notServices = []string{"README", "rc", "rcS", "rc.local", "skeleton", "functions", "halt", "reboot", "single", "sendsigs", "umountfs", "umountroot",
	"umountnfs.sh", "checkroot.sh", "checkfs.sh", "mountall.sh", "mountkernfs.sh", "mountdevsubfs.sh", "bootmisc.sh", "bootlogs", "hostname.sh", "killprocs", "urandom"}

func (m sysv) List(ctx context.Context) ([]Service, error) {
	var names []string
	for _, p := range m.fs.Glob("/etc/init.d/*") {
		n := path.Base(p)
		if st, err := m.fs.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 && !slices.Contains(notServices, n) && ValidName(n) == nil {
			names = append(names, n)
		}
	}
	return m.Get(ctx, names...)
}

func (m sysv) Get(ctx context.Context, names ...string) ([]Service, error) {
	var out []Service
	for _, n := range names {
		if err := ValidName(n); err != nil {
			return nil, err
		}
		f := "/etc/init.d/" + n
		s := Service{Name: n, File: f, Active: "unknown", Startup: "disabled", exists: m.fs.Exists(f) && !slices.Contains(notServices, n)}
		if !s.exists {
			out = append(out, s)
			continue
		}
		for _, l := range strings.Split(m.fs.ReadString(f), "\n") {
			if v, ok := strings.CutPrefix(l, "# Short-Description:"); ok {
				s.Description = strings.TrimSpace(v)
			}
		}
		for _, d := range []string{"S", "2", "3", "4", "5"} {
			if len(m.fs.Glob("/etc/rc"+d+".d/S[0-9][0-9]"+n)) > 0 {
				s.Startup = "enabled"
			}
		}
		// Exit codes of "status" are fixed by the LSB.
		_, err := m.run.Run(ctx, execx.Cmd{Name: "service", Args: []string{n, "status"}})
		var ee *execx.ExitError
		switch {
		case err == nil:
			s.Active = "active"
		case errors.As(err, &ee) && ee.Code == 3:
			s.Active = "inactive"
		case errors.As(err, &ee) && (ee.Code == 1 || ee.Code == 2):
			s.Active = "failed"
		case execx.IsMissing(err):
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func (m sysv) argv(action, name string) (string, []string) {
	if action == Enable || action == Disable {
		return "update-rc.d", []string{name, action}
	}
	return "service", []string{name, action}
}

func (m sysv) Command(action string, names ...string) string {
	var out []string
	for _, n := range names {
		c, args := m.argv(action, n)
		out = append(out, c+" "+strings.Join(args, " "))
	}
	return strings.Join(out, "; ")
}

func (m sysv) Do(ctx context.Context, action string, names ...string) error {
	for _, n := range names {
		if err := m.do(ctx, action, n); err != nil {
			return err
		}
	}
	return nil
}

func (m sysv) do(ctx context.Context, action, name string) error {
	c, args := m.argv(action, name)
	if action == Enable && len(m.fs.Glob("/etc/rc[2-5].d/[SK][0-9][0-9]"+name)) == 0 {
		args = []string{name, "defaults"}
	}
	// In its own session, because the started service lives on.
	_, err := m.run.Run(ctx, execx.Cmd{Name: c, Args: args, Transaction: true})
	return err
}

func (m sysv) Log(_ context.Context, name string) ([]string, bool, error) {
	if err := ValidName(name); err != nil {
		return nil, false, err
	}
	for _, p := range []string{"/var/log/syslog", "/var/log/messages"} {
		b, err := m.fs.ReadFile(p)
		if err != nil {
			continue
		}
		var out []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, name) {
				out = append(out, l)
			}
		}
		return out[max(0, len(out)-200):], false, nil
	}
	return nil, true, nil
}

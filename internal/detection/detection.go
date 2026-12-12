// Package detection inspects the system without changing it.
//
// Every probe runs on its own with a time limit and reports how far it got, so
// "could not check" is never confused with "not installed".
package detection

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Status says how far a probe got.
type Status string

// Probe results.
const (
	OK             Status = "ok"
	Absent         Status = "absent"
	Unknown        Status = "unknown"
	NeedsPrivilege Status = "needs_privilege"
)

// Check is the outcome of one probe. Notes explain partial results.
type Check struct {
	Status Status   `json:"status"`
	Notes  []string `json:"notes,omitempty"`
}

func (c *Check) note(format string, a ...any) {
	c.Notes = append(c.Notes, fmt.Sprintf(format, a...))
}

// fail records err and lowers the status accordingly.
func (c *Check) fail(what string, err error) {
	c.Status = statusOf(err)
	c.note("%s: %v", what, err)
}

func statusOf(err error) Status {
	switch {
	case err == nil:
		return OK
	case errors.Is(err, fs.ErrPermission):
		return NeedsPrivilege
	case errors.Is(err, fs.ErrNotExist), execx.IsMissing(err):
		return Absent
	}
	return Unknown
}

// Usage is the space of a mounted filesystem in bytes.
type Usage struct{ Total, Free, Avail uint64 }

// Host is what probes may look at. Tests replace the functions.
type Host struct {
	FS         fsx.FS
	Run        execx.Runner
	Now        func() time.Time
	Uname      func() (release, version, machine, node string, err error)
	Interfaces func() ([]Interface, error)
	Statfs     func(p string) (Usage, error)
}

// NewHost returns the real machine.
func NewHost() *Host {
	return &Host{FS: fsx.New("/"), Run: execx.System{}, Now: time.Now,
		Uname: uname, Interfaces: interfaces, Statfs: statfs}
}

func uname() (release, version, machine, node string, err error) {
	var u unix.Utsname
	if err = unix.Uname(&u); err != nil {
		return
	}
	s := unix.ByteSliceToString
	return s(u.Release[:]), s(u.Version[:]), s(u.Machine[:]), s(u.Nodename[:]), nil
}

func statfs(p string) (Usage, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(p, &s); err != nil {
		return Usage{}, err
	}
	b := uint64(s.Bsize)
	return Usage{Total: s.Blocks * b, Free: s.Bfree * b, Avail: s.Bavail * b}, nil
}

func interfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, i := range ifs {
		n := Interface{Name: i.Name, MAC: i.HardwareAddr.String(), MTU: i.MTU}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			n.Addresses = append(n.Addresses, a.String())
		}
		out = append(out, n)
	}
	return out, nil
}

// HasTool reports whether an executable is installed in a system directory.
func (h *Host) HasTool(name string) bool { return h.toolPath(name) != "" }

func (h *Host) toolPath(name string) string {
	for _, d := range execx.SearchPath {
		p := path.Join(d, name)
		if st, err := h.FS.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func (h *Host) output(ctx context.Context, name string, args ...string) (string, error) {
	r, err := h.Run.Run(ctx, execx.Cmd{Name: name, Args: args})
	return r.Stdout, err
}

// Systemd reports whether systemd is the running init system.
func (h *Host) Systemd() bool { return h.FS.Exists("/run/systemd/system") }

// Report is the complete result of a detection run.
type Report struct {
	Time           time.Time        `json:"time"`
	Checks         map[string]Check `json:"checks"`
	OS             OS               `json:"os"`
	Hardware       Hardware         `json:"hardware"`
	Storage        Storage          `json:"storage"`
	Network        Network          `json:"network"`
	Ports          []Port           `json:"ports"`
	Services       Services         `json:"services"`
	Packages       Packages         `json:"packages"`
	Firewall       Firewall         `json:"firewall"`
	Containers     Containers       `json:"containers"`
	Virtualization Virtualization   `json:"virtualization"`
	Cockpit        Cockpit          `json:"cockpit"`
	Accounts       Accounts         `json:"accounts"`
	Desktop        Desktop          `json:"desktop"`
	Security       Security         `json:"security"`
}

// probe returns its check and a function that stores the data. A probe that
// overruns its time limit never gets to store anything.
type probe struct {
	id  string
	run func(context.Context, *Host) (Check, func(*Report))
}

func mk[T any](id string, field func(*Report) *T, run func(context.Context, *Host) (T, Check)) probe {
	return probe{id, func(ctx context.Context, h *Host) (Check, func(*Report)) {
		v, c := run(ctx, h)
		return c, func(r *Report) { *field(r) = v }
	}}
}

var probes = []probe{
	mk("os", func(r *Report) *OS { return &r.OS }, probeOS),
	mk("hardware", func(r *Report) *Hardware { return &r.Hardware }, probeHardware),
	mk("storage", func(r *Report) *Storage { return &r.Storage }, probeStorage),
	mk("network", func(r *Report) *Network { return &r.Network }, probeNetwork),
	mk("ports", func(r *Report) *[]Port { return &r.Ports }, probePorts),
	mk("services", func(r *Report) *Services { return &r.Services }, probeServices),
	mk("packages", func(r *Report) *Packages { return &r.Packages }, probePackages),
	mk("firewall", func(r *Report) *Firewall { return &r.Firewall }, probeFirewall),
	mk("containers", func(r *Report) *Containers { return &r.Containers }, probeContainers),
	mk("virtualization", func(r *Report) *Virtualization { return &r.Virtualization }, probeVirtualization),
	mk("cockpit", func(r *Report) *Cockpit { return &r.Cockpit }, probeCockpit),
	mk("accounts", func(r *Report) *Accounts { return &r.Accounts }, probeAccounts),
	mk("desktop", func(r *Report) *Desktop { return &r.Desktop }, probeDesktop),
	mk("security", func(r *Report) *Security { return &r.Security }, probeSecurity),
}

// Detect runs all probes at the same time.
func Detect(ctx context.Context, h *Host, timeout time.Duration) *Report {
	return detect(ctx, h, timeout, probes)
}

func detect(ctx context.Context, h *Host, timeout time.Duration, list []probe) *Report {
	r := &Report{Time: h.Now(), Checks: map[string]Check{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range list {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			type result struct {
				check Check
				store func(*Report)
			}
			ch := make(chan result, 1)
			go func() {
				defer func() {
					if e := recover(); e != nil {
						ch <- result{Check{Status: Unknown, Notes: []string{fmt.Sprintf("internal error: %v", e)}}, nil}
					}
				}()
				c, store := p.run(ctx, h)
				ch <- result{c, store}
			}()
			var res result
			select {
			case res = <-ch:
			case <-ctx.Done():
				res.check = Check{Status: Unknown, Notes: []string{"did not finish within " + timeout.String()}}
			}
			mu.Lock()
			defer mu.Unlock()
			r.Checks[p.id] = res.check
			if res.store != nil {
				res.store(r)
			}
		})
	}
	wg.Wait()
	return r
}

// keyValues parses KEY=value lines with optional shell-style quotes.
func keyValues(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.HasPrefix(l, "#") {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		m[k] = v
	}
	return m
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// processes returns the names of running processes, by name.
func (h *Host) processes() map[string]bool {
	out := map[string]bool{}
	for _, p := range h.FS.Glob("/proc/[0-9]*/comm") {
		if n := h.FS.ReadString(p); n != "" {
			out[n] = true
		}
	}
	return out
}

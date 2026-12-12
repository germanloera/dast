package detection

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/germanloera/dast/internal/execx"
)

// Services summarises the service manager.
type Services struct {
	Manager       string    `json:"manager"`
	State         string    `json:"state,omitempty"`
	DefaultTarget string    `json:"default_target,omitempty"`
	Units         []Service `json:"units"`
}

// Service is one system service.
type Service struct {
	Name        string `json:"name"`
	Active      string `json:"active"`
	Sub         string `json:"sub,omitempty"`
	Description string `json:"description,omitempty"`
}

// Count returns the number of services in the given state.
func (s Services) Count(active string) int {
	n := 0
	for _, u := range s.Units {
		if u.Active == active {
			n++
		}
	}
	return n
}

func probeServices(ctx context.Context, h *Host) (Services, Check) {
	c := Check{Status: OK}
	s := Services{Manager: h.initSystem()}
	if !h.Systemd() {
		s.DefaultTarget = defaultRunlevel(h.FS.ReadString("/etc/inittab"))
		scripts := h.FS.Glob("/etc/init.d/*")
		if len(scripts) == 0 {
			c.Status = Unknown
			c.note("no supported service manager was found")
			return s, c
		}
		for _, p := range scripts {
			if st, err := h.FS.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
				s.Units = append(s.Units, Service{Name: path.Base(p), Active: "unknown"})
			}
		}
		c.note("init scripts are listed without their state; checking it would mean running each script")
		return s, c
	}
	out, err := h.output(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", "--full")
	if err != nil {
		c.fail("systemctl", err)
		return s, c
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[1] == "not-found" {
			continue
		}
		s.Units = append(s.Units, Service{Name: strings.TrimSuffix(f[0], ".service"), Active: f[2], Sub: f[3],
			Description: strings.Join(f[4:], " ")})
	}
	// Exits non-zero for every state other than "running", but still prints it.
	st, err := h.output(ctx, "systemctl", "is-system-running")
	if s.State = strings.TrimSpace(st); s.State == "" && err != nil {
		c.note("overall state: %v", err)
	}
	if t, err := h.output(ctx, "systemctl", "get-default"); err != nil {
		c.note("default target: %v", err)
	} else {
		s.DefaultTarget = strings.TrimSpace(t)
	}
	return s, c
}

func defaultRunlevel(inittab string) string {
	for _, l := range strings.Split(inittab, "\n") {
		if f := strings.Split(strings.TrimSpace(l), ":"); len(f) >= 3 && f[2] == "initdefault" {
			return "runlevel " + f[1]
		}
	}
	return ""
}

// unitQuery names a unit and, for systems without systemd, the process that
// shows it is running (at most 15 characters, as the kernel stores it).
type unitQuery struct{ Unit, Process string }

// Unit is the state of a named service.
type Unit struct {
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Startup   string `json:"startup,omitempty"`
}

// units looks up several services. The note is set if the answer is partial.
func (h *Host) units(ctx context.Context, qs ...unitQuery) (map[string]Unit, string) {
	out := map[string]Unit{}
	if !h.Systemd() {
		procs := h.processes()
		for _, q := range qs {
			out[q.Unit] = Unit{Installed: h.FS.Exists("/etc/init.d/" + q.Unit), Active: q.Process != "" && procs[q.Process]}
		}
		return out, ""
	}
	args := []string{"show", "-p", "LoadState,ActiveState,UnitFileState", "--no-pager", "--"}
	for _, q := range qs {
		if !strings.Contains(q.Unit, ".") {
			q.Unit += ".service"
		}
		args = append(args, q.Unit)
	}
	s, err := h.output(ctx, "systemctl", args...)
	blocks := strings.Split(strings.TrimSpace(s), "\n\n")
	if err == nil && len(blocks) != len(qs) {
		err = errors.New("unexpected systemctl output")
	}
	if err != nil {
		return out, "service state: " + err.Error()
	}
	for i, b := range blocks {
		kv := keyValues(b)
		out[qs[i].Unit] = Unit{Installed: kv["LoadState"] == "loaded" || kv["LoadState"] == "masked",
			Active: kv["ActiveState"] == "active", Startup: kv["UnitFileState"]}
	}
	return out, ""
}

// Packages describes the package managers.
type Packages struct {
	APT          string   `json:"apt,omitempty"`
	Installed    int      `json:"installed"`
	Broken       []string `json:"broken,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
	Sources      []string `json:"sources"`
	Suites       []string `json:"suites"`
	Others       []string `json:"others,omitempty"`
}

func probePackages(ctx context.Context, h *Host) (Packages, Check) {
	c := Check{Status: OK}
	var p Packages
	b, err := h.FS.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		c.fail("dpkg database", err)
		return p, c
	}
	for _, para := range strings.Split(string(b), "\n\n") {
		var name, version, status string
		for _, l := range strings.Split(para, "\n") {
			if v, ok := strings.CutPrefix(l, "Package: "); ok {
				name = v
			} else if v, ok := strings.CutPrefix(l, "Status: "); ok {
				status = v
			} else if v, ok := strings.CutPrefix(l, "Version: "); ok {
				version = v
			} else if v, ok := strings.CutPrefix(l, "Architecture: "); ok && name == "dpkg" {
				p.Architecture = v
			}
		}
		f := strings.Fields(status) // want, error flag, state
		if len(f) != 3 {
			continue
		}
		switch f[2] {
		case "installed":
			p.Installed++
			if name == "apt" {
				p.APT = version
			}
		case "config-files", "not-installed":
		default:
			p.Broken = append(p.Broken, name+" ("+f[2]+")")
		}
	}
	p.Sources, p.Suites = aptSources(h)
	for _, t := range []string{"flatpak", "snap", "nala", "aptitude"} {
		if h.HasTool(t) {
			p.Others = append(p.Others, t)
		}
	}
	return p, c
}

// aptSources returns the active source files and the suites they name.
func aptSources(h *Host) (files, suites []string) {
	seen := map[string]bool{}
	for _, p := range append([]string{"/etc/apt/sources.list"}, append(h.FS.Glob("/etc/apt/sources.list.d/*.list"), h.FS.Glob("/etc/apt/sources.list.d/*.sources")...)...) {
		s := h.FS.ReadString(p)
		used := false
		if strings.HasSuffix(p, ".sources") {
			for _, para := range strings.Split(s, "\n\n") {
				var names []string
				enabled := true
				for _, l := range strings.Split(para, "\n") {
					k, v, _ := strings.Cut(l, ":")
					switch strings.ToLower(k) {
					case "suites":
						names = strings.Fields(v)
					case "enabled":
						enabled = !strings.EqualFold(strings.TrimSpace(v), "no")
					}
				}
				if enabled && len(names) > 0 {
					used = true
					for _, n := range names {
						seen[n] = true
					}
				}
			}
		} else {
			for _, l := range strings.Split(s, "\n") {
				l, _, _ = strings.Cut(l, "#")
				if a := strings.IndexByte(l, '['); a >= 0 {
					if b := strings.IndexByte(l[a:], ']'); b > 0 {
						l = l[:a] + l[a+b+1:]
					}
				}
				if f := strings.Fields(l); len(f) >= 3 && (f[0] == "deb" || f[0] == "deb-src") {
					used = true
					seen[f[2]] = true
				}
			}
		}
		if used {
			files = append(files, p)
		}
	}
	return files, sortedKeys(seen)
}

// Firewall lists the firewall tools and which of them is in charge.
type Firewall struct {
	Backends []Backend `json:"backends"`
}

// Backend is an installed firewall tool.
type Backend struct {
	Name   string `json:"name"`
	Status string `json:"status"` // active, inactive or unknown
	Detail string `json:"detail,omitempty"`
}

func probeFirewall(ctx context.Context, h *Host) (Firewall, Check) {
	c := Check{Status: OK}
	var f Firewall
	units, note := h.units(ctx, unitQuery{"firewalld", "firewalld"}, unitQuery{"nftables", ""})
	if note != "" {
		c.note("%s", note)
	}
	if h.HasTool("ufw") {
		b := Backend{Name: "ufw", Status: "unknown"}
		if raw, err := h.FS.ReadFile("/etc/ufw/ufw.conf"); err != nil {
			b.Detail = err.Error()
		} else if strings.EqualFold(keyValues(string(raw))["ENABLED"], "yes") {
			b.Status, b.Detail = "active", "enabled in ufw.conf"
		} else {
			b.Status = "inactive"
		}
		f.Backends = append(f.Backends, b)
	}
	if u := units["firewalld"]; u.Installed {
		b := Backend{Name: "firewalld", Status: "inactive"}
		if u.Active {
			b.Status = "active"
		}
		f.Backends = append(f.Backends, b)
	}
	// Only root can read the rules. Being installed does not mean being in use.
	rules := func(name, tool string, count func(string) int, args ...string) {
		if !h.HasTool(tool) {
			return
		}
		b := Backend{Name: name, Status: "unknown"}
		out, err := h.output(ctx, tool, args...)
		var ee *execx.ExitError
		switch {
		case err == nil && count(out) > 0:
			b.Status, b.Detail = "active", "rules are loaded"
		case err == nil:
			b.Status, b.Detail = "inactive", "no rules are loaded"
		case errors.As(err, &ee) && strings.Contains(strings.ToLower(ee.Stderr), "permi"):
			b.Detail = "reading the rules needs root"
			c.Status = NeedsPrivilege
		default:
			b.Detail = err.Error()
		}
		f.Backends = append(f.Backends, b)
	}
	rules("nftables", "nft", func(s string) int { return strings.Count(s, "chain ") }, "list", "ruleset")
	rules("iptables", "iptables", func(s string) int {
		return strings.Count("\n"+s, "\n-A ") + strings.Count(s, " DROP\n") + strings.Count(s, " REJECT\n")
	}, "-S")
	if len(f.Backends) == 0 {
		c.Status = Absent
		c.note("none of ufw, firewalld, nftables or iptables is installed")
	}
	return f, c
}

// Containers lists container engines.
type Containers struct {
	Engines []Engine `json:"engines"`
}

// Engine is an installed container engine.
type Engine struct {
	Name    string   `json:"name"`
	Version string   `json:"version,omitempty"`
	Daemon  string   `json:"daemon"`
	Plugins []string `json:"plugins,omitempty"`
}

func probeContainers(ctx context.Context, h *Host) (Containers, Check) {
	c := Check{Status: OK}
	var out Containers
	units, note := h.units(ctx, unitQuery{"docker", "dockerd"}, unitQuery{"containerd", "containerd"}, unitQuery{"lxc", ""})
	if note != "" {
		c.note("%s", note)
	}
	state := func(name string) string {
		u, known := units[name]
		switch {
		case !known:
			return "unknown"
		case u.Active:
			return "running"
		case u.Installed:
			return "stopped"
		}
		return "not installed"
	}
	for _, e := range []struct{ name, tool, unit string }{{"Docker", "docker", "docker"}, {"containerd", "containerd", "containerd"}, {"Podman", "podman", ""}, {"LXC", "lxc-start", "lxc"}} {
		if !h.HasTool(e.tool) && (e.unit == "" || !units[e.unit].Installed) {
			continue
		}
		eng := Engine{Name: e.name, Daemon: "none needed"}
		if e.unit != "" {
			eng.Daemon = state(e.unit)
		}
		if e.tool == "docker" || e.tool == "podman" {
			// --version answers locally and does not contact the daemon.
			v, err := h.output(ctx, e.tool, "--version")
			if err == nil {
				eng.Version = strings.TrimSpace(v)
			}
		}
		if e.tool == "docker" {
			for _, p := range []string{"compose", "buildx"} {
				for _, d := range []string{"/usr/libexec/docker/cli-plugins/", "/usr/lib/docker/cli-plugins/", "/usr/local/lib/docker/cli-plugins/"} {
					if h.FS.Exists(d + "docker-" + p) {
						eng.Plugins = append(eng.Plugins, p)
						break
					}
				}
			}
			if h.HasTool("docker-compose") {
				eng.Plugins = append(eng.Plugins, "docker-compose (standalone)")
			}
		}
		out.Engines = append(out.Engines, eng)
	}
	if len(out.Engines) == 0 {
		c.Status = Absent
	}
	return out, c
}

// Virtualization describes support for running virtual machines.
type Virtualization struct {
	CPU       string   `json:"cpu"`
	KVMDevice bool     `json:"kvm_device"`
	QEMU      []string `json:"qemu,omitempty"`
	Libvirt   string   `json:"libvirt"`
	Networks  []string `json:"libvirt_networks,omitempty"`
}

func probeVirtualization(ctx context.Context, h *Host) (Virtualization, Check) {
	c := Check{Status: OK}
	v := Virtualization{CPU: "not reported", KVMDevice: h.FS.Exists("/dev/kvm"), Libvirt: "not installed"}
	var w Hardware
	parseCPU(&w, h.FS.ReadString("/proc/cpuinfo"))
	for _, f := range w.CPUFlags {
		switch f {
		case "vmx":
			v.CPU = "Intel VT-x"
		case "svm":
			v.CPU = "AMD-V"
		}
	}
	for _, p := range h.FS.Glob("/usr/bin/qemu-system-*") {
		v.QEMU = append(v.QEMU, strings.TrimPrefix(path.Base(p), "qemu-system-"))
	}
	units, note := h.units(ctx, unitQuery{"libvirtd", "libvirtd"}, unitQuery{"libvirtd.socket", ""}, unitQuery{"virtqemud", "virtqemud"}, unitQuery{"virtqemud.socket", ""})
	if note != "" {
		c.note("%s", note)
		v.Libvirt = "unknown"
	}
	switch {
	case units["libvirtd"].Active || units["virtqemud"].Active:
		v.Libvirt = "running"
	case units["libvirtd.socket"].Active || units["virtqemud.socket"].Active:
		v.Libvirt = "starts on demand"
	case units["libvirtd"].Installed || units["virtqemud"].Installed:
		v.Libvirt = "stopped"
	}
	// Only link names are read here: asking libvirt would start its daemon.
	for _, p := range h.FS.Glob("/sys/class/net/virbr*") {
		v.Networks = append(v.Networks, path.Base(p))
	}
	if !v.KVMDevice && len(v.QEMU) == 0 && v.Libvirt == "not installed" {
		c.Status = Absent
	}
	return v, c
}

// Cockpit describes the web console.
type Cockpit struct {
	Installed bool   `json:"installed"`
	Socket    string `json:"socket,omitempty"`
	Startup   string `json:"startup,omitempty"`
}

func probeCockpit(ctx context.Context, h *Host) (Cockpit, Check) {
	units, note := h.units(ctx, unitQuery{"cockpit.socket", ""})
	if note != "" {
		return Cockpit{}, Check{Status: Unknown, Notes: []string{note}}
	}
	u := units["cockpit.socket"]
	if !u.Installed {
		return Cockpit{}, Check{Status: Absent}
	}
	k := Cockpit{Installed: true, Socket: "stopped", Startup: u.Startup}
	if u.Active {
		k.Socket = "listening"
	}
	return k, Check{Status: OK}
}

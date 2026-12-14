package docker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Kinds of points.
const (
	PointPrivileged = "privileged"
	PointHost       = "host"
	PointRights     = "rights"
	PointShield     = "shield"
	PointDevice     = "device"
	PointSocket     = "socket"
	PointDirectory  = "directory"
	PointUnknown    = "unknown"
)

// Point is something that lets a container reach beyond itself.
type Point struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// hostAccess are the settings of a container that open the computer to it.
type hostAccess struct {
	Privileged                bool
	PidMode, IpcMode, UTSMode string
	UsernsMode, CgroupnsMode  string
	CapAdd, SecurityOpt       []string
	DeviceCgroupRules         []string
	Devices                   []struct{ PathOnHost string }
	VolumesFrom               []string
	// DeviceRequests ask for graphics cards and the like. MaskedPaths are
	// hidden parts of the kernel; an empty list, unlike none, hides nothing.
	DeviceRequests            []json.RawMessage
	MaskedPaths               *[]string
	apiSocket, privilegedHook bool
}

// strong rights let a program take over the computer or watch others.
var strong = []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "SYS_BOOT", "SYS_TIME", "NET_ADMIN", "DAC_READ_SEARCH", "BPF", "PERFMON",
	"MAC_ADMIN", "MAC_OVERRIDE", "SYSLOG", "AUDIT_CONTROL", "CHECKPOINT_RESTORE"}

func (h hostAccess) points(network string) (out []Point) {
	add := func(kind, format string, a ...any) { out = append(out, Point{kind, fmt.Sprintf(format, a...)}) }
	if h.Privileged {
		add(PointPrivileged, "it is privileged: its programs control this computer like root")
	}
	if h.privilegedHook {
		add(PointPrivileged, "it runs a privileged command at its start or end")
	}
	if h.apiSocket {
		add(PointSocket, "it gets the socket of Docker, and with that control over this computer")
	}
	for _, x := range []struct{ mode, what string }{
		{network, "uses the network of this computer directly, so it is not separated from it"},
		{h.PidMode, "sees and can stop the programs of this computer"},
		{h.IpcMode, "shares memory with the programs of this computer"},
		{h.UsernsMode, "has the same root user as this computer, even where Docker would separate them"},
	} {
		if x.mode == "host" {
			add(PointHost, "it %s", x.what)
		}
	}
	for _, c := range h.CapAdd {
		c = strings.TrimPrefix(strings.ToUpper(c), "CAP_")
		if slices.Contains(strong, c) {
			add(PointRights, "it has the extra right %s", c)
		}
	}
	for _, o := range h.SecurityOpt {
		k, v, ok := strings.Cut(strings.ReplaceAll(o, "=", ":"), ":")
		switch {
		case k == "systempaths": // only in files; Docker turns it into MaskedPaths
			h.MaskedPaths = &[]string{}
		case ok && v == "unconfined":
			add(PointShield, "the protection %s is switched off for it", k)
		case k == "label" && v == "disable" && !h.Privileged && h.PidMode != "host" && h.IpcMode != "host": // else Docker adds it by itself
			add(PointShield, "the protection SELinux is switched off for it")
		}
	}
	if h.MaskedPaths != nil && len(*h.MaskedPaths) == 0 && !h.Privileged {
		add(PointShield, "protected parts of the kernel are visible to it")
	}
	for _, d := range h.Devices {
		add(PointDevice, "it uses the device %s directly", d.PathOnHost)
	}
	if len(h.DeviceRequests) > 0 {
		add(PointDevice, "it uses a graphics card or another device directly")
	}
	if len(h.DeviceCgroupRules) > 0 {
		add(PointDevice, "it may use additional devices")
	}
	return
}

// places are the directories of this computer that containers should not get.
type places struct {
	fs fsx.FS
	// inside is refused with everything below it, holds only as a whole,
	// because it contains one of the others. Both lead from an inode to the
	// usual path, so that another mount of the same directory is recognised.
	inside, holds map[string]string
	paths         []string
	parents       []string
	mounts        []string
}

var guarded = []string{"/etc", "/boot", "/efi", "/proc", "/sys", "/dev", "/run", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/root", "/snap",
	"/var/lib/dast", "/var/lib/dpkg", "/var/lib/apt", "/var/lib/systemd", "/var/lib/containerd", "/var/lib/libvirt", "/var/lib/sudo", "/var/spool/cron", root}

// Files in a home directory that decide how its owner logs in.
var guardedHome = []string{".ssh", ".gnupg", ".profile", ".bashrc", ".bash_profile", ".bash_login", ".zshrc", ".config/systemd", ".config/autostart"}

// harmless are parts of guarded places that many containers read.
var harmless = []string{"/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/etc/ssl/certs", "/usr/share/ca-certificates", "/usr/local/share/ca-certificates"}

func lookPlaces(env *operation.Env, dataRoot string) places {
	p := places{fs: env.FS, inside: map[string]string{}, holds: map[string]string{}}
	p.paths = slices.Clone(guarded)
	if dataRoot != "" && !slices.Contains(p.paths, dataRoot) {
		p.paths = append(p.paths, dataRoot)
	}
	for _, l := range strings.Split(env.FS.ReadString("/etc/passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) > 5 && path.IsAbs(f[5]) && path.Dir(path.Clean(f[5])) != "/" && (strings.HasPrefix(f[5], "/home/") || len(f[2]) > 3 && f[2] != "65534") {
			for _, g := range guardedHome {
				p.paths = append(p.paths, path.Join(f[5], g))
			}
		}
	}
	for _, d := range p.paths {
		if id, err := identity(env.FS.Host(d)); err == nil {
			p.inside[id] = d
		}
		for up := path.Dir(d); ; up = path.Dir(up) {
			if !slices.Contains(p.parents, up) {
				p.parents = append(p.parents, up)
				if id, err := identity(env.FS.Host(up)); err == nil {
					p.holds[id] = up
				}
			}
			if up == "/" {
				break
			}
		}
	}
	for _, l := range strings.Split(env.FS.ReadString("/proc/self/mountinfo"), "\n") {
		if f := strings.Fields(l); len(f) > 4 {
			p.mounts = append(p.mounts, strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(f[4]))
		}
	}
	return p
}

func below(p, dir string) bool { return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/") }

// resolve follows symbolic links, also if the last parts do not exist yet.
func (g places) resolve(p string) (string, error) {
	p = path.Clean(p)
	top := strings.TrimSuffix(g.fs.Host("/"), "/")
	rest := ""
	for q := p; ; q = path.Dir(q) {
		host, err := filepath.EvalSymlinks(g.fs.Host(q))
		if err == nil {
			in, ok := strings.CutPrefix(host, top)
			if !ok {
				return "", fmt.Errorf("%s leads to an unknown place", p)
			}
			return path.Join("/", in, rest), nil
		}
		if !errors.Is(err, fs.ErrNotExist) || q == "/" {
			return "", err
		}
		if _, err := g.fs.Lstat(q); err == nil {
			return "", fmt.Errorf("the link %s leads nowhere", q)
		}
		rest = path.Join(path.Base(q), rest)
	}
}

// check tells why a directory or file of this computer should stay out of
// containers. It returns the real path, and the guarded one that it touches.
func (g places) check(p string, readOnly bool) (real, guard string, err error) {
	if !path.IsAbs(p) {
		return p, "", fmt.Errorf("%s is not a full path", p)
	}
	if real, err = g.resolve(p); err != nil {
		return p, "", err
	}
	if readOnly && slices.ContainsFunc(harmless, func(h string) bool { return below(real, h) || below(path.Clean(p), h) }) {
		return real, "", nil
	}
	for _, d := range g.paths {
		if below(real, d) {
			return real, d, nil
		}
	}
	if slices.Contains(g.parents, real) {
		return real, real, nil
	}
	// The same directory can be mounted at a second place.
	for q := real; q != "/"; q = path.Dir(q) {
		id, err := identity(g.fs.Host(q))
		if err != nil {
			continue
		}
		if d := g.inside[id]; d != "" {
			return real, d, nil
		}
		if d := g.holds[id]; d != "" && q == real {
			return real, d, nil
		}
	}
	for _, m := range g.mounts {
		if m == real || !below(m, real) {
			continue
		}
		if id, err := identity(g.fs.Host(m)); err == nil {
			if d := g.inside[id] + g.holds[id]; d != "" {
				return real, d, nil
			}
		}
	}
	return real, "", nil
}

// socket tells whether a path is the socket of Docker or contains it.
func socket(p string) bool {
	return slices.Contains([]string{"/run/docker.sock", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock"}, p)
}

// points judges the mounts of a container.
func (g places) points(mounts []Mount) (out []Point) {
	for _, m := range mounts {
		p := m.Source
		if m.Type == "volume" {
			p = m.Device
		}
		if m.Type != "bind" && m.Type != "volume" || !path.IsAbs(p) {
			continue
		}
		how := "can change"
		if m.ReadOnly {
			how = "can read"
		}
		real, guard, err := g.check(p, m.ReadOnly)
		switch {
		case err != nil:
			out = append(out, Point{PointUnknown, fmt.Sprintf("it %s %s, and DAST cannot tell what that is (%v)", how, p, err)})
		case socket(path.Clean(p)) || socket(real):
			out = append(out, Point{PointSocket, "it gets the socket of Docker, and with that control over this computer"})
		case guard != "" && guard != real && !below(real, guard):
			out = append(out, Point{PointDirectory, fmt.Sprintf("it %s %s, which leads to %s of this computer", how, p, guard)})
		case guard != "":
			out = append(out, Point{PointDirectory, fmt.Sprintf("it %s %s of this computer", how, real)})
		}
	}
	return
}

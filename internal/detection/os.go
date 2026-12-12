package detection

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// OS describes the distribution and the running kernel.
type OS struct {
	Name            string    `json:"name"`
	ID              string    `json:"id"`
	IDLike          []string  `json:"id_like,omitempty"`
	VersionID       string    `json:"version_id,omitempty"`
	Codename        string    `json:"codename,omitempty"`
	UbuntuCodename  string    `json:"ubuntu_codename,omitempty"`
	DebianCodename  string    `json:"debian_codename,omitempty"`
	DebianVersion   string    `json:"debian_version,omitempty"`
	Kernel          string    `json:"kernel"`
	KernelBuild     string    `json:"kernel_build"`
	Machine         string    `json:"machine"`
	DebArch         string    `json:"deb_arch"`
	Hostname        string    `json:"hostname"`
	Init            string    `json:"init"`
	UptimeSeconds   int64     `json:"uptime_seconds"`
	LoadAverage     string    `json:"load_average"`
	LocalTime       time.Time `json:"local_time"`
	Timezone        string    `json:"timezone"`
	VirtualPlatform string    `json:"virtual_platform"`
}

var debArch = map[string]string{"x86_64": "amd64", "aarch64": "arm64", "armv7l": "armhf",
	"i686": "i386", "i386": "i386", "ppc64le": "ppc64el", "s390x": "s390x", "riscv64": "riscv64"}

func probeOS(ctx context.Context, h *Host) (OS, Check) {
	c := Check{Status: OK}
	o := OS{LocalTime: h.Now(), DebianVersion: h.FS.ReadString("/etc/debian_version")}

	raw, err := h.FS.ReadFile("/etc/os-release")
	if err != nil {
		raw, err = h.FS.ReadFile("/usr/lib/os-release")
	}
	if err != nil {
		c.fail("os-release", err)
		c.Status = Unknown
	}
	kv := keyValues(string(raw))
	o.Name, o.ID, o.VersionID, o.Codename = kv["PRETTY_NAME"], kv["ID"], kv["VERSION_ID"], kv["VERSION_CODENAME"]
	o.UbuntuCodename, o.DebianCodename = kv["UBUNTU_CODENAME"], kv["DEBIAN_CODENAME"]
	o.IDLike = strings.Fields(kv["ID_LIKE"])

	if o.Kernel, o.KernelBuild, o.Machine, o.Hostname, err = h.Uname(); err != nil {
		c.fail("kernel", err)
	}
	o.DebArch = debArch[o.Machine]

	if f := strings.Fields(h.FS.ReadString("/proc/uptime")); len(f) > 0 {
		s, _ := strconv.ParseFloat(f[0], 64)
		o.UptimeSeconds = int64(s)
	}
	if f := strings.Fields(h.FS.ReadString("/proc/loadavg")); len(f) >= 3 {
		o.LoadAverage = strings.Join(f[:3], " ")
	}
	if o.Timezone = h.FS.ReadString("/etc/timezone"); o.Timezone == "" {
		if l, err := h.FS.Readlink("/etc/localtime"); err == nil {
			if _, z, ok := strings.Cut(l, "zoneinfo/"); ok {
				o.Timezone = z
			}
		}
	}
	o.Init = h.initSystem()

	switch out, err := h.output(ctx, "systemd-detect-virt"); {
	case strings.TrimSpace(out) != "": // exits 1 when the answer is "none"
		o.VirtualPlatform = strings.TrimSpace(out)
	case err != nil && strings.Contains(h.FS.ReadString("/proc/cpuinfo"), " hypervisor"):
		o.VirtualPlatform = "unidentified virtual machine"
	default:
		o.VirtualPlatform = "none detected"
	}
	return o, c
}

func (h *Host) initSystem() string {
	if h.Systemd() {
		return "systemd"
	}
	switch name := h.FS.ReadString("/proc/1/comm"); {
	case name == "init" && h.FS.Exists("/run/openrc"):
		return "openrc"
	case name == "init" && h.FS.Exists("/etc/inittab"):
		return "sysvinit"
	case name == "runit":
		return "runit"
	case name != "":
		return name
	}
	return "unknown"
}

package virt

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Host is what this computer offers to virtual machines.
type Host struct {
	Arch string `json:"arch"`
	// CPUs are the numbers of the processors that are switched on.
	CPUs []int `json:"cpus"`
	// Technology is VT-x, AMD-V or the like, "" if the processor has none.
	Technology string   `json:"technology,omitempty"`
	KVM        bool     `json:"kvm,omitempty"`
	Modules    []string `json:"modules,omitempty"`
	// Nested tells whether machines may contain machines, "" if unknown.
	Nested string `json:"nested,omitempty"`
	// IOMMU is set if devices could be passed to a machine.
	IOMMU bool `json:"iommu,omitempty"`
	// Inside names the system that runs this computer as a virtual machine.
	Inside    string     `json:"inside,omitempty"`
	Memory    int64      `json:"memory"`
	Available int64      `json:"available"`
	Hugepages []Hugepage `json:"hugepages,omitempty"`
	Firmware  []Firmware `json:"firmware,omitempty"`
	TPM       bool       `json:"tpm,omitempty"` // swtpm with its tools
	// LVM is set if libvirt can use volume groups as pools.
	LVM      bool   `json:"lvm,omitempty"`
	Emulator string `json:"emulator,omitempty"` // the QEMU for this processor
	Systems  int    `json:"systems"`            // known to the libosinfo database
}

// Hugepage is a kind of large memory pages that was set aside.
type Hugepage struct {
	Size  int64 `json:"size"`
	Total int64 `json:"total"`
	Free  int64 `json:"free"`
}

// Firmware is a UEFI firmware that QEMU can use.
type Firmware struct {
	Code   string `json:"code"`
	Vars   string `json:"vars"`
	Secure bool   `json:"secure,omitempty"` // checks signatures
	// Keys is set if the usual keys of Microsoft are in Vars.
	Keys bool `json:"keys,omitempty"`
}

// UEFI finds the firmware for a machine. Secure Boot only helps with keys.
func (h Host) UEFI(secure bool) (Firmware, bool) {
	for _, f := range h.Firmware {
		if f.Secure == secure && (!secure || f.Keys) {
			return f, true
		}
	}
	return Firmware{}, false
}

// Trouble explains why machines would be slow or impossible, or "".
func (h Host) Trouble() string {
	switch {
	case h.KVM:
		return ""
	case h.Inside != "" && h.Technology == "":
		return "this computer is itself a virtual machine (" + h.Inside + ") and may not run others. Its host has to allow it, which is called nested virtualization"
	case h.Technology == "" && h.Arch == "x86_64":
		return "the processor shows neither VT-x nor AMD-V. Often they are only switched off in the firmware settings of the computer"
	case h.Technology != "":
		return "the processor could do it, but the kernel does not offer KVM. Often virtualization is switched off in the firmware settings of the computer"
	}
	return "the kernel does not offer KVM (/dev/kvm)"
}

// numbers reads "0-3,8" as used by the kernel.
func numbers(s string) (out []int) {
	for _, p := range strings.Split(strings.TrimSpace(s), ",") {
		a, b, ok := strings.Cut(p, "-")
		x, err := strconv.Atoi(a)
		y := x
		if ok && err == nil {
			y, err = strconv.Atoi(b)
		}
		if err != nil || y-x > 1<<16 {
			continue
		}
		for ; x <= y; x++ {
			out = append(out, x)
		}
	}
	return
}

func lookHost(ctx context.Context, env *operation.Env) (h Host) {
	f := env.FS
	if r, err := env.Run.Run(ctx, execx.Cmd{Name: "uname", Args: []string{"-m"}}); err == nil {
		h.Arch = strings.TrimSpace(r.Stdout)
	}
	h.CPUs = numbers(f.ReadString("/sys/devices/system/cpu/online"))
	for _, l := range strings.Split(f.ReadString("/proc/cpuinfo"), "\n") {
		k, v, _ := strings.Cut(l, ":")
		if strings.TrimSpace(k) != "flags" {
			continue
		}
		for _, w := range strings.Fields(v) {
			switch w {
			case "vmx":
				h.Technology = "VT-x"
			case "svm":
				h.Technology = "AMD-V"
			}
		}
		break
	}
	h.KVM = f.Exists("/dev/kvm")
	for _, m := range []string{"kvm", "kvm_intel", "kvm_amd"} {
		if f.Exists("/sys/module/" + m) {
			h.Modules = append(h.Modules, m)
			if v := f.ReadString("/sys/module/" + m + "/parameters/nested"); v != "" {
				h.Nested = map[bool]string{true: "yes", false: "no"}[v == "Y" || v == "1"]
			}
		}
	}
	if h.Arch == "aarch64" && h.KVM {
		h.Technology = "ARM virtualization"
	}
	h.IOMMU = len(f.Glob("/sys/kernel/iommu_groups/*")) > 0
	if r, err := env.Run.Run(ctx, execx.Cmd{Name: "systemd-detect-virt", Args: []string{"--vm"}}); err == nil {
		if s := strings.TrimSpace(r.Stdout); s != "none" {
			h.Inside = clean(s)
		}
	}
	for _, l := range strings.Split(f.ReadString("/proc/meminfo"), "\n") {
		w := strings.Fields(l)
		if len(w) > 1 && w[0] == "MemTotal:" {
			h.Memory = number(w[1]) << 10
		} else if len(w) > 1 && w[0] == "MemAvailable:" {
			h.Available = number(w[1]) << 10
		}
	}
	for _, d := range f.Glob("/sys/kernel/mm/hugepages/hugepages-*kB") {
		p := Hugepage{Size: number(strings.TrimSuffix(strings.TrimPrefix(path.Base(d), "hugepages-"), "kB")) << 10,
			Total: number(f.ReadString(d + "/nr_hugepages")), Free: number(f.ReadString(d + "/free_hugepages"))}
		if p.Total > 0 {
			h.Hugepages = append(h.Hugepages, p)
		}
	}
	h.Firmware = firmwares(f, h.Arch)
	_, err1 := env.Run.Look("swtpm")
	_, err2 := env.Run.Look("swtpm_setup")
	h.TPM = err1 == nil && err2 == nil
	h.LVM = len(f.Glob("/usr/lib/*/libvirt/storage-backend/libvirt_storage_backend_logical.so")) > 0
	for _, n := range []string{"qemu-system-" + h.Arch, "kvm"} {
		if p := "/usr/bin/" + n; f.Exists(p) && h.Emulator == "" {
			h.Emulator = p
		}
	}
	h.Systems = len(f.Glob(osinfoDir + "/os/*/*.xml"))
	return h
}

// firmwares reads the descriptions that come with the firmware files. A file
// in /etc replaces one of the same name; an empty one hides it.
func firmwares(f fsx.FS, arch string) (out []Firmware) {
	files := map[string]string{}
	for _, d := range []string{"/usr/share/qemu/firmware", "/etc/qemu/firmware"} {
		for _, p := range f.Glob(d + "/*.json") {
			files[path.Base(p)] = p
		}
	}
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := f.ReadFile(files[n])
		if err != nil || len(b) == 0 {
			continue
		}
		var d struct {
			Types   []string `json:"interface-types"`
			Mapping struct {
				Device string
				Mode   string
				Exec   struct {
					File   string `json:"filename"`
					Format string
				} `json:"executable"`
				Vars struct {
					File   string `json:"filename"`
					Format string
				} `json:"nvram-template"`
			}
			Targets []struct {
				Arch     string `json:"architecture"`
				Machines []string
			}
			Features []string
		}
		if json.Unmarshal(b, &d) != nil || !slices.Contains(d.Types, "uefi") || d.Mapping.Device != "flash" ||
			d.Mapping.Mode != "" && d.Mapping.Mode != "split" || d.Mapping.Exec.Format != "raw" || d.Mapping.Vars.Format != "raw" {
			continue
		}
		fits := false
		for _, t := range d.Targets {
			fits = fits || t.Arch == arch && slices.ContainsFunc(t.Machines, func(m string) bool {
				return strings.HasPrefix(m, "pc-q35") || strings.HasPrefix(m, "virt")
			})
		}
		if !fits || !f.Exists(d.Mapping.Exec.File) || !f.Exists(d.Mapping.Vars.File) {
			continue
		}
		out = append(out, Firmware{Code: d.Mapping.Exec.File, Vars: d.Mapping.Vars.File, Secure: slices.Contains(d.Features, "secure-boot"), Keys: slices.Contains(d.Features, "enrolled-keys")})
	}
	return
}

// --- operating systems

const osinfoDir = "/usr/share/osinfo"

// System is an operating system from the libosinfo database.
type System struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Family string `json:"family,omitempty"`
	Date   string `json:"date,omitempty"` // of its release
	Ended  string `json:"ended,omitempty"`
	// What it should have: bytes and a number of processors, 0 if unknown.
	Memory int64 `json:"memory,omitempty"`
	Disk   int64 `json:"disk,omitempty"`
	CPUs   int   `json:"cpus,omitempty"`
}

// Windows needs other devices, because it has no drivers for those of QEMU.
func (s System) Windows() bool {
	return strings.HasPrefix(s.Family, "win") || strings.Contains(s.ID, "microsoft.com/win")
}

type osResources struct {
	Memory  int64 `xml:"ram"`
	Storage int64 `xml:"storage"`
	CPUs    int   `xml:"n-cpus"`
}

func parseSystem(b []byte) (System, bool) {
	var x struct {
		OS struct {
			ID      string `xml:"id,attr"`
			Name    string `xml:"name"`
			Family  string `xml:"family"`
			Release string `xml:"release-date"`
			End     string `xml:"eol-date"`
			Status  string `xml:"release-status"`
			Res     []struct {
				Arch        string       `xml:"arch,attr"`
				Minimum     *osResources `xml:"minimum"`
				Recommended *osResources `xml:"recommended"`
			} `xml:"resources"`
		} `xml:"os"`
	}
	if xml.Unmarshal(b, &x) != nil || x.OS.ID == "" || x.OS.Name == "" {
		return System{}, false
	}
	s := System{ID: clean(x.OS.ID), Name: clean(x.OS.Name), Family: x.OS.Family, Date: x.OS.Release, Ended: x.OS.End}
	for _, r := range x.OS.Res {
		if r.Arch != "all" && r.Arch != "x86_64" {
			continue
		}
		for _, q := range []*osResources{r.Minimum, r.Recommended} {
			if q != nil {
				s.Memory, s.Disk, s.CPUs = max(s.Memory, q.Memory), max(s.Disk, q.Storage), max(s.CPUs, q.CPUs)
			}
		}
	}
	return s, true
}

// Systems lists the operating systems that the database knows, the newest
// first. Everybody may read it.
func Systems(f fsx.FS) (out []System) {
	for _, p := range f.Glob(osinfoDir + "/os/*/*.xml") {
		if b, err := f.ReadFile(p); err == nil {
			if s, ok := parseSystem(b); ok {
				out = append(out, s)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b System) int { return strings.Compare(b.Date, a.Date) })
	return
}

func findSystem(f fsx.FS, id string) (System, error) {
	if id == "" {
		return System{}, nil
	}
	for _, s := range Systems(f) {
		if s.ID == id {
			return s, nil
		}
	}
	return System{}, fmt.Errorf("the system %q is not in the libosinfo database", cut(clean(id), 100))
}

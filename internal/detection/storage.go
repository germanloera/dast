package detection

import (
	"context"
	"path"
	"strconv"
	"strings"
)

// Storage lists block devices, mounted filesystems and swap areas.
type Storage struct {
	Disks  []Disk  `json:"disks"`
	Mounts []Mount `json:"mounts"`
	Swap   []Swap  `json:"swap"`
}

// Disk is a whole block device.
type Disk struct {
	Name       string      `json:"name"`
	Model      string      `json:"model,omitempty"`
	Size       uint64      `json:"size"`
	Kind       string      `json:"kind"`
	FSType     string      `json:"fs_type,omitempty"`
	Partitions []Partition `json:"partitions,omitempty"`
}

// Partition is a part of a Disk.
type Partition struct {
	Name   string `json:"name"`
	Size   uint64 `json:"size"`
	FSType string `json:"fs_type,omitempty"`
	Label  string `json:"label,omitempty"`
}

// Mount is a mounted filesystem. Usage is not measured for network
// filesystems because an unreachable server would block.
type Mount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	FSType   string `json:"fs_type"`
	ReadOnly bool   `json:"read_only"`
	Measured bool   `json:"measured"`
	Total    uint64 `json:"total"`
	Avail    uint64 `json:"available"`
	Used     uint64 `json:"used"`
}

// UsedPercent counts space reserved for root as used, like df.
func (m Mount) UsedPercent() int {
	if m.Used+m.Avail == 0 {
		return 0
	}
	return int((m.Used*100 + m.Used + m.Avail - 1) / (m.Used + m.Avail))
}

// Swap is an active swap area.
type Swap struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Size uint64 `json:"size"`
	Used uint64 `json:"used"`
}

func probeStorage(_ context.Context, h *Host) (Storage, Check) {
	c := Check{Status: OK}
	var s Storage
	for _, p := range h.FS.Glob("/sys/class/block/*") {
		name := path.Base(p)
		size := h.sysUint(p+"/size") * 512
		if h.FS.Exists(p+"/partition") || size == 0 || strings.HasPrefix(name, "loop") ||
			strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		d := Disk{Name: name, Size: size, Model: h.FS.ReadString(p + "/device/model"), Kind: diskKind(h, p, name)}
		d.FSType, _ = h.udevFS(p)
		for _, q := range h.FS.Glob(p + "/" + name + "*/partition") {
			q = path.Dir(q)
			part := Partition{Name: path.Base(q), Size: h.sysUint(q+"/size") * 512}
			part.FSType, part.Label = h.udevFS(q)
			d.Partitions = append(d.Partitions, part)
		}
		s.Disks = append(s.Disks, d)
	}
	if b, err := h.FS.ReadFile("/proc/self/mountinfo"); err != nil {
		c.fail("mounts", err)
	} else {
		s.Mounts = parseMounts(string(b))
	}
	for i := range s.Mounts {
		m := &s.Mounts[i]
		if networkFS(m.FSType) {
			continue
		}
		u, err := h.Statfs(m.Target)
		if err != nil {
			c.note("usage of %s: %v", m.Target, err)
			continue
		}
		m.Measured, m.Total, m.Avail, m.Used = true, u.Total, u.Avail, u.Total-u.Free
	}
	for i, l := range strings.Split(h.FS.ReadString("/proc/swaps"), "\n") {
		if f := strings.Fields(l); i > 0 && len(f) >= 4 {
			size, _ := strconv.ParseUint(f[2], 10, 64)
			used, _ := strconv.ParseUint(f[3], 10, 64)
			s.Swap = append(s.Swap, Swap{Name: unescape(f[0]), Type: f[1], Size: size << 10, Used: used << 10})
		}
	}
	return s, c
}

func (h *Host) sysUint(p string) uint64 {
	n, _ := strconv.ParseUint(h.FS.ReadString(p), 10, 64)
	return n
}

func diskKind(h *Host, p, name string) string {
	switch {
	case strings.HasPrefix(name, "dm-"):
		return "mapped " + h.FS.ReadString(p+"/dm/name")
	case strings.HasPrefix(name, "md"):
		return "RAID " + h.FS.ReadString(p+"/md/level")
	case strings.HasPrefix(name, "sr"):
		return "optical"
	case h.FS.ReadString(p+"/removable") == "1":
		return "removable"
	case h.FS.ReadString(p+"/queue/rotational") == "1":
		return "rotating"
	}
	return "solid state"
}

// udevFS reads the filesystem type and label that udev recorded.
func (h *Host) udevFS(p string) (fsType, label string) {
	for _, l := range strings.Split(h.FS.ReadString("/run/udev/data/b"+h.FS.ReadString(p+"/dev")), "\n") {
		if v, ok := strings.CutPrefix(l, "E:ID_FS_TYPE="); ok {
			fsType = v
		} else if v, ok := strings.CutPrefix(l, "E:ID_FS_LABEL_ENC="); ok {
			label = unhex(v)
		}
	}
	return
}

func networkFS(t string) bool {
	switch t {
	case "nfs", "nfs4", "cifs", "smb3", "ceph", "9p", "afs", "glusterfs", "autofs":
		return true
	}
	return strings.HasPrefix(t, "fuse.") // fuseblk, used for local disks, is not matched
}

// parseMounts keeps filesystems that hold data and drops kernel interfaces,
// snap images and repeated mounts of the same target.
func parseMounts(s string) []Mount {
	var out []Mount
	index := map[string]int{}
	for _, l := range strings.Split(s, "\n") {
		left, right, ok := strings.Cut(l, " - ")
		a, b := strings.Fields(left), strings.Fields(right)
		if !ok || len(a) < 6 || len(b) < 3 {
			continue
		}
		m := Mount{Target: unescape(a[4]), FSType: b[0], Source: unescape(b[1]),
			ReadOnly: strings.HasPrefix(a[5]+",", "ro,")}
		data := strings.HasPrefix(m.Source, "/dev/") || networkFS(m.FSType) || m.FSType == "zfs" || m.FSType == "overlay" && m.Target == "/"
		if !data || m.FSType == "autofs" || m.FSType == "squashfs" || m.FSType == "devtmpfs" ||
			m.FSType == "fusectl" || strings.HasPrefix(m.FSType, "fuse.") && strings.HasPrefix(m.Target, "/run/") {
			continue
		}
		if i, dup := index[m.Target]; dup {
			out[i] = m // the later mount hides the earlier one
			continue
		}
		index[m.Target] = len(out)
		out = append(out, m)
	}
	return out
}

// unescape decodes the octal escapes the kernel uses for blanks in paths.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// unhex decodes the \x20 style escapes used by udev.
func unhex(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if strings.HasPrefix(s[i:], `\x`) && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

package hardware

import (
	"bufio"
	"bytes"
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

	data "github.com/germanloera/dast/data/hardware"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// pair is a line of a table: what fits, and the package.
type pair struct{ what, pkg string }

func readTable(name string) ([]pair, error) {
	b, err := data.FS.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var out []pair
	pkg := ""
	for _, l := range strings.Split(string(b), "\n") {
		if n, ok := strings.CutPrefix(l, "= "); ok {
			pkg = n
		} else if l != "" && l[0] != '#' {
			out = append(out, pair{l, pkg})
		}
	}
	return out, nil
}

// table says which package has the firmware.
type table struct{ files, devices []pair }

func loadTable(family string) (t table, err error) {
	if t.files, err = readTable(family + "-files.txt"); err == nil && family == "debian" {
		t.devices, err = readTable("debian-devices.txt")
	}
	return
}

// ofFile returns the package with a firmware file, "" if unknown. The longest
// known beginning decides.
func (t table) ofFile(name string) string {
	var best pair
	for _, p := range t.files {
		if strings.HasPrefix(name, p.what) && len(p.what) > len(best.what) {
			best = p
		}
	}
	return best.pkg
}

func (t table) ofDevice(alias string) (out []string) {
	for _, p := range t.devices {
		if fits(p.what, alias) && !slices.Contains(out, p.pkg) {
			out = append(out, p.pkg)
		}
	}
	return
}

// fits compares a pattern with the alias of a device.
func fits(pattern, alias string) bool {
	if i := strings.IndexAny(pattern, "*?["); i >= 0 && !strings.HasPrefix(alias, pattern[:i]) {
		return false
	}
	ok, err := path.Match(pattern, alias)
	return err == nil && ok
}

// aliases are what the modules of a kernel and its built-in parts announce.
type aliases []pair

func newAliases(f fsx.FS, kernel string) (out aliases) {
	dir := "/lib/modules/" + kernel
	ours := func(s string) bool { return strings.HasPrefix(s, "pci:") || strings.HasPrefix(s, "usb:") }
	if b, err := f.ReadFile(dir + "/modules.builtin.modinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\x00") {
			if m, a, ok := strings.Cut(l, ".alias="); ok && ours(a) {
				out = append(out, pair{a, m})
			}
		}
	}
	b, err := f.ReadFile(dir + "/modules.alias")
	if err != nil {
		return
	}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		x := strings.Fields(s.Text())
		if len(x) == 3 && x[0] == "alias" && ours(x[1]) {
			out = append(out, pair{x[1], x[2]})
		}
	}
	return
}

func (l aliases) match(alias string) (out []string) {
	for _, p := range l {
		if fits(p.what, alias) && !slices.Contains(out, p.pkg) {
			out = append(out, p.pkg)
		}
	}
	return
}

// kernelLog returns the messages of the kernel since the computer started.
func kernelLog(ctx context.Context, run execx.Runner, f fsx.FS) (string, error) {
	if f.Exists("/run/systemd/system") {
		r, err := run.Run(ctx, execx.Cmd{Name: "journalctl", Args: []string{"--dmesg", "--boot", "--no-pager", "--quiet", "--output", "cat"}})
		if err == nil && r.Stdout != "" {
			return r.Stdout, nil
		}
	}
	r, err := run.Run(ctx, execx.Cmd{Name: "dmesg", Args: []string{"--notime"}})
	return r.Stdout, err
}

var (
	lostRE = regexp.MustCompile(`(?:Direct firmware load for|firmware: failed to load) (\S+) (?:failed with error -2|\(-2\))`)
	slotRE = regexp.MustCompile(`\b[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]\b|\b[0-9]+-[0-9]+(?:\.[0-9]+)*\b`)
	hciRE  = regexp.MustCompile(`\bhci[0-9]+\b`)
)

// missingFirmware returns the files that were not found, for each device. The
// key is "" if the message names none.
func missingFirmware(f fsx.FS, log string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(log, "\n") {
		m := lostRE.FindStringSubmatchIndex(l)
		if m == nil {
			continue
		}
		file, before := l[m[2]:m[3]], l[:m[0]]
		slot := slotRE.FindString(before)
		if h := hciRE.FindString(before); slot == "" && h != "" {
			// The link ends in the interface, such as 1-10:1.0.
			if to, err := f.Readlink("/sys/class/bluetooth/" + h); err == nil {
				for _, x := range strings.Split(to, "/") {
					if y, _, _ := strings.Cut(x, ":"); slotRE.FindString(x) == x || slotRE.FindString(y) == y && y != "" {
						slot = y
						if slotRE.FindString(x) == x {
							slot = x
						}
					}
				}
			}
		}
		if !slices.Contains(out[slot], file) {
			out[slot] = append(out[slot], file)
		}
	}
	return out
}

package storage

import (
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/fsx"
)

// FstabPath is the list of what is mounted at the start.
const FstabPath = "/etc/fstab"

// Entry is a line of /etc/fstab.
type Entry struct {
	Line    int    `json:"line"` // counted from 0
	Spec    string `json:"spec"` // the device, such as UUID=...
	Target  string `json:"target"`
	FS      string `json:"fs"`
	Options string `json:"options"`
	Rest    string `json:"rest,omitempty"` // the last two fields
	// Mounted is set if something is mounted there now.
	Mounted bool `json:"mounted,omitempty"`
}

var octal = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// escape writes a path the way /etc/fstab wants it.
func escape(s string) string {
	return strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace(s)
}

// ReadFstab returns the entries, with the mount points of the running system.
func ReadFstab(f fsx.FS) ([]Entry, error) {
	b, err := f.ReadFile(FstabPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	l := parseFstab(string(b))
	now := mounted(f)
	for i := range l {
		_, l[i].Mounted = now[l[i].Target]
	}
	return l, nil
}

func parseFstab(s string) (out []Entry) {
	for i, l := range strings.Split(s, "\n") {
		x := strings.Fields(l)
		if len(x) < 3 || strings.HasPrefix(x[0], "#") {
			continue
		}
		e := Entry{Line: i, Spec: octal.Replace(x[0]), Target: octal.Replace(x[1]), FS: x[2], Options: "defaults"}
		if len(x) > 3 {
			e.Options, e.Rest = x[3], strings.Join(x[4:], " ")
		}
		out = append(out, e)
	}
	return
}

// mounted maps mount points to their devices.
func mounted(f fsx.FS) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(f.ReadString("/proc/self/mountinfo"), "\n") {
		x := strings.Fields(l)
		a, b, ok := strings.Cut(l, " - ")
		if len(x) < 5 || !ok {
			continue
		}
		if y := strings.Fields(b); len(y) > 1 {
			out[octal.Replace(strings.Fields(a)[4])] = octal.Replace(y[1])
		}
	}
	return out
}

func (e Entry) line() string {
	return escape(e.Spec) + " " + escape(e.Target) + " " + e.FS + " " + e.Options + " " + e.Rest
}

// Nofail reports whether the computer starts even if the device is missing.
func (e Entry) Nofail() bool { return hasOption(e.Options, "nofail") || hasOption(e.Options, "noauto") }

// Extra returns the options without those that DAST writes itself.
func (e Entry) Extra() string {
	l := strings.Split(e.Options, ",")
	return strings.Join(slices.DeleteFunc(l, func(o string) bool { return o == "defaults" || o == "nofail" }), ",")
}

func hasOption(options, name string) bool {
	for _, o := range strings.Split(options, ",") {
		if o == name {
			return true
		}
	}
	return false
}

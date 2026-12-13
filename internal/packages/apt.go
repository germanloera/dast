// Package packages manages software through APT and dpkg. Reading works
// without administrator rights.
package packages

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// nameRE follows Debian policy. A trailing "-" or "+" is an instruction to
// apt-get, so names must also be known to the package database before use.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$`)

// ValidName checks the form of a package name.
func ValidName(s string) error {
	if len(s) < 2 || len(s) > 128 || !nameRE.MatchString(s) || strings.HasSuffix(s, "-") {
		return fmt.Errorf("invalid package name %q", s)
	}
	return nil
}

// Installed is a package known to dpkg.
type Installed struct {
	Name      string // with architecture if it is a foreign one
	Version   string
	State     string // the second letter of the dpkg status: i, n, c, U, F, H, W, t
	Essential bool
	Priority  string
	KiB       int
	Summary   string
}

// Ready reports whether the package is completely installed.
func (i Installed) Ready() bool { return i.State == "i" || i.State == "t" || i.State == "W" }

// Broken reports whether an installation or removal was interrupted.
func (i Installed) Broken() bool { return i.State == "U" || i.State == "F" || i.State == "H" }

// APT reads package information.
type APT struct {
	Run execx.Runner
	FS  fsx.FS
}

const queryTimeout = 90 * time.Second

func (a APT) out(ctx context.Context, name string, args ...string) (string, error) {
	r, err := a.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: queryTimeout})
	if r.Truncated {
		return "", fmt.Errorf("%s returned too much data", name)
	}
	return r.Stdout, err
}

const dpkgFormat = `${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\t${Essential}\t${Protected}\t${Priority}\t${Installed-Size}\t${binary:Summary}\n`

// Installed returns all packages dpkg knows, by name.
func (a APT) Installed(ctx context.Context) (map[string]Installed, error) {
	native, err := a.out(ctx, "dpkg", "--print-architecture")
	if err != nil {
		return nil, err
	}
	s, err := a.out(ctx, "dpkg-query", "-W", "-f", dpkgFormat)
	if err != nil {
		return nil, err
	}
	native = strings.TrimSpace(native)
	out := map[string]Installed{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 9 || len(f[3]) < 2 {
			continue
		}
		p := Installed{Name: f[0], Version: f[2], State: f[3][1:2], Essential: f[4] == "yes" || f[5] == "yes", Priority: f[6], Summary: f[8]}
		if f[1] != native && f[1] != "all" && f[1] != "" {
			p.Name += ":" + f[1]
		}
		p.KiB, _ = strconv.Atoi(f[7])
		out[p.Name] = p
	}
	if len(out) == 0 {
		return nil, errors.New("dpkg returned no packages")
	}
	return out, nil
}

// ForeignArchitectures lists the architectures enabled besides the main one.
func (a APT) ForeignArchitectures(ctx context.Context) ([]string, error) {
	s, err := a.out(ctx, "dpkg", "--print-foreign-architectures")
	return strings.Fields(s), err
}

// Found is a search result.
type Found struct{ Name, Summary string }

// Search looks for words in names and descriptions. Names come first.
func (a APT) Search(ctx context.Context, words string) ([]Found, error) {
	args := []string{"search", "--"}
	f := strings.Fields(words)
	if len(f) == 0 {
		return nil, errors.New("enter something to search for")
	}
	for _, w := range f {
		args = append(args, regexp.QuoteMeta(w))
	}
	s, err := a.out(ctx, "apt-cache", args...)
	if err != nil {
		return nil, err
	}
	var out []Found
	for _, l := range strings.Split(s, "\n") {
		if n, d, ok := strings.Cut(l, " - "); ok {
			out = append(out, Found{n, d})
		}
	}
	rank := func(n string) int {
		switch {
		case n == f[0]:
			return 0
		case strings.HasPrefix(n, f[0]):
			return 1
		case strings.Contains(n, f[0]):
			return 2
		}
		return 3
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := rank(out[i].Name), rank(out[j].Name); a != b {
			return a < b
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// Policy is what APT would install.
type Policy struct {
	Name, Installed, Candidate string
	Table                      string
}

// Policies returns the installed and candidate version of each known package.
func (a APT) Policies(ctx context.Context, names ...string) (map[string]Policy, error) {
	for _, n := range names {
		if err := ValidName(n); err != nil {
			return nil, err
		}
	}
	s, err := a.out(ctx, "apt-cache", append([]string{"policy", "--"}, names...)...)
	if err != nil {
		return nil, err
	}
	return parsePolicy(s), nil
}

func parsePolicy(s string) map[string]Policy {
	out := map[string]Policy{}
	var cur Policy
	flush := func() {
		if cur.Name != "" {
			out[cur.Name] = cur
		}
	}
	none := func(v string) string {
		if v = strings.TrimSpace(v); v == "(none)" {
			return ""
		}
		return v
	}
	for _, l := range strings.Split(s, "\n") {
		if l != "" && l[0] != ' ' {
			flush()
			cur = Policy{Name: strings.TrimSuffix(l, ":")}
			continue
		}
		if v, ok := strings.CutPrefix(l, "  Installed:"); ok {
			cur.Installed = none(v)
		} else if v, ok := strings.CutPrefix(l, "  Candidate:"); ok {
			cur.Candidate = none(v)
		} else if strings.HasPrefix(l, "     ") || strings.HasPrefix(l, " ***") {
			cur.Table += l + "\n"
		}
	}
	flush()
	return out
}

// Show returns the control fields of a package.
func (a APT) Show(ctx context.Context, name string) ([][2]string, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	s, err := a.out(ctx, "apt-cache", "show", "--no-all-versions", "--", name)
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if strings.HasPrefix(l, " ") && len(out) > 0 {
			out[len(out)-1][1] += "\n" + strings.TrimSpace(l)
		} else if k, v, ok := strings.Cut(l, ":"); ok {
			out = append(out, [2]string{k, strings.TrimSpace(v)})
		}
	}
	return out, nil
}

// Step is one package of a simulated transaction.
type Step struct {
	Name   string
	Action string // install, upgrade, downgrade, remove or purge
	Old    string
	New    string
	Origin string
}

// Security reports whether the new version comes from a security archive.
func (s Step) Security() bool { return strings.Contains(strings.ToLower(s.Origin), "security") }

var (
	instRE = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) ?(.*?)(?: \[[^\]]*\])?\)`)
	remvRE = regexp.MustCompile(`^(Remv|Purg) (\S+)(?: \[([^\]]*)\])?`)
)

func parseSimulation(s string) []Step {
	var out []Step
	for _, l := range strings.Split(s, "\n") {
		if m := instRE.FindStringSubmatch(l); m != nil {
			st := Step{Name: m[1], Action: "install", Old: m[2], New: m[3], Origin: m[4]}
			if m[2] != "" {
				st.Action = "upgrade"
			}
			out = append(out, st)
		} else if m := remvRE.FindStringSubmatch(l); m != nil {
			st := Step{Name: m[2], Action: "remove", Old: m[3]}
			if m[1] == "Purg" {
				st.Action = "purge"
			}
			out = append(out, st)
		}
	}
	return out
}

// Simulate asks APT what a command would do.
func (a APT) Simulate(ctx context.Context, args ...string) ([]Step, error) {
	s, err := a.out(ctx, "apt-get", append([]string{"-s", "-o", "Debug::NoLocking=1"}, args...)...)
	if err != nil {
		return nil, aptError(err)
	}
	return parseSimulation(s), nil
}

// Upgradable lists what a full upgrade would change.
func (a APT) Upgradable(ctx context.Context) ([]Step, error) { return a.Simulate(ctx, "dist-upgrade") }

// Unused lists packages nothing needs any more.
func (a APT) Unused(ctx context.Context) ([]Step, error) { return a.Simulate(ctx, "autoremove") }

// WouldRemove lists the packages that a change would remove.
func (a APT) WouldRemove(ctx context.Context, p ChangeParams) ([]string, error) {
	steps, err := a.Simulate(ctx, p.args()...)
	var out []string
	for _, s := range steps {
		if s.Action == "remove" || s.Action == "purge" {
			out = append(out, s.Name)
		}
	}
	return out, err
}

// downloadSize adds up what has to be fetched.
func (a APT) downloadSize(ctx context.Context, args ...string) uint64 {
	s, err := a.out(ctx, "apt-get", append([]string{"--print-uris", "-y", "-o", "Debug::NoLocking=1"}, args...)...)
	if err != nil {
		return 0
	}
	var n uint64
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && strings.HasPrefix(l, "'") {
			v, _ := strconv.ParseUint(f[2], 10, 64)
			n += v
		}
	}
	return n
}

// InstalledSize adds up the space in KiB that packages take once installed.
func (a APT) InstalledSize(ctx context.Context, names ...string) (int, error) {
	if len(names) == 0 {
		return 0, nil
	}
	for _, n := range names {
		if err := ValidName(n); err != nil {
			return 0, err
		}
	}
	s, err := a.out(ctx, "apt-cache", append([]string{"show", "--no-all-versions", "--"}, names...)...)
	if err != nil {
		return 0, err
	}
	sum := 0
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, "Installed-Size:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			sum += n
		}
	}
	return sum, nil
}

// ListsUpdated returns when the package lists were last refreshed.
func (a APT) ListsUpdated() time.Time {
	var t time.Time
	for _, p := range []string{"/var/lib/apt/lists", "/var/lib/apt/lists/partial"} {
		if st, err := a.FS.Stat(p); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

// aptError keeps the lines that explain a failure.
func aptError(err error) error {
	var ee *execx.ExitError
	if !errors.As(err, &ee) {
		return err
	}
	var lines []string
	last := false // the line before was an error, which indented lines continue
	for _, l := range strings.Split(ee.Stderr, "\n") {
		m, ok := strings.CutPrefix(l, "E: ")
		if !ok && last && strings.HasPrefix(l, " ") {
			lines[len(lines)-1] += " " + strings.TrimSpace(l)
			continue
		}
		if last = ok && !slices.Contains(lines, m); last {
			lines = append(lines, m)
		}
	}
	if len(lines) == 0 {
		return err
	}
	if strings.Contains(lines[0], "Could not get lock") || strings.Contains(lines[0], "Unable to acquire") {
		return errors.New("another program is installing software right now; try again when it has finished")
	}
	return errors.New(strings.Join(lines[:min(len(lines), 4)], "; "))
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func base(p string) string { return strings.TrimSuffix(path.Base(p), path.Ext(p)) }

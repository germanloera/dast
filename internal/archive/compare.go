package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// Difference is one thing that is not as in the backup.
type Difference struct {
	Path string `json:"path"`
	// What is different, in words.
	What string `json:"what"`
	// Lines are those that a restore removes (-) and adds (+).
	Lines []string `json:"lines,omitempty"`
}

// Comparison is an area of a backup beside the present system.
type Comparison struct {
	Area    string       `json:"area"`
	Same    int          `json:"same"`
	Changes []Difference `json:"changes"`         // what a restore does
	Only    []Difference `json:"only,omitempty"`  // is here and not in the backup
	Notes   []string     `json:"notes,omitempty"` // what a restore leaves alone
}

// state is a path at this moment.
type state struct {
	kind     string // "" if there is nothing, "other" if it is no file
	mode     fs.FileMode
	uid, gid int
	b        []byte
	target   string
}

func (s state) print() string {
	return operation.Fingerprint(s.kind, fmt.Sprint(s.mode, s.uid, s.gid), s.target, string(s.b))
}

func look(f fsx.FS, p string) (s state, err error) {
	b, st, err := read(f, p)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return s, nil
	case errors.Is(err, errSpecial), errors.Is(err, errLarge):
		return state{kind: "other"}, nil
	case err != nil:
		return s, err
	}
	x := st.Sys().(*syscall.Stat_t)
	s = state{kind: File, mode: st.Mode().Perm(), uid: int(x.Uid), gid: int(x.Gid), b: b}
	if st.Mode()&fs.ModeSymlink != 0 {
		s.kind, s.target, s.b, s.mode = Symlink, string(b), nil, 0o777
	}
	return s, nil
}

// step is one file that a restore writes.
type step struct {
	path string
	was  state
	want state
	home *home // set if it is in a directory of a user
}

// owner finds the numbers of an owner on this computer.
func owner(db *users.DB, e Entry) (uid, gid int, missing []string) {
	if n, err := fmt.Sscan(e.Owner, &uid); n != 1 || err != nil {
		if u := db.User(e.Owner); u != nil {
			uid = u.UID
		} else {
			uid, missing = 0, append(missing, "the user "+e.Owner)
		}
	}
	if n, err := fmt.Sscan(e.Group, &gid); n != 1 || err != nil {
		if g := db.Group(e.Group); g != nil {
			gid = g.GID
		} else {
			gid, missing = 0, append(missing, "the group "+e.Group)
		}
	}
	return
}

// compare finds out what a restore would do. It changes nothing.
func (r *restore) compare(ctx context.Context, env *operation.Env) (c Comparison, err error) {
	a := r.area
	c.Area, c.Changes = a.ID, []Difference{}
	db, err := users.Load(env.FS)
	if err != nil {
		return c, err
	}
	i := slices.IndexFunc(r.a.Parts, func(p Part) bool { return p.Area == a.ID })
	if i < 0 {
		return c, fmt.Errorf("the backup does not hold the area %q", a.Label)
	}
	left := r.a.Parts[i].Left
	have := map[string]bool{}
	for _, e := range r.a.Entries {
		if e.Area == a.ID {
			have[e.Path] = true
		}
	}
	note := func(f string, x ...any) { c.Notes = append(c.Notes, fmt.Sprintf(f, x...)) }
	for _, e := range r.a.Entries {
		if e.Area != a.ID || e.Kind == Data {
			continue
		}
		if k, ok := strings.CutSuffix(e.Path, ".pub"); ok && match("/etc/ssh/ssh_host_*_key", k) && !have[k] {
			note("%s stays as it is, because the private key is not in the backup", e.Path)
			continue
		}
		s := step{path: e.Path}
		if s.was, err = look(env.FS, e.Path); err != nil {
			return c, err
		}
		if s.home, err = homeOf(env.FS, e.Path); err != nil {
			note("%s is left out: %v", e.Path, err)
			continue
		}
		s.want = state{kind: e.Kind, mode: fs.FileMode(e.Mode), b: r.a.Content[e.name()], target: e.Target}
		if e.Kind == Symlink {
			s.want.b = nil
		}
		if s.home != nil {
			if s.was.kind != "" && s.was.kind != File || e.Kind != File {
				note("%s is left out: it is not an ordinary file here", e.Path)
				continue
			}
			s.want.uid, s.want.gid = s.home.uid, s.home.gid
		} else {
			var missing []string
			if s.want.uid, s.want.gid, missing = owner(db, e); len(missing) > 0 {
				note("%s will belong to root, because %s does not exist here", e.Path, strings.Join(missing, " and "))
			}
		}
		if s.was.kind == "other" {
			return c, fmt.Errorf("%s is not an ordinary file here. Move it away first", e.Path)
		}
		if s.was.print() == s.want.print() {
			c.Same++
			continue
		}
		c.Changes = append(c.Changes, Difference{e.Path, what(s), a.lines(e, s)})
		r.steps = append(r.steps, s)
	}
	now, err := Collect(ctx, env, []string{a.ID}, true)
	if err != nil {
		return c, err
	}
	var only []string
	for _, e := range now.Entries {
		if e.Kind != Data && !have[e.Path] && !slices.Contains(left, e.Path) {
			only = append(only, e.Path)
		}
	}
	owned := owners(env, only)
	for _, e := range now.Entries {
		if !slices.Contains(only, e.Path) {
			continue
		}
		d := Difference{Path: e.Path, What: "stays"}
		switch {
		case !anyOf(a.files, e.Path) || anyOf(a.use.keep, e.Path):
			d.What = "always stays"
		case e.Secret && !r.a.Secrets:
			d.What = "always stays, because it holds secrets and the backup has none"
		case owned[e.Path]:
			d.What = "always stays, because it belongs to a package"
		default:
			r.gone = append(r.gone, e.Path)
		}
		c.Only = append(c.Only, d)
	}
	for _, p := range left {
		note("%s is not in the backup, because it holds secrets. It stays as it is here", p)
	}
	if a.data != nil && a.use.none == "" {
		if err := r.things(ctx, env, db, &c); err != nil {
			return c, err
		}
	}
	slices.SortStableFunc(c.Changes, func(a, b Difference) int { return strings.Compare(a.Path, b.Path) })
	slices.Sort(c.Notes)
	c.Notes = slices.Compact(c.Notes)
	return c, nil
}

// what names the difference.
func what(s step) string {
	if s.was.kind == "" {
		return "is missing here"
	}
	var l []string
	if s.was.kind != s.want.kind || s.was.target != s.want.target {
		t := map[string]string{File: "an ordinary file", Symlink: "a link to " + s.was.target}
		l = append(l, "is now "+clean(t[s.was.kind]))
	} else if !bytes.Equal(s.was.b, s.want.b) {
		l = append(l, "other contents")
	}
	if s.was.mode != s.want.mode {
		l = append(l, fmt.Sprintf("mode %04o becomes %04o", s.was.mode, s.want.mode))
	}
	if s.was.uid != s.want.uid || s.was.gid != s.want.gid {
		l = append(l, fmt.Sprintf("owner %d:%d becomes %d:%d", s.was.uid, s.was.gid, s.want.uid, s.want.gid))
	}
	return strings.Join(l, ", ")
}

// lines shows the difference, but never a secret.
func (a *Area) lines(e Entry, s step) []string {
	if bytes.Equal(s.was.b, s.want.b) || e.Kind != File {
		return nil
	}
	if e.Secret || a.isSecret(e.Path, s.want.b) || s.was.kind == File && a.isSecret(e.Path, s.was.b) {
		return []string{"the contents are secret and not shown"}
	}
	return textDiff(string(s.was.b), string(s.want.b))
}

const maxLines = 300

// textDiff shows removed and added lines, with one line around them.
func textDiff(old, new string) (out []string) {
	for _, s := range []string{old, new} {
		if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return []string{"this is not text"}
		}
	}
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	}
	a, b := split(old), split(new)
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	end := 0
	for end < len(a)-start && end < len(b)-start && a[len(a)-1-end] == b[len(b)-1-end] {
		end++
	}
	x, y := a[start:len(a)-end], b[start:len(b)-end]
	put := func(mark, s string) {
		s = clean(strings.ReplaceAll(s, "\t", "    "))
		if r := []rune(s); len(r) > 300 {
			s = string(r[:300]) + " ..."
		}
		out = append(out, mark+s)
	}
	if start > 0 {
		put("  ", a[start-1])
	}
	if len(x)*len(y) > 4_000_000 { // too much to look for what both have
		for _, s := range x {
			put("- ", s)
		}
		for _, s := range y {
			put("+ ", s)
		}
	} else {
		// The longest common sequence, from the end.
		t := make([][]int32, len(x)+1)
		for i := range t {
			t[i] = make([]int32, len(y)+1)
		}
		for i := len(x) - 1; i >= 0; i-- {
			for j := len(y) - 1; j >= 0; j-- {
				if x[i] == y[j] {
					t[i][j] = t[i+1][j+1] + 1
				} else {
					t[i][j] = max(t[i+1][j], t[i][j+1])
				}
			}
		}
		for i, j := 0, 0; i < len(x) || j < len(y); {
			switch {
			case i < len(x) && j < len(y) && x[i] == y[j]:
				put("  ", x[i])
				i, j = i+1, j+1
			case i < len(x) && (j == len(y) || t[i+1][j] >= t[i][j+1]):
				put("- ", x[i])
				i++
			default:
				put("+ ", y[j])
				j++
			}
		}
	}
	if end > 0 {
		put("  ", a[len(a)-end])
	}
	if len(out) == 0 || len(x)+len(y) == 0 {
		return []string{"only the end of the last line is different"}
	}
	if len(out) > maxLines {
		out = append(out[:maxLines], fmt.Sprintf("... and %d more lines", len(out)-maxLines))
	}
	return out
}

// owners finds the files that packages brought.
func owners(env *operation.Env, paths []string) map[string]bool {
	out := map[string]bool{}
	if len(paths) == 0 {
		return out
	}
	for _, l := range env.FS.Glob("/var/lib/dpkg/info/*.list") {
		b, _ := env.FS.ReadFile(l)
		for _, p := range paths {
			if bytes.Contains(b, []byte("\n"+p+"\n")) {
				out[p] = true
			}
		}
	}
	return out
}

// parents lists the directories above p that do not exist, from the top.
func parents(f fsx.FS, p string) (out []string) {
	for d := path.Dir(p); !f.Exists(d); d = path.Dir(d) {
		out = append([]string{d}, out...)
	}
	return
}

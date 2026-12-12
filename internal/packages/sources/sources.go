// Package sources reads and edits APT source files. Everything an edit does
// not concern, including comments and unknown fields, stays as it is.
package sources

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/germanloera/dast/internal/fsx"
)

// Places APT reads.
const (
	MainFile = "/etc/apt/sources.list"
	PartsDir = "/etc/apt/sources.list.d"
)

// Entry is one repository definition.
type Entry struct {
	Types      []string `json:"types"`
	URIs       []string `json:"uris"`
	Suites     []string `json:"suites"`
	Components []string `json:"components,omitempty"`
	SignedBy   string   `json:"signed_by,omitempty"`
	Enabled    bool     `json:"enabled"`
	// Trusted is set if signature checks are switched off for this entry.
	Trusted bool `json:"trusted,omitempty"`

	start, end int // lines in the file
}

// File is a parsed source file.
type File struct {
	Path    string
	Deb822  bool
	Entries []Entry
	lines   []string
}

// Parse reads a file. The extension decides the format, as in APT.
func Parse(p, content string) *File {
	f := &File{Path: p, Deb822: strings.HasSuffix(p, ".sources")}
	if content != "" {
		f.lines = strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	}
	f.scan()
	return f
}

// String returns the content of the file.
func (f *File) String() string {
	if len(f.lines) == 0 {
		return ""
	}
	return strings.Join(f.lines, "\n") + "\n"
}

// Load parses all source files in the order APT reads them.
func Load(fs fsx.FS) ([]*File, error) {
	var out []*File
	var errs []error
	paths := append([]string{MainFile}, slices.Concat(fs.Glob(PartsDir+"/*.list"), fs.Glob(PartsDir+"/*.sources"))...)
	for _, p := range paths {
		if !fs.Exists(p) {
			continue
		}
		b, err := fs.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, Parse(p, string(b)))
	}
	return out, errors.Join(errs...)
}

func (f *File) scan() {
	f.Entries = nil
	if !f.Deb822 {
		for i, l := range f.lines {
			if e, ok := parseLine(l); ok {
				e.start, e.end = i, i+1
				f.Entries = append(f.Entries, e)
			}
		}
		return
	}
	for i := 0; i < len(f.lines); {
		if strings.TrimSpace(f.lines[i]) == "" {
			i++
			continue
		}
		j := i
		for j < len(f.lines) && strings.TrimSpace(f.lines[j]) != "" {
			j++
		}
		if e, ok := parseStanza(f.lines[i:j]); ok {
			e.start, e.end = i, j
			f.Entries = append(f.Entries, e)
		}
		i = j
	}
}

var lineRE = regexp.MustCompile(`^(\s*#+\s*)?\s*(deb|deb-src)\s+(?:\[([^\]]*)\]\s*)?(cdrom:\[[^\]]*\]\S*|\S+)\s+(\S+)([^#]*)(#.*)?$`)

// parseLine reads the one-line format. A commented-out entry is disabled, as
// long as it still looks like one; prose that starts with "deb" does not.
func parseLine(l string) (Entry, bool) {
	m := lineRE.FindStringSubmatch(l)
	if m == nil || !strings.Contains(m[4], ":") {
		return Entry{}, false
	}
	e := Entry{Types: []string{m[2]}, URIs: []string{m[4]}, Suites: []string{m[5]}, Components: strings.Fields(m[6]), Enabled: m[1] == ""}
	for _, o := range strings.Fields(m[3]) {
		k, v, _ := strings.Cut(o, "=")
		switch strings.ToLower(k) {
		case "signed-by":
			e.SignedBy = v
		case "trusted":
			e.Trusted = truthy(v)
		}
	}
	return e, true
}

func truthy(v string) bool {
	return slices.Contains([]string{"yes", "true", "with", "on", "enable", "1"}, strings.ToLower(strings.TrimSpace(v)))
}

// field returns the value of a field and the lines it spans.
func field(lines []string, name string) (value string, from, to int, ok bool) {
	for i, l := range lines {
		k, v, found := strings.Cut(l, ":")
		if !found || strings.HasPrefix(l, "#") || strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") || !strings.EqualFold(strings.TrimSpace(k), name) {
			continue
		}
		to = i + 1
		for j := to; j < len(lines); j++ {
			if strings.HasPrefix(lines[j], "#") {
				continue // part of the value only if more of it follows
			}
			if !strings.HasPrefix(lines[j], " ") && !strings.HasPrefix(lines[j], "\t") {
				break
			}
			v += "\n" + lines[j]
			to = j + 1
		}
		return strings.TrimSpace(v), i, to, true
	}
	return "", 0, 0, false
}

func parseStanza(lines []string) (Entry, bool) {
	get := func(n string) string { v, _, _, _ := field(lines, n); return v }
	e := Entry{Types: strings.Fields(get("Types")), URIs: strings.Fields(get("URIs")), Suites: strings.Fields(get("Suites")),
		Components: strings.Fields(get("Components")), SignedBy: get("Signed-By"), Enabled: true, Trusted: truthy(get("Trusted"))}
	if strings.Contains(e.SignedBy, "BEGIN PGP") {
		e.SignedBy = "key inside the file"
	}
	if v := strings.ToLower(get("Enabled")); v != "" {
		e.Enabled = truthy(v)
	}
	return e, len(e.Types) > 0 && len(e.URIs) > 0 && len(e.Suites) > 0
}

// SetEnabled switches entry i on or off.
func (f *File) SetEnabled(i int, on bool) error {
	e, err := f.at(i)
	if err != nil || e.Enabled == on {
		return err
	}
	if f.Deb822 {
		v := "no"
		if on {
			v = "yes"
		}
		f.setField(e, "Enabled", v)
	} else if on {
		f.lines[e.start] = strings.TrimLeft(f.lines[e.start], "# \t")
	} else {
		f.lines[e.start] = "# " + f.lines[e.start]
	}
	f.scan()
	return nil
}

func (f *File) at(i int) (Entry, error) {
	if i < 0 || i >= len(f.Entries) {
		return Entry{}, fmt.Errorf("%s has no repository number %d", f.Path, i+1)
	}
	return f.Entries[i], nil
}

func (f *File) setField(e Entry, name, value string) {
	stanza := f.lines[e.start:e.end]
	_, from, to, ok := field(stanza, name)
	var repl []string
	if value != "" {
		repl = []string{name + ": " + value}
	}
	if !ok {
		from, to = len(stanza), len(stanza)
	}
	f.lines = slices.Replace(f.lines, e.start+from, e.start+to, repl...)
	f.scan()
}

// Update changes address, suites, components and key of entry i. An empty
// SignedBy leaves the key setting alone.
func (f *File) Update(i int, n Entry) error {
	if _, err := f.at(i); err != nil {
		return err
	}
	if err := n.Validate(); err != nil {
		return err
	}
	if f.Deb822 {
		for _, x := range []struct{ name, value string }{{"Types", strings.Join(n.Types, " ")}, {"URIs", strings.Join(n.URIs, " ")},
			{"Suites", strings.Join(n.Suites, " ")}, {"Components", strings.Join(n.Components, " ")}} {
			f.setField(f.Entries[i], x.name, x.value)
		}
		if n.SignedBy != "" && n.SignedBy != f.Entries[i].SignedBy {
			f.setField(f.Entries[i], "Signed-By", n.SignedBy)
		}
		return nil
	}
	if len(n.Types) != 1 || len(n.URIs) != 1 || len(n.Suites) != 1 {
		return errors.New("an entry in a .list file holds exactly one type, address and suite")
	}
	e := f.Entries[i]
	m := lineRE.FindStringSubmatch(f.lines[e.start])
	opts := strings.Fields(m[3])
	if n.SignedBy != "" && n.SignedBy != e.SignedBy {
		opts = slices.DeleteFunc(opts, func(o string) bool { return strings.HasPrefix(strings.ToLower(o), "signed-by=") })
		opts = append(opts, "signed-by="+n.SignedBy)
	}
	parts := []string{n.Types[0]}
	if len(opts) > 0 {
		parts = append(parts, "["+strings.Join(opts, " ")+"]")
	}
	parts = append(append(parts, n.URIs[0], n.Suites[0]), n.Components...)
	l := strings.Join(parts, " ")
	if m[7] != "" {
		l += " " + m[7]
	}
	if !e.Enabled {
		l = "# " + l
	}
	f.lines[e.start] = l
	f.scan()
	return nil
}

// Remove deletes entry i.
func (f *File) Remove(i int) error {
	e, err := f.at(i)
	if err != nil {
		return err
	}
	end := e.end
	if f.Deb822 && end < len(f.lines) {
		end++ // the blank line after the stanza
	}
	f.lines = slices.Delete(f.lines, e.start, end)
	f.scan()
	return nil
}

// Isolated returns a file with only entry i, enabled, for checking it alone.
func (f *File) Isolated(i int) (string, error) {
	e, err := f.at(i)
	if err != nil {
		return "", err
	}
	one := &File{Path: f.Path, Deb822: f.Deb822, lines: slices.Clone(f.lines[e.start:e.end])}
	one.scan()
	if err := one.SetEnabled(0, true); err != nil {
		return "", err
	}
	return one.String(), nil
}

// Format returns a new .sources file for e.
func Format(e Entry) string {
	var b strings.Builder
	add := func(k string, v ...string) {
		if s := strings.Join(v, " "); s != "" {
			b.WriteString(k + ": " + s + "\n")
		}
	}
	add("Types", e.Types...)
	add("URIs", e.URIs...)
	add("Suites", e.Suites...)
	add("Components", e.Components...)
	add("Signed-By", e.SignedBy)
	return b.String()
}

var (
	wordRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+:/-]*$`)
	fprRE  = regexp.MustCompile(`^[0-9A-Fa-f]{40}([0-9A-Fa-f]{24})?!?$`)
)

// Validate checks values that come from the user.
func (e Entry) Validate() error {
	if len(e.Types) == 0 || len(e.URIs) == 0 || len(e.Suites) == 0 {
		return errors.New("type, address and suite are required")
	}
	for _, t := range e.Types {
		if t != "deb" && t != "deb-src" {
			return fmt.Errorf("type must be deb or deb-src, not %q", t)
		}
	}
	for _, u := range e.URIs {
		p, err := url.Parse(u)
		if err != nil || strings.ContainsFunc(u, unicode.IsSpace) || strings.ContainsFunc(u, unicode.IsControl) || strings.ContainsAny(u, "[]#") {
			return fmt.Errorf("invalid address %q", u)
		}
		switch p.Scheme {
		case "http", "https":
			if p.Host == "" {
				return fmt.Errorf("address %q has no server", u)
			}
			if p.User != nil {
				return errors.New("put user names and passwords in /etc/apt/auth.conf.d, not in the address")
			}
		case "file", "copy", "cdrom", "mirror", "mirror+http", "mirror+https", "mirror+file":
		default:
			return fmt.Errorf("address %q must start with https://, http:// or file:/", u)
		}
	}
	exact := strings.HasSuffix(e.Suites[0], "/")
	for _, s := range e.Suites {
		if s != "/" && !wordRE.MatchString(strings.TrimPrefix(s, "./")) && s != "./" {
			return fmt.Errorf("invalid suite %q", s)
		}
		if strings.HasSuffix(s, "/") != exact {
			return errors.New("suites that end in / cannot be mixed with others")
		}
	}
	if exact && len(e.Components) > 0 {
		return errors.New("a suite that ends in / takes no components")
	}
	if !exact && len(e.Components) == 0 {
		return errors.New("name at least one component, for example main")
	}
	for _, c := range e.Components {
		if !wordRE.MatchString(c) {
			return fmt.Errorf("invalid component %q", c)
		}
	}
	if s := e.SignedBy; s != "" && s != "key inside the file" && !fprRE.MatchString(s) &&
		(!path.IsAbs(s) || strings.ContainsFunc(s, unicode.IsSpace) || strings.ContainsFunc(s, unicode.IsControl) || strings.ContainsAny(s, "[]")) {
		return fmt.Errorf("the key must be a file path or a fingerprint, not %q", s)
	}
	return nil
}

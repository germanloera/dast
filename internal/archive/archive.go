// Package archive backs up whole areas of the configuration into one file and
// restores them one by one, also on another computer.
//
// A backup is an ordinary .tar.gz: manifest.json first, then every file below
// files/ and everything that does not come from a file below data/. Without
// DAST, tar unpacks it.
//
// Archives are hostile input. Nothing is ever unpacked by name: a reader
// accepts only what the manifest lists, and the manifest may list only files
// that belong to one of the areas.
package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	format      = 1
	manifest    = "manifest.json"
	maxManifest = 8 << 20
	maxFile     = 16 << 20
	maxTotal    = 128 << 20
	maxEntries  = 20000
)

// Kinds of entries.
const (
	File    = "file"
	Symlink = "symlink"
	Data    = "data" // made by a program, such as the definition of a machine
)

// Entry is one thing in a backup.
type Entry struct {
	Area   string `json:"area"`
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Mode   uint32 `json:"mode,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Group  string `json:"group,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"` // of a link
	Secret bool   `json:"secret,omitempty"`
}

// name is where the entry is in the archive.
func (e Entry) name() string {
	if e.Kind == Data {
		return "data/" + e.Path
	}
	return "files" + e.Path
}

// Part tells what was done for an area.
type Part struct {
	Area  string   `json:"area"`
	Files int      `json:"files"`
	Left  []string `json:"left_out,omitempty"` // because of secrets
	Notes []string `json:"notes,omitempty"`
}

// Manifest describes a backup.
type Manifest struct {
	Version int       `json:"version"`
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Reason  string    `json:"reason,omitempty"`
	Host    string    `json:"host"`
	Machine string    `json:"machine"` // hash that tells computers apart
	System  string    `json:"system"`  // ID and version, such as "debian 13"
	DAST    string    `json:"dast"`
	Secrets bool      `json:"secrets"`
	Parts   []Part    `json:"parts"`
	Entries []Entry   `json:"entries"`
}

// Size is that of all files together.
func (m Manifest) Size() (n int64) {
	for _, e := range m.Entries {
		n += e.Size
	}
	return
}

// Areas lists the IDs of the areas in the backup.
func (m Manifest) Areas() (out []string) {
	for _, p := range m.Parts {
		out = append(out, p.Area)
	}
	return
}

// Archive is a backup in memory.
type Archive struct {
	Manifest
	Content map[string][]byte // by name in the archive
}

var idRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Write makes the file. The same content always gives the same bytes.
func (a Archive) Write(w io.Writer) error {
	b, err := json.MarshalIndent(a.Manifest, "", "  ")
	if err != nil {
		return err
	}
	z := gzip.NewWriter(w)
	t := tar.NewWriter(z)
	put := func(h *tar.Header, b []byte) error {
		h.ModTime, h.Size, h.Format = a.Created.Truncate(time.Second), int64(len(b)), tar.FormatPAX
		if err := t.WriteHeader(h); err != nil {
			return err
		}
		_, err := t.Write(b)
		return err
	}
	if err := put(&tar.Header{Typeflag: tar.TypeReg, Name: manifest, Mode: 0o600}, append(b, '\n')); err != nil {
		return err
	}
	for _, e := range a.Entries {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: e.name(), Mode: int64(e.Mode), Uname: e.Owner, Gname: e.Group}
		if e.Kind == Symlink {
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.Target
		}
		if err := put(h, a.Content[e.name()]); err != nil {
			return err
		}
	}
	return errors.Join(t.Close(), z.Close())
}

// errDamaged starts every message about a bad archive.
func damaged(f string, a ...any) error {
	return fmt.Errorf("this is not an undamaged backup of DAST: "+f, a...)
}

// Read reads and checks a whole archive.
func Read(r io.Reader) (a Archive, err error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return a, damaged("%w", err)
	}
	z.Multistream(false)
	// A small file can grow without end when it is unpacked.
	in := &io.LimitedReader{R: z, N: maxTotal + maxManifest + maxEntries*2048}
	t := tar.NewReader(in)
	next := func() (*tar.Header, error) {
		h, err := t.Next()
		if err != nil && err != io.EOF {
			return nil, damaged("%w", err)
		}
		return h, err
	}
	h, err := next()
	if err != nil || h.Name != manifest || h.Typeflag != tar.TypeReg || h.Size > maxManifest {
		return a, damaged("it does not begin with a list of its contents")
	}
	b, err := io.ReadAll(io.LimitReader(t, maxManifest))
	if err != nil {
		return a, damaged("%w", err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var v struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(b, &v) == nil && v.Version > format {
		return a, errors.New("a newer version of DAST made this backup. Use that one")
	}
	if err := d.Decode(&a.Manifest); err != nil {
		return a, damaged("%w", err)
	}
	if err := a.Manifest.valid(); err != nil {
		return a, err
	}
	want := map[string]Entry{}
	for _, e := range a.Entries {
		want[e.name()] = e
	}
	a.Content = map[string][]byte{}
	for {
		h, err := next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return a, err
		}
		e, ok := want[h.Name]
		if !ok {
			return a, damaged("%q is there twice or not in the list", clean(h.Name))
		}
		delete(want, h.Name)
		kind := map[byte]string{tar.TypeReg: File, tar.TypeSymlink: Symlink}[h.Typeflag]
		if kind == File && e.Kind == Data {
			kind = Data
		}
		if kind != e.Kind || h.Linkname != e.Target || h.Size != e.Size || uint32(h.Mode) != e.Mode {
			return a, damaged("%s is not what the list says", clean(h.Name))
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return a, damaged("%w", err)
		}
		if e.Kind != Symlink && sum(b) != e.SHA256 {
			return a, damaged("%s has a wrong checksum", clean(h.Name))
		}
		a.Content[h.Name] = b
	}
	if len(want) > 0 {
		return a, damaged("%d files are missing", len(want))
	}
	if in.N <= 0 {
		return a, damaged("it is too large")
	}
	// Reading to the end also checks the sum of the compression.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return a, damaged("%w", err)
	}
	if n, _ := r.Read(make([]byte, 1)); n > 0 {
		return a, damaged("something follows after its end")
	}
	return a, nil
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

func plain(s string, most int) bool {
	return len(s) <= most && utf8.ValidString(s) && clean(s) == s
}

var ownerRE = regexp.MustCompile(`^([a-z_][a-z0-9_.-]*\$?|[0-9]+)$`)

// valid refuses everything that DAST itself would not have written.
func (m Manifest) valid() error {
	if m.Version != format || !idRE.MatchString(m.ID) || m.Created.IsZero() {
		return damaged("its description is not complete")
	}
	for _, s := range []string{m.Reason, m.Host, m.Machine, m.System, m.DAST} {
		if !plain(s, 300) {
			return damaged("its description is not plain text")
		}
	}
	seen := map[string]bool{}
	for _, p := range m.Parts {
		if find(p.Area) == nil || seen[p.Area] {
			return damaged("the area %q is there twice or not known", clean(p.Area))
		}
		seen[p.Area] = true
		for _, s := range append(slices.Clone(p.Left), p.Notes...) {
			if !plain(s, 5000) {
				return damaged("its notes are not plain text")
			}
		}
	}
	if len(m.Entries) > maxEntries {
		return damaged("it holds too many files")
	}
	names, total := map[string]bool{}, int64(0)
	for _, e := range m.Entries {
		n := clean(e.Path)
		ar := find(e.Area)
		if ar == nil || !seen[e.Area] {
			return damaged("%s belongs to no area", n)
		}
		if names[e.name()] {
			return damaged("%s is there twice", n)
		}
		names[e.name()] = true
		if !plain(e.Path, 1000) || e.Size < 0 || e.Size > maxFile || e.Mode&^0o777 != 0 {
			return damaged("%s has an impossible name, size or mode", n)
		}
		if total += e.Size; total > maxTotal {
			return damaged("it is too large")
		}
		if e.Secret && !m.Secrets {
			return damaged("%s is a secret, but the list says that there are none", n)
		}
		switch e.Kind {
		case File, Symlink:
			if !path.IsAbs(e.Path) || path.Clean(e.Path) != e.Path || !ar.has(e.Path) {
				return damaged("%s does not belong to the area %q", n, ar.Label)
			}
			if !ownerRE.MatchString(e.Owner) || !ownerRE.MatchString(e.Group) {
				return damaged("%s has no owner", n)
			}
			if e.Kind == Symlink {
				if e.Size != 0 || !plain(e.Target, 1000) || !ar.leads(e.Path, e.Target) {
					return damaged("the link %s leads out of the area", n)
				}
			} else if e.Target != "" {
				return damaged("%s is no link", n)
			}
		case Data:
			if !fs.ValidPath(e.Path) || !ar.holds(e.Path) || e.Target != "" {
				return damaged("%s does not belong to the area %q", n, ar.Label)
			}
		default:
			return damaged("%s is of an unknown kind", n)
		}
	}
	return nil
}

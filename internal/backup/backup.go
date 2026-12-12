// Package backup stores verified copies of configuration files.
//
// A backup is a directory holding manifest.json, its checksum and one blob per
// file. It becomes visible under its final name only once it is complete.
package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/validation"
)

// DefaultDir is the system-wide store.
const DefaultDir = "/var/lib/dast/backups"

const (
	formatVersion = 1
	maxEntries    = 20000
	maxTotal      = 512 << 20
)

// Kinds of entries. Absent records that a file did not exist, so that a
// rollback can remove it again.
const (
	File    = "file"
	Symlink = "symlink"
	Dir     = "dir"
	Absent  = "absent"
)

// Entry is one path in a backup.
type Entry struct {
	Path   string    `json:"path"`
	Kind   string    `json:"kind"`
	Meta   fsx.Meta  `json:"meta"`
	Size   int64     `json:"size,omitempty"`
	SHA256 string    `json:"sha256,omitempty"`
	Target string    `json:"target,omitempty"`
	MTime  time.Time `json:"mtime,omitzero"`
	Blob   string    `json:"blob,omitempty"`
}

// Manifest describes a backup.
type Manifest struct {
	Version int       `json:"version"`
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Reason  string    `json:"reason"`
	Roots   []string  `json:"roots"`
	Skipped []string  `json:"skipped,omitempty"`
	Entries []Entry   `json:"entries"`
}

// Size returns the total size of the saved files.
func (m Manifest) Size() (n uint64) {
	for _, e := range m.Entries {
		n += uint64(e.Size)
	}
	return
}

// Files returns how many entries hold data.
func (m Manifest) Files() (n int) {
	for _, e := range m.Entries {
		if e.Kind == File || e.Kind == Symlink {
			n++
		}
	}
	return
}

// Store is a directory of backups.
type Store struct {
	FS  fsx.FS
	Dir string
	Now func() time.Time
}

var idRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// ValidID reports whether s has the form of a backup ID. This also keeps IDs
// from being used to reach outside the store.
func ValidID(s string) error {
	if !idRE.MatchString(s) {
		return fmt.Errorf("invalid backup ID %q", s)
	}
	return nil
}

// sensitive matches files that hold secrets. They are left out of directory
// backups and saved only when named directly.
var sensitive = []string{
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd",
	"/etc/ssh/ssh_host_*_key", "/etc/ssl/private/*", "/etc/NetworkManager/system-connections/*",
	"/etc/netplan/*", "/etc/wpa_supplicant/*", "/etc/apt/auth.conf", "/etc/apt/auth.conf.d/*",
	"/etc/wireguard/*", "/etc/ppp/*-secrets", "/etc/libvirt/secrets/*",
}

// Sensitive reports whether p is known to hold secrets.
func Sensitive(p string) bool {
	for _, g := range sensitive {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
	}
	return false
}

// CheckPath accepts the paths a backup may contain: configuration in /etc.
func CheckPath(p string) error {
	if err := validation.AbsPath(p); err != nil {
		return err
	}
	if p != "/etc" && !strings.HasPrefix(p, "/etc/") {
		return fmt.Errorf("%s is outside /etc; only system configuration can be backed up", p)
	}
	return nil
}

// Collect lists what a backup of roots would contain, without reading the
// contents. Symbolic links are recorded, never followed. Files that may hold
// secrets are skipped unless secrets is set or they are named as a root.
func (s Store) Collect(roots []string, secrets bool) (entries []Entry, skipped []string, err error) {
	return s.collect(roots, secrets, false)
}

func (s Store) collect(roots []string, secrets, flat bool) (entries []Entry, skipped []string, err error) {
	seen := map[string]bool{}
	var walk func(p string, named bool) error
	walk = func(p string, named bool) error {
		if seen[p] {
			return nil
		}
		if !named && !secrets && Sensitive(p) {
			skipped = append(skipped, p+" (may contain secrets)")
			return nil
		}
		st, err := s.FS.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) && named {
			seen[p] = true
			entries = append(entries, Entry{Path: p, Kind: Absent})
			return nil
		}
		if err != nil {
			return err
		}
		if len(entries) >= maxEntries {
			return fmt.Errorf("more than %d files; choose a smaller directory", maxEntries)
		}
		meta, err := s.FS.MetaOf(p)
		if err != nil {
			return err
		}
		e := Entry{Path: p, Meta: meta, MTime: st.ModTime().UTC()}
		switch {
		case st.Mode().IsRegular():
			e.Kind, e.Size = File, st.Size()
		case st.Mode()&fs.ModeSymlink != 0:
			e.Kind = Symlink
			if e.Target, err = s.FS.Readlink(p); err != nil {
				return err
			}
		case st.IsDir():
			e.Kind = Dir
		default:
			skipped = append(skipped, p+" (special file)")
			return nil
		}
		seen[p] = true
		entries = append(entries, e)
		if e.Kind == Dir && !flat {
			children, err := s.FS.ReadDir(p)
			if err != nil {
				return err
			}
			for _, c := range children {
				if err := walk(path.Join(p, c.Name()), false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, r := range roots {
		if err := walk(r, true); err != nil {
			return nil, nil, err
		}
	}
	var total int64
	for _, e := range entries {
		total += e.Size
	}
	if total > maxTotal {
		return nil, nil, fmt.Errorf("selection is larger than %d MiB", maxTotal>>20)
	}
	return entries, skipped, nil
}

// Create saves roots and returns the manifest of the finished backup, which
// has been read back and verified.
func (s Store) Create(roots []string, reason string, secrets bool) (m Manifest, err error) {
	entries, skipped, err := s.Collect(roots, secrets)
	if err != nil {
		return m, err
	}
	return s.save(roots, reason, entries, skipped)
}

// CreateFlat saves exactly the named paths. Directories are recorded without
// their contents. The engine uses it before changing files.
func (s Store) CreateFlat(paths []string, reason string) (Manifest, error) {
	entries, skipped, err := s.collect(paths, true, true)
	if err == nil && len(skipped) > 0 {
		err = fmt.Errorf("cannot back up %s", skipped[0])
	}
	if err != nil {
		return Manifest{}, err
	}
	return s.save(paths, reason, entries, nil)
}

func (s Store) save(roots []string, reason string, entries []Entry, skipped []string) (m Manifest, err error) {
	if err := s.FS.MkdirAll(s.Dir, 0o700); err != nil {
		return m, err
	}
	now := s.Now().UTC()
	m = Manifest{Version: formatVersion, ID: now.Format("20060102T150405Z") + "-" + fsx.RandomID(4),
		Created: now, Reason: reason, Roots: roots, Skipped: skipped}
	tmp := path.Join(s.Dir, ".partial-"+m.ID)
	own := func(mode fs.FileMode) fsx.Meta {
		return fsx.Meta{Mode: mode, UID: os.Geteuid(), GID: os.Getegid()}
	}
	if err := s.FS.Mkdir(tmp, own(0o700)); err != nil {
		return m, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(s.FS.Host(tmp)) // our own directory inside the store
		}
	}()
	for i := range entries {
		e := &entries[i]
		if e.Kind != File {
			continue
		}
		b, err := s.FS.ReadFile(e.Path)
		if err != nil {
			return m, err
		}
		e.Size, e.SHA256, e.Blob = int64(len(b)), sum(b), fmt.Sprintf("%06d", i)
		if err := s.FS.WriteAtomic(path.Join(tmp, e.Blob), b, own(0o600)); err != nil {
			return m, err
		}
	}
	m.Entries = entries
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	if err := s.FS.WriteAtomic(path.Join(tmp, "manifest.json"), b, own(0o600)); err != nil {
		return m, err
	}
	if err := s.FS.WriteAtomic(path.Join(tmp, "manifest.sha256"), []byte(sum(b)+"\n"), own(0o600)); err != nil {
		return m, err
	}
	if err := os.Rename(s.FS.Host(tmp), s.FS.Host(path.Join(s.Dir, m.ID))); err != nil {
		return m, err
	}
	if _, err := s.Verify(m.ID); err != nil {
		return m, fmt.Errorf("the new backup failed verification: %w", err)
	}
	return m, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Load reads and checks the manifest of a backup.
func (s Store) Load(id string) (Manifest, error) {
	var m Manifest
	if err := ValidID(id); err != nil {
		return m, err
	}
	dir := path.Join(s.Dir, id)
	b, err := s.FS.ReadFile(path.Join(dir, "manifest.json"))
	if err != nil {
		return m, err
	}
	want, err := s.FS.ReadFile(path.Join(dir, "manifest.sha256"))
	if err != nil {
		return m, err
	}
	if strings.TrimSpace(string(want)) != sum(b) {
		return m, fmt.Errorf("backup %s is damaged: its manifest does not match its checksum", id)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, fmt.Errorf("backup %s: %w", id, err)
	}
	if m.Version != formatVersion || m.ID != id {
		return m, fmt.Errorf("backup %s has an unsupported format", id)
	}
	for _, e := range m.Entries {
		if e.Kind == File && filepath.Base(e.Blob) != e.Blob {
			return m, fmt.Errorf("backup %s has an invalid entry", id)
		}
	}
	return m, nil
}

func (s Store) blob(id string, e Entry) ([]byte, error) {
	b, err := s.FS.ReadFile(path.Join(s.Dir, id, e.Blob))
	if err != nil {
		return nil, err
	}
	if sum(b) != e.SHA256 {
		return nil, fmt.Errorf("backup %s is damaged: the copy of %s does not match its checksum", id, e.Path)
	}
	return b, nil
}

// Verify checks every file in a backup against its checksum.
func (s Store) Verify(id string) (Manifest, error) {
	m, err := s.Load(id)
	if err != nil {
		return m, err
	}
	for _, e := range m.Entries {
		if e.Kind == File {
			if _, err := s.blob(id, e); err != nil {
				return m, err
			}
		}
	}
	return m, nil
}

// Listed is a backup found in the store. Err is set if it is unusable.
type Listed struct {
	ID       string
	Manifest Manifest
	Err      error
}

// List returns all backups, newest first. An absent store is empty.
func (s Store) List() ([]Listed, error) {
	ents, err := s.FS.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Listed
	for _, e := range ents {
		if ValidID(e.Name()) != nil {
			continue
		}
		m, err := s.Load(e.Name())
		out = append(out, Listed{e.Name(), m, err})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// Restore puts every entry back, including owner, mode and attributes. Files
// created since the backup are left alone, except those recorded as absent. It
// returns the paths it changed even if it fails part way.
func (s Store) Restore(id string) (done []string, err error) {
	m, err := s.Verify(id) // all or nothing: check everything before writing
	if err != nil {
		return nil, err
	}
	// Removals come last and in reverse, so that directories are empty.
	ordered := make([]Entry, 0, len(m.Entries))
	for _, e := range m.Entries {
		if e.Kind != Absent {
			ordered = append(ordered, e)
		}
	}
	for i := len(m.Entries) - 1; i >= 0; i-- {
		if m.Entries[i].Kind == Absent {
			ordered = append(ordered, m.Entries[i])
		}
	}
	for _, e := range ordered {
		// Leave files alone that are already right. A rollback then also works
		// when the file that caused the failure cannot be written at all.
		if what, err := s.compare(e); err != nil {
			return done, fmt.Errorf("restore %s: %w", e.Path, err)
		} else if what == "" {
			continue
		}
		switch e.Kind {
		case Absent:
			err = s.FS.Remove(e.Path)
		case Dir:
			err = s.FS.Mkdir(e.Path, e.Meta)
		case Symlink:
			err = s.FS.WriteSymlink(e.Path, e.Target, e.Meta.UID, e.Meta.GID)
		case File:
			var b []byte
			if b, err = s.blob(id, e); err == nil {
				err = s.unlink(e.Path)
			}
			if err == nil {
				err = s.FS.WriteAtomic(e.Path, b, e.Meta)
			}
			if err == nil {
				err = os.Chtimes(s.FS.Host(e.Path), time.Time{}, e.MTime)
			}
		default:
			err = fmt.Errorf("unknown entry kind %q", e.Kind)
		}
		if err != nil {
			return done, fmt.Errorf("restore %s: %w", e.Path, err)
		}
		done = append(done, e.Path)
	}
	return done, nil
}

// unlink makes way for a file where there is now a symbolic link.
func (s Store) unlink(p string) error {
	if st, err := s.FS.Lstat(p); err == nil && st.Mode()&fs.ModeSymlink != 0 {
		return s.FS.Remove(p)
	}
	return nil
}

// Diff compares a backup with the current system and returns the paths that
// differ, with the kind of difference.
func (s Store) Diff(id string) ([]Change, error) {
	m, err := s.Load(id)
	if err != nil {
		return nil, err
	}
	var out []Change
	for _, e := range m.Entries {
		what, err := s.compare(e)
		if err != nil {
			return nil, err
		}
		if what != "" {
			out = append(out, Change{e.Path, what})
		}
	}
	return out, nil
}

// Change is a difference between a backup and the system.
type Change struct{ Path, What string }

func (s Store) compare(e Entry) (string, error) {
	st, err := s.FS.Lstat(e.Path)
	if errors.Is(err, fs.ErrNotExist) {
		if e.Kind == Absent {
			return "", nil
		}
		return "create", nil
	}
	if err != nil {
		return "", err
	}
	if e.Kind == Absent {
		return "remove", nil
	}
	kind := Dir
	if st.Mode().IsRegular() {
		kind = File
	} else if st.Mode()&fs.ModeSymlink != 0 {
		kind = Symlink
	}
	if kind != e.Kind {
		if kind == Dir || e.Kind == Dir {
			return "", fmt.Errorf("%s is now a %s but was a %s; resolve this by hand first", e.Path, kind, e.Kind)
		}
		return "replace " + kind + " with " + e.Kind, nil
	}
	switch kind {
	case Dir:
		return "", nil // existing directories are kept as they are
	case Symlink:
		if t, err := s.FS.Readlink(e.Path); err != nil || t != e.Target {
			return "change link target", err
		}
		return "", nil
	}
	b, err := s.FS.ReadFile(e.Path)
	if err != nil {
		return "", err
	}
	if sum(b) != e.SHA256 {
		return "replace content", nil
	}
	meta, err := s.FS.MetaOf(e.Path)
	if err != nil {
		return "", err
	}
	if meta.Mode != e.Meta.Mode || os.Geteuid() == 0 && (meta.UID != e.Meta.UID || meta.GID != e.Meta.GID) {
		return "change owner or mode", nil
	}
	if len(meta.Xattrs) != len(e.Meta.Xattrs) {
		return "change attributes", nil
	}
	for k, v := range e.Meta.Xattrs {
		if !bytes.Equal(meta.Xattrs[k], v) {
			return "change attributes", nil
		}
	}
	return "", nil
}

// Delete removes one backup from the store.
func (s Store) Delete(id string) error {
	if err := ValidID(id); err != nil {
		return err
	}
	if err := s.FS.CheckTrusted(s.Dir); err != nil {
		return err
	}
	return os.RemoveAll(s.FS.Host(path.Join(s.Dir, id)))
}

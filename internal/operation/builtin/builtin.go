// Package builtin holds the operations of the DAST core.
package builtin

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

// Operation IDs.
const (
	BackupCreate  = "backup.create"
	BackupList    = "backup.list"
	BackupRestore = "backup.restore"
	LogRead       = "log.read"
	SettingsSave  = "settings.save"
)

// Registry returns all core operations.
func Registry() operation.Registry {
	return operation.Registry{
		BackupCreate:  build(func(p CreateParams) operation.Operation { return &create{p: p} }),
		BackupList:    build(func(ListParams) operation.Operation { return &list{} }),
		BackupRestore: build(func(p RestoreParams) operation.Operation { return &restore{p: p} }),
		LogRead:       build(func(p LogParams) operation.Operation { return &readLog{p: p} }),
		SettingsSave:  build(func(c config.Config) operation.Operation { return &settings{c: c} }),
	}
}

func build[T any](f func(T) operation.Operation) func([]byte) (operation.Operation, error) {
	return func(b []byte) (operation.Operation, error) {
		p, err := operation.Decode[T](b)
		if err != nil {
			return nil, err
		}
		return f(p), nil
	}
}

// query supplies the parts that read-only operations do not need.
type query struct{}

func (query) Level() operation.Level                         { return operation.ReadOnly }
func (query) Validate(context.Context, *operation.Env) error { return nil }
func (query) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{}, nil
}
func (query) Verify(context.Context, *operation.Env) error           { return nil }
func (query) Rollback(context.Context, *operation.Env, string) error { return nil }

// --- backup.list

// ListParams has no fields.
type ListParams struct{}

// BackupInfo summarises a backup.
type BackupInfo struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Reason  string    `json:"reason"`
	Roots   []string  `json:"roots"`
	Skipped []string  `json:"skipped,omitempty"`
	Files   int       `json:"files"`
	Size    uint64    `json:"size"`
	Error   string    `json:"error,omitempty"`
}

type list struct {
	query
	out []BackupInfo
}

func (*list) ID() string    { return BackupList }
func (l *list) Result() any { return l.out }
func (l *list) Apply(_ context.Context, env *operation.Env) error {
	all, err := env.Backups.List()
	if err != nil {
		return err
	}
	l.out = []BackupInfo{}
	for _, b := range all {
		i := BackupInfo{ID: b.ID, Created: b.Manifest.Created, Reason: b.Manifest.Reason, Roots: b.Manifest.Roots,
			Skipped: b.Manifest.Skipped, Files: b.Manifest.Files(), Size: b.Manifest.Size()}
		if b.Err != nil {
			i.Error = b.Err.Error()
		}
		l.out = append(l.out, i)
	}
	return nil
}

// --- log.read

// LogParams selects entries of the system-wide DAST log.
type LogParams struct {
	Category string `json:"category,omitempty"`
	Level    string `json:"level,omitempty"`
	Text     string `json:"text,omitempty"`
}

// LogResult is the answer of log.read.
type LogResult struct {
	Entries []logging.Entry `json:"entries"`
	Damaged int             `json:"damaged"`
}

// MaxLogEntries bounds how many entries are shown.
const MaxLogEntries = 1000

type readLog struct {
	query
	p   LogParams
	out LogResult
}

func (*readLog) ID() string    { return LogRead }
func (l *readLog) Result() any { return l.out }
func (l *readLog) Apply(_ context.Context, env *operation.Env) error {
	e, damaged, err := logging.Read(env.LogPath, logging.Filter{Category: l.p.Category, Level: l.p.Level, Text: l.p.Text, Max: MaxLogEntries})
	if errors.Is(err, fs.ErrNotExist) {
		err = nil // nothing has been logged yet
	}
	l.out = LogResult{Entries: e, Damaged: damaged}
	return err
}

// --- backup.create

// CreateParams selects what to back up.
type CreateParams struct {
	Roots   []string `json:"roots"`
	Reason  string   `json:"reason"`
	Secrets bool     `json:"secrets"`
}

type create struct {
	p  CreateParams
	id string
}

func (*create) ID() string             { return BackupCreate }
func (*create) Level() operation.Level { return operation.Reversible }
func (c *create) Result() any          { return c.id }

func (c *create) Validate(_ context.Context, env *operation.Env) error {
	if len(c.p.Roots) == 0 || len(c.p.Roots) > 100 {
		return errors.New("name from 1 to 100 files or directories")
	}
	for _, r := range c.p.Roots {
		if err := backup.CheckPath(r); err != nil {
			return err
		}
	}
	if len(c.p.Reason) > 200 || strings.ContainsFunc(c.p.Reason, unicode.IsControl) {
		return errors.New("the description must be at most 200 characters on one line")
	}
	return nil
}

func (c *create) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	entries, skipped, err := env.Backups.Collect(c.p.Roots, c.p.Secrets)
	if err != nil {
		return operation.Plan{}, err
	}
	p := operation.Plan{Artifacts: []string{"a new backup in " + env.Backups.Dir + ", readable only by root"}}
	files, paths := 0, []string{}
	for _, e := range entries {
		switch e.Kind {
		case backup.Absent:
			p.Warnings = append(p.Warnings, e.Path+" does not exist; restoring this backup would remove a file created there later")
		case backup.Dir:
		default:
			files++
			if backup.Sensitive(e.Path) {
				p.Warnings = append(p.Warnings, e.Path+" may contain secrets and will be copied")
			}
		}
		paths = append(paths, e.Kind+" "+e.Path)
	}
	if files == 0 {
		return p, errors.New("there are no files to back up in the selection")
	}
	for _, s := range skipped {
		p.Warnings = append(p.Warnings, "not included: "+s)
	}
	p.Summary = fmt.Sprintf("Back up %d files from %s", files, strings.Join(c.p.Roots, ", "))
	p.State = operation.Fingerprint(paths...)
	return p, nil
}

func (c *create) Apply(_ context.Context, env *operation.Env) error {
	m, err := env.Backups.Create(c.p.Roots, c.p.Reason, c.p.Secrets)
	if err == nil {
		c.id = m.ID
	}
	return err
}

func (c *create) Verify(_ context.Context, env *operation.Env) error {
	_, err := env.Backups.Verify(c.id)
	return err
}

func (c *create) Rollback(_ context.Context, env *operation.Env, _ string) error {
	if c.id == "" {
		return nil // Create removes its own partial results
	}
	return env.Backups.Delete(c.id)
}

// --- backup.restore

// RestoreParams names the backup.
type RestoreParams struct {
	ID string `json:"id"`
}

type restore struct{ p RestoreParams }

func (*restore) ID() string             { return BackupRestore }
func (*restore) Level() operation.Level { return operation.Reversible }

func (r *restore) Validate(context.Context, *operation.Env) error { return backup.ValidID(r.p.ID) }

// critical maps paths to what a bad version can break.
var critical = []struct{ prefix, risk string }{
	{"/etc/ssh/", "remote logins over SSH"},
	{"/etc/sudoers", "administrator rights through sudo"},
	{"/etc/pam.d/", "all logins"},
	{"/etc/passwd", "all logins"},
	{"/etc/shadow", "all logins"},
	{"/etc/group", "group memberships, including sudo"},
	{"/etc/fstab", "the next system start"},
	{"/etc/crypttab", "the next system start"},
	{"/etc/netplan", "network access, including SSH"},
	{"/etc/network/", "network access, including SSH"},
	{"/etc/NetworkManager/", "network access, including SSH"},
}

func (r *restore) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	var p operation.Plan
	m, err := env.Backups.Verify(r.p.ID)
	if err != nil {
		return p, err
	}
	for _, e := range m.Entries {
		if err := backup.CheckPath(e.Path); err != nil {
			return p, err
		}
	}
	diff, err := env.Backups.Diff(r.p.ID)
	if err != nil {
		return p, err
	}
	p.Summary = fmt.Sprintf("Restore backup %s: %d of %d files and directories differ", r.p.ID, len(diff), len(m.Entries))
	if len(diff) == 0 {
		p.Nothing = true
		return p, nil
	}
	state, warned := []string{}, map[string]bool{}
	for _, d := range diff {
		p.Files = append(p.Files, operation.FileChange{Path: d.Path, Action: d.What})
		cur := "absent"
		if st, err := env.FS.Lstat(d.Path); err == nil {
			cur = st.Mode().String()
			if st.Mode().IsRegular() {
				b, err := env.FS.ReadFile(d.Path)
				if err != nil {
					return p, err
				}
				cur += string(b)
			}
		}
		state = append(state, d.Path, cur)
		for _, c := range critical {
			if strings.HasPrefix(d.Path, c.prefix) && !warned[c.risk] {
				warned[c.risk] = true
				p.Warnings = append(p.Warnings, d.Path+" affects "+c.risk)
			}
		}
	}
	p.Warnings = append(p.Warnings, "services are not restarted and pick up the restored files when they next reload",
		"files added since the backup was made are kept")
	p.State = operation.Fingerprint(state...)
	return p, nil
}

func (r *restore) Apply(_ context.Context, env *operation.Env) error {
	done, err := env.Backups.Restore(r.p.ID)
	if err != nil {
		return fmt.Errorf("%w (%d files were restored before the error)", err, len(done))
	}
	return nil
}

func (r *restore) Verify(_ context.Context, env *operation.Env) error {
	diff, err := env.Backups.Diff(r.p.ID)
	if err == nil && len(diff) > 0 {
		err = fmt.Errorf("%s still differs from the backup", diff[0].Path)
	}
	return err
}

func (r *restore) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

// --- settings.save

type settings struct{ c config.Config }

func (*settings) ID() string                                       { return SettingsSave }
func (*settings) Level() operation.Level                           { return operation.Reversible }
func (s *settings) Validate(context.Context, *operation.Env) error { return s.c.Validate() }

func (s *settings) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Save DAST settings for all users"}
	dir := path.Dir(config.SystemPath)
	if !env.FS.Exists(dir) {
		p.Files = append(p.Files, operation.FileChange{Path: dir, Action: "create"})
	}
	old, err := env.FS.ReadFile(config.SystemPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		p.Files = append(p.Files, operation.FileChange{Path: config.SystemPath, Action: "create"})
	case err != nil:
		return p, err
	case string(old) == string(s.c.Encode()):
		p.Nothing = true
	default:
		p.Files = append(p.Files, operation.FileChange{Path: config.SystemPath, Action: "replace content"})
	}
	p.State = operation.Fingerprint(string(old), string(s.c.Encode()))
	return p, nil
}

func (s *settings) Apply(_ context.Context, env *operation.Env) error {
	if err := env.FS.MkdirAll(path.Dir(config.SystemPath), 0o755); err != nil {
		return err
	}
	m := fsx.Meta{Mode: 0o644}
	return env.FS.WriteAtomic(config.SystemPath, s.c.Encode(), m)
}

func (s *settings) Verify(_ context.Context, env *operation.Env) error {
	b, err := env.FS.ReadFile(config.SystemPath)
	if err != nil {
		return err
	}
	got, err := config.Decode(b)
	if err == nil && got != s.c {
		err = errors.New("the saved settings differ from the requested ones")
	}
	return err
}

func (s *settings) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

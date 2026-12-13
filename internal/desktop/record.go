package desktop

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"

	"github.com/germanloera/dast/internal/fsx"
)

// RecordPath remembers which packages DAST added for a desktop or a login
// manager. Without it, a later removal could not tell them from software that
// was there before.
const RecordPath = "/var/lib/dast/desktops.json"

// record maps the key of a desktop or login manager to its packages.
type record map[string][]string

func managerKey(name string) string { return "manager:" + name }

func readRecord(f fsx.FS) (record, error) {
	b, err := f.ReadFile(RecordPath)
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, nil
	}
	if err != nil {
		return nil, err
	}
	r := record{}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", RecordPath, err)
	}
	return r, nil
}

func (r record) add(key string, names ...string) {
	l := append(r[key], names...)
	slices.Sort(l)
	if l = slices.Compact(l); len(l) > 0 {
		r[key] = l
	}
}

func (r record) write(f fsx.FS) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := f.MkdirAll(path.Dir(RecordPath), 0o755); err != nil {
		return err
	}
	return f.WriteAtomic(RecordPath, append(b, '\n'), fsx.Meta{Mode: 0o644})
}

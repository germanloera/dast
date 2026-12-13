package transfer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/fsx"
)

// History keeps one file per transfer. Its first line says what was asked
// for, then comes a line for each file, and at last one for the end. If DAST
// is killed, everything up to then is there. It holds names, sizes and
// checksums, but neither content nor anything used to log in.
type History struct{ Dir string }

const (
	maxRecords = 200
	maxHistory = 200 << 20 // bytes, for transfers with very many files
)

// Name is a file name in JSON. Names that are not valid text are kept exactly.
type Name string

type rawName struct {
	Raw []byte `json:"raw"`
}

// MarshalJSON implements json.Marshaler.
func (n Name) MarshalJSON() ([]byte, error) {
	if utf8.ValidString(string(n)) {
		return json.Marshal(string(n))
	}
	return json.Marshal(rawName{[]byte(n)})
}

// UnmarshalJSON implements json.Unmarshaler.
func (n *Name) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*n = Name(s)
		return nil
	}
	var r rawName
	err := json.Unmarshal(b, &r)
	*n = Name(r.Raw)
	return err
}

// Place is one server of a transfer.
type Place struct {
	Label   string `json:"label"`
	User    string `json:"user"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Base    Name   `json:"base"`
	Planned int    `json:"planned"`
	Bytes   int64  `json:"bytes"`
}

// Header is what was asked for.
type Header struct {
	Started time.Time `json:"started"`
	Upload  bool      `json:"upload"`
	Sources []Name    `json:"sources"`
	Rename  Name      `json:"rename,omitempty"`
	Options Options   `json:"options"`
	Places  []Place   `json:"places"`
	// Continues is the record that this transfer went on with.
	Continues string `json:"continues,omitempty"`
}

// Entry is the result of one file.
type Entry struct {
	Place    int    `json:"place"`
	Source   Name   `json:"source"`
	Target   Name   `json:"target"`
	Size     int64  `json:"size"`
	Time     int64  `json:"time"`
	State    State  `json:"state"`
	Error    string `json:"error,omitempty"`
	Sum      string `json:"sha256,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

// Record is a transfer in the history.
type Record struct {
	ID string
	Header
	Files []Entry
	Ended time.Time // zero if DAST did not live to see the end
	// Running means that DAST, perhaps in another window, is copying now.
	Running bool
}

type recordLine struct {
	Head *Header    `json:"head,omitempty"`
	File *Entry     `json:"file,omitempty"`
	End  *time.Time `json:"end,omitempty"`
}

// Writer adds to a record.
type Writer struct {
	ID string
	mu sync.Mutex
	f  *os.File
	// Err is the first error. The transfer itself goes on.
	Err error
}

// Begin writes the first line, before anything is copied.
func (h History) Begin(head Header) (*Writer, error) {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return nil, err
	}
	h.prune()
	id := head.Started.UTC().Format("20060102T150405Z") + "-" + fsx.RandomID(4)
	f, err := os.OpenFile(h.file(id), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) // shows that it runs
	w := &Writer{ID: id, f: f}
	w.add(recordLine{Head: &head})
	if w.Err == nil {
		w.Err = f.Sync()
	}
	if w.Err != nil {
		f.Close()
		return nil, w.Err
	}
	return w, nil
}

func (w *Writer) add(l recordLine) {
	b, err := json.Marshal(l)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err == nil {
		_, err = w.f.Write(append(b, '\n'))
	}
	if w.Err == nil {
		w.Err = err
	}
}

// File adds the result of a file.
func (w *Writer) File(place int, i *Item) {
	w.add(recordLine{File: &Entry{Place: place, Source: Name(i.Source), Target: Name(i.Target), Size: i.Size, Time: i.Time.Unix(),
		State: i.State, Error: i.Error, Sum: i.Sum, Verified: i.Verified}})
}

// End closes the record.
func (w *Writer) End() error {
	now := time.Now().UTC().Truncate(time.Second)
	w.add(recordLine{End: &now})
	return errors.Join(w.Err, w.f.Close())
}

func (h History) file(id string) string { return filepath.Join(h.Dir, id+".jsonl") }

// names lists the records, the newest first.
func (h History) names() ([]string, error) {
	d, err := os.ReadDir(h.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, e := range d {
		if n, ok := strings.CutSuffix(e.Name(), ".jsonl"); ok && e.Type().IsRegular() {
			out = append(out, n)
		}
	}
	slices.Reverse(out)
	return out, err
}

func (h History) prune() {
	l, err := h.names()
	if err != nil {
		return
	}
	var size int64
	for k, n := range l {
		st, err := os.Lstat(h.file(n))
		if err != nil {
			continue
		}
		if size += st.Size(); k >= maxRecords-1 || k > 0 && size > maxHistory {
			os.Remove(h.file(n))
		}
	}
}

// Load reads all records, the newest first. Damaged ones are left out and
// counted.
func (h History) Load() (out []Record, damaged int, err error) {
	l, err := h.names()
	if err != nil {
		return nil, 0, err
	}
	for _, id := range l {
		r, err := h.read(id)
		if err != nil {
			damaged++
			continue
		}
		out = append(out, r)
	}
	return out, damaged, nil
}

func (h History) read(id string) (Record, error) {
	r := Record{ID: id}
	f, err := os.Open(h.file(id))
	if err != nil {
		return r, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return r, err
	}
	r.Running = errors.Is(unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB), unix.EWOULDBLOCK)
	in, first := bufio.NewReader(bytes.NewReader(b)), true
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			break // the last line is incomplete after a crash
		}
		var l recordLine
		if err := json.Unmarshal(line, &l); err != nil {
			return r, err
		}
		switch {
		case first && l.Head != nil:
			r.Header = *l.Head
		case first:
			return r, errors.New("no header")
		case l.File != nil && l.File.Place >= 0 && l.File.Place < len(r.Places):
			r.Files = append(r.Files, *l.File)
		case l.End != nil:
			r.Ended = *l.End
		}
		first = false
	}
	if first || len(r.Places) == 0 || len(r.Sources) == 0 {
		return r, errors.New("empty")
	}
	return r, nil
}

// Delete removes a record.
func (h History) Delete(id string) error {
	if id == "" || filepath.Base(id) != id {
		return fmt.Errorf("invalid name %q", id)
	}
	return os.Remove(h.file(id))
}

// Count returns how many files of a place have a state.
func (r Record) Count(place int, s State) int {
	n := 0
	for _, f := range r.Files {
		if f.Place == place && f.State == s {
			n++
		}
	}
	return n
}

// Open reports whether something of the transfer is left to do at a place.
func (r Record) Open(place int) bool { return r.Count(place, Done) < r.Places[place].Planned }

// Earlier lists what was copied to a place, for going on.
func (r Record) Earlier(place int) map[string]Finished {
	m := map[string]Finished{}
	for _, f := range r.Files {
		if f.Place == place && f.State == Done {
			m[string(f.Target)] = Finished{f.Size, f.Time, f.Sum, f.Verified}
		}
	}
	return m
}

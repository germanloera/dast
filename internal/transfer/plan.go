package transfer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// State of a file in a transfer.
type State string

// States. An empty state means that the file waits.
const (
	Done     State = "done"
	Failed   State = "failed"
	Stopped  State = "stopped" // cancelled, or the connection was lost
	Existing State = "existing"
)

// Item is a file or directory to create.
type Item struct {
	Source string // absolute
	Target string // relative to the target directory
	Dir    bool
	Info
	Old *Info // what is at the target now

	State    State
	Error    string
	Sum      string // SHA-256
	Verified bool
	part     string
	mine     bool // the part was made by this run
}

// Note is a path with a remark.
type Note struct{ Path, Text string }

// Plan is the result of examining both sides.
type Plan struct {
	Job
	Label     string // name of the server
	Protocol  string
	Items     []*Item // directories before their content
	Skipped   []Note  // what is left out, and why
	Links     []Note  // selected links and where they lead
	Foreign   []Note  // files that change their owner when they are replaced
	Warnings  []string
	NewBase   bool
	Files     int   // to copy
	Bytes     int64 // to copy
	Existing  int   // left alone, because they exist
	Earlier   int   // copied before
	Free      uint64
	FreeKnown bool

	near *Local
	far  Far
}

// ErrNothing reports that there is nothing to copy.
var ErrNothing = errors.New("there is nothing to copy")

// Finished is a file of an earlier run.
type Finished struct {
	Size int64
	Time int64
	Sum  string

	Verified bool
}

// sides returns where the plan reads and where it writes.
func (p *Plan) sides() (src, dst Side) {
	if p.Upload {
		return p.near, p.far
	}
	return p.far, p.near
}

func (p *Plan) target(i *Item) string { return path.Join(p.Base, i.Target) }
func (p *Plan) salt() string          { return fmt.Sprintf("%v %s %s", p.Upload, p.Label, p.Base) }

// Make examines both sides. It changes nothing. Files in earlier are left out
// if neither side changed since.
func Make(ctx context.Context, j Job, label string, near *Local, far Far, earlier map[string]Finished) (*Plan, error) {
	p := &Plan{Job: j, Label: label, Protocol: far.Protocol(), near: near, far: far}
	if !path.IsAbs(j.Base) {
		return nil, errors.New("the target directory must be a full path")
	}
	if len(j.Sources) == 0 {
		return nil, ErrNothing
	}
	if j.Rename != "" {
		if len(j.Sources) != 1 {
			return nil, errors.New("only a single file or directory can get a new name")
		}
		if checkName(j.Rename) != nil {
			return nil, fmt.Errorf("%q is not a file name", j.Rename)
		}
	}
	src, dst := p.sides()
	w := walker{p: p, src: src, dst: dst, seen: map[string]map[string]Info{}}
	if err := w.base(ctx); err != nil {
		return nil, err
	}
	taken := map[string]string{}
	for _, s := range j.Sources {
		name := path.Base(s)
		if name == "/" {
			return nil, errors.New("select what is in / instead of / itself")
		}
		if j.Rename != "" {
			name = j.Rename
		}
		if o, ok := taken[name]; ok {
			return nil, fmt.Errorf("%s and %s would both become %s", o, s, name)
		}
		taken[name] = s
		i, err := src.Lstat(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", s, plain(err))
		}
		real := s
		if i.Mode&fs.ModeSymlink != 0 {
			if real, err = src.Real(ctx, s); err == nil {
				i, err = src.Lstat(ctx, real)
			}
			if err != nil {
				return nil, fmt.Errorf("the link %s leads nowhere: %s", s, plain(err))
			}
			p.Links = append(p.Links, Note{s, real})
		}
		if err := w.add(ctx, real, name, i, 0); err != nil {
			return nil, err
		}
	}
	if err := p.settle(ctx, src, dst, earlier); err != nil {
		return nil, err
	}
	return p, nil
}

type walker struct {
	p        *Plan
	src, dst Side
	// seen holds the content of existing target directories.
	seen map[string]map[string]Info
	room string // an existing directory for questions about space and rights
}

// base examines the target directory.
func (w *walker) base(ctx context.Context) error {
	p := w.p
	for w.room = p.Base; ; w.room = path.Dir(w.room) {
		st, err := w.dst.Stat(ctx, w.room)
		if err == nil {
			if !st.Mode.IsDir() {
				return fmt.Errorf("%s is not a directory", w.room)
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) || w.room == "/" {
			return fmt.Errorf("%s: %s", w.room, plain(err))
		}
		p.NewBase = true
	}
	if len(w.dst.Denied(ctx, []string{w.room}, true)) > 0 {
		return fmt.Errorf("you may not create files in %s", w.room)
	}
	if !p.NewBase {
		return w.look(ctx, ".", p.Base)
	}
	return nil
}

// look reads an existing target directory.
func (w *walker) look(ctx context.Context, rel, abs string) error {
	l, err := w.dst.List(ctx, abs)
	if err != nil {
		if ctx.Err() != nil || !w.p.far.Alive() {
			return err
		}
		// Such a directory may still accept files.
		w.p.Warnings = append(w.p.Warnings, fmt.Sprintf("the content of %s cannot be read, so existing files are only noticed while copying", abs))
		return nil
	}
	m := make(map[string]Info, len(l))
	for _, i := range l {
		m[i.Name] = i
	}
	w.seen[rel] = m
	return nil
}

func (w *walker) skip(p, why string) { w.p.Skipped = append(w.p.Skipped, Note{p, why}) }

// add takes a file or a directory with its content into the plan.
func (w *walker) add(ctx context.Context, source, target string, i Info, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(w.p.Items)+len(w.p.Skipped) >= maxFiles {
		return fmt.Errorf("more than %d files. Select less at a time", maxFiles)
	}
	switch {
	case i.Mode&fs.ModeSymlink != 0:
		w.skip(source, "symbolic link")
		return nil
	case !i.Mode.IsDir() && !i.Mode.IsRegular():
		w.skip(source, "special file")
		return nil
	case strings.HasPrefix(path.Base(source), ".dast-") && strings.HasSuffix(source, ".part"):
		w.skip(source, "unfinished file of DAST")
		return nil
	case depth > maxDepth:
		w.skip(source, "too many directories inside each other")
		return nil
	}
	it := &Item{Source: source, Target: target, Dir: i.Mode.IsDir(), Info: i}
	if o, ok := w.seen[path.Dir(target)][path.Base(target)]; ok {
		switch {
		case o.Mode&fs.ModeSymlink != 0:
			w.skip(source, "the target "+target+" is a symbolic link")
			return nil
		case o.Mode.IsDir() != it.Dir:
			w.skip(source, "the target "+target+" exists, but is not of the same kind")
			return nil
		case !it.Dir && !o.Mode.IsRegular():
			w.skip(source, "the target "+target+" is a special file")
			return nil
		}
		it.Old = &o
	}
	if !it.Dir {
		w.p.Items = append(w.p.Items, it)
		return nil
	}
	l, err := w.src.List(ctx, source)
	if err != nil {
		if ctx.Err() != nil || !w.p.far.Alive() {
			return err
		}
		w.skip(source, "cannot be read: "+plain(err))
		return nil
	}
	w.p.Items = append(w.p.Items, it)
	if it.Old != nil {
		if err := w.look(ctx, target, path.Join(w.p.Base, target)); err != nil {
			return err
		}
	}
	slices.SortFunc(l, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
	for _, c := range l {
		if err := w.add(ctx, path.Join(source, c.Name), target+"/"+c.Name, c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// settle decides about every file and checks rights and space.
func (p *Plan) settle(ctx context.Context, src, dst Side, earlier map[string]Finished) error {
	var paths []string
	for _, i := range p.Items {
		if !i.Dir {
			paths = append(paths, i.Source)
		}
	}
	denied := map[string]bool{}
	for _, d := range src.Denied(ctx, paths, false) {
		denied[d] = true
	}
	var need int64
	me := dst.UID()
	p.Items = slices.DeleteFunc(p.Items, func(i *Item) bool {
		if denied[i.Source] {
			p.Skipped = append(p.Skipped, Note{i.Source, "you may not read it"})
		}
		return denied[i.Source]
	})
	for _, i := range p.Items {
		if i.Dir {
			continue
		}
		if e, ok := earlier[i.Target]; ok && e.Size == i.Size && e.Time == i.Time.Unix() && i.Old != nil && i.Old.Size == i.Size {
			i.State, i.Sum, i.Verified = Done, e.Sum, e.Verified
			p.Earlier++
			continue
		}
		if i.Old != nil {
			if p.Options.Exist == Skip {
				i.State = Existing
				p.Existing++
				continue
			}
			if me >= 0 && i.Old.UID >= 0 && i.Old.UID != me {
				p.Foreign = append(p.Foreign, Note{p.target(i), fmt.Sprintf("belongs to user number %d and will belong to you", i.Old.UID)})
			}
		}
		p.Files++
		if i.Size > 1<<62-p.Bytes {
			return errors.New("the files are too large")
		}
		p.Bytes += i.Size
		need += i.Size
	}
	if p.Files == 0 && !slices.ContainsFunc(p.Items, func(i *Item) bool { return i.Dir && i.Old == nil }) {
		return nil // the caller shows why
	}
	room := p.Base
	for p.NewBase && room != "/" {
		if _, err := dst.Stat(ctx, room); err == nil {
			break
		}
		room = path.Dir(room)
	}
	if p.Free, p.FreeKnown = dst.Free(ctx, room); p.FreeKnown && uint64(need) > p.Free {
		// Parts of an interrupted run already take their space.
		for _, i := range p.Items {
			if !i.Dir && i.State == "" {
				if st, err := dst.Lstat(ctx, path.Join(path.Dir(p.target(i)), partName(p.salt(), i))); err == nil {
					need -= min(st.Size, i.Size)
				}
			}
		}
		if uint64(max(need, 0)) > p.Free {
			return fmt.Errorf("not enough space in %s: %d MiB are needed, %d MiB are free", p.Base, need>>20+1, p.Free>>20)
		}
	}
	return nil
}

// Replacing lists the files that will be replaced.
func (p *Plan) Replacing() []*Item {
	var l []*Item
	for _, i := range p.Items {
		if !i.Dir && i.State == "" && i.Old != nil {
			l = append(l, i)
		}
	}
	return l
}

// Empty reports whether running the plan would change nothing.
func (p *Plan) Empty() bool {
	return !slices.ContainsFunc(p.Items, func(i *Item) bool { return i.State == "" && !(i.Dir && i.Old != nil) })
}

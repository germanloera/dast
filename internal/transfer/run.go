package transfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"path"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/remote"
)

// Dial makes a new connection to the server of a plan after the first one was
// lost. It has to check the identity of the server again.
type Dial func(ctx context.Context) (Far, error)

// waits are the pauses before each new attempt to connect.
var waits = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second}

// grace is how long a cancelled transfer may take to end by itself.
const grace = 5 * time.Second

// Run is one or several plans being carried out together.
type Run struct {
	Plans    []*Plan
	Dials    []Dial // for each plan; nil means no new attempts
	Parallel int    // files at the same time, for all servers together
	// Finished is called after each file, never at the same time.
	Finished func(*Plan, *Item)

	mu    sync.Mutex
	tally []Progress
	lines []*line
}

// Progress is the state of one plan.
type Progress struct {
	Files, Failed int
	Bytes         int64 // present at the target, with what was there before
	Sent          int64 // really copied, for the speed
	Now           []string
	State         string
}

// line is the connection of a plan. Several files use it at the same time.
type line struct {
	mu   sync.Mutex
	far  Far
	gen  int
	dead error
	dial Dial
	tell func(string)
	// idle counts new connections since something was last copied.
	idle int
}

func (l *line) get() (Far, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.far, l.gen, l.dead
}

func (l *line) moved() {
	l.mu.Lock()
	l.idle = 0
	l.mu.Unlock()
}

// renew replaces connection number gen. Whoever comes first does it, and the
// others wait for the result.
func (l *line) renew(ctx context.Context, gen int, cause error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dead != nil || l.gen != gen {
		return l.dead
	}
	l.far.Close()
	for l.dial != nil && l.idle < len(waits) {
		wait := waits[l.idle]
		l.idle++
		l.tell(fmt.Sprintf("connection lost, attempt %d of %d", l.idle, len(waits)))
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
		far, err := l.dial(ctx)
		if err == nil {
			l.far = far
			l.gen++
			l.tell("")
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cause = err
		var other *ssh.AlgorithmNegotiationError
		if errors.Is(err, remote.ErrIdentity) || errors.Is(err, remote.ErrRefused) || errors.As(err, &other) {
			break // trying again would not help, or even be a risk
		}
	}
	l.dead = fmt.Errorf("the connection was lost: %s", plain(cause))
	l.tell("connection lost")
	return l.dead
}

func (r *Run) count(n int, f func(*Progress)) {
	r.mu.Lock()
	f(&r.tally[n])
	r.mu.Unlock()
}

// Progress returns the state of every plan.
func (r *Run) Progress() []Progress {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.tally)
	for i := range out {
		out[i].Now = slices.Clone(out[i].Now)
	}
	return out
}

// Prepare must be called before Do and Progress.
func (r *Run) Prepare() { r.tally = make([]Progress, len(r.Plans)) }

// Do copies everything. Results are in the items. The connections of the
// plans are closed at the end.
func (r *Run) Do(ctx context.Context) {
	slots := make(chan struct{}, max(1, r.Parallel))
	var wg sync.WaitGroup
	r.lines = make([]*line, len(r.Plans))
	for n, p := range r.Plans {
		l := &line{far: p.far, tell: func(s string) { r.count(n, func(t *Progress) { t.State = s }) }}
		if n < len(r.Dials) {
			l.dial = r.Dials[n]
		}
		r.lines[n] = l
		wg.Go(func() { r.plan(ctx, n, p, l, slots) })
	}
	wg.Wait()
	if ctx.Err() == nil {
		r.Close()
	}
}

// Close ends all connections. It is only needed after a cancelled run, whose
// connections stay open for Discard.
func (r *Run) Close() {
	for n, l := range r.lines {
		if f, _, _ := l.get(); f != nil {
			f.Close()
		}
		r.Plans[n].near.Close()
	}
}

func (r *Run) finish(n int, i *Item, err error) {
	p := r.Plans[n]
	r.mu.Lock()
	defer r.mu.Unlock()
	t := &r.tally[n]
	if i.State == "" {
		switch {
		case err == nil:
			i.State = Done
		case errors.Is(err, errStopped):
			i.State, i.Error = Stopped, plain(err)
		default:
			i.State, i.Error = Failed, plain(err)
		}
	}
	if !i.Dir {
		t.Files++
		if i.State != Done {
			t.Failed++
		}
	}
	if r.Finished != nil {
		r.Finished(p, i)
	}
}

// errStopped marks files that can be continued.
var errStopped = errors.New("stopped")

func (r *Run) plan(ctx context.Context, n int, p *Plan, l *line, slots chan struct{}) {
	var err error
	if p.Upload {
		err = r.retry(ctx, n, l, func(f Far, _ int) error { return mkdirAll(ctx, f, p.Base) })
	} else {
		err = p.near.Open(ctx)
	}
	broken := map[string]error{}
	if err != nil {
		broken["."] = fmt.Errorf("%s: %w", p.Base, err)
	}
	// All directories first. A new one is open for its owner until the end.
	for _, i := range p.Items {
		if !i.Dir {
			continue
		}
		e := broken[path.Dir(i.Target)]
		if e == nil && i.Old == nil {
			e = r.retry(ctx, n, l, func(f Far, try int) error {
				_, dst := p.with(f)
				err := dst.Mkdir(ctx, p.target(i), 0o700|modeOf(i.Mode, true, p.Options.Mode))
				if st, e := dst.Lstat(ctx, p.target(i)); err != nil && e == nil {
					if st.Mode.IsDir() && try > 0 {
						return nil // made before the connection was lost
					}
					return ErrExists
				}
				return err
			})
		}
		if e != nil {
			broken[i.Target] = e
			r.finish(n, i, e)
		}
	}
	var wg sync.WaitGroup
	for _, i := range p.Items {
		if i.Dir || i.State != "" {
			continue
		}
		if e := broken[path.Dir(i.Target)]; e != nil {
			r.finish(n, i, e)
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			r.finish(n, i, fmt.Errorf("%w: cancelled", errStopped))
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			r.count(n, func(t *Progress) { t.Now = append(t.Now, i.Source) })
			err := r.file(ctx, n, p, i, l)
			r.count(n, func(t *Progress) {
				if k := slices.Index(t.Now, i.Source); k >= 0 {
					t.Now = slices.Delete(t.Now, k, k+1)
				}
			})
			r.finish(n, i, err)
		})
	}
	wg.Wait()
	// From the inside out, because a directory may close itself or change its
	// date when something is created in it.
	for _, i := range slices.Backward(p.Items) {
		if !i.Dir || i.State != "" {
			continue
		}
		var err error
		if i.Old == nil && ctx.Err() == nil && (p.Options.Times || p.Options.Mode) {
			err = r.retry(ctx, n, l, func(f Far, _ int) error {
				_, dst := p.with(f)
				if m := modeOf(i.Mode, true, p.Options.Mode); p.Options.Mode && m&0o700 != 0o700 {
					if err := dst.Chmod(ctx, p.target(i), m); err != nil {
						return err
					}
				}
				if p.Options.Times {
					return dst.Chtimes(ctx, p.target(i), i.Time)
				}
				return nil
			})
		}
		r.finish(n, i, err)
	}
}

// with returns the two sides for a connection.
func (p *Plan) with(f Far) (src, dst Side) {
	if p.Upload {
		return p.near, f
	}
	return f, p.near
}

// retry does one step, and does it again after a lost connection.
func (r *Run) retry(ctx context.Context, n int, l *line, step func(f Far, try int) error) error {
	for try := 0; ; try++ {
		f, gen, err := l.get()
		if err != nil {
			return fmt.Errorf("%w: %s", errStopped, err)
		}
		// Closing is the only way to wake a step that waits for a dead line.
		end := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			select {
			case <-end:
			case <-time.After(grace):
				f.Close()
			}
		})
		err = step(f, try)
		close(end)
		stop()
		switch {
		case err == nil:
			return nil
		case ctx.Err() != nil:
			return fmt.Errorf("%w: cancelled", errStopped)
		case local(err) || f.Alive():
			return err
		}
		if e := l.renew(ctx, gen, err); e != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("%w: cancelled", errStopped)
			}
			return fmt.Errorf("%w: %s", errStopped, e)
		}
	}
}

// here marks errors that have nothing to do with the connection.
type here struct{ error }

func (h here) Unwrap() error { return h.error }

func local(err error) bool { var h here; return errors.As(err, &h) || errors.Is(err, ErrExists) }

// guarded passes content on, counts it, and stops when the transfer is
// cancelled or more arrives than expected.
type guarded struct {
	ctx  context.Context
	w    io.Writer
	r    io.Reader
	h    hash.Hash
	left int64
	tell func(int)
}

func (g *guarded) took(p []byte) {
	g.left -= int64(len(p))
	if g.h != nil {
		g.h.Write(p)
	}
	if g.tell != nil {
		g.tell(len(p))
	}
}

func (g *guarded) Write(p []byte) (int, error) {
	if err := g.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > g.left {
		return 0, here{errors.New("the file on the server grows while it is copied")}
	}
	n, err := g.w.Write(p)
	g.took(p[:n])
	if err != nil {
		err = here{err}
	}
	return n, err
}

func (g *guarded) Read(p []byte) (int, error) {
	if err := g.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := g.r.Read(p)
	g.took(p[:n])
	if err != nil && err != io.EOF {
		err = here{err}
	}
	return n, err
}

var errChanged = here{errors.New("the source was changed since the transfer was planned. Start it again")}
var errDiffers = here{errors.New("the copy differs from the source (SHA-256); it was deleted")}

// file copies one file.
func (r *Run) file(ctx context.Context, n int, p *Plan, i *Item, l *line) error {
	fresh := false // do not continue a part again
	var counted int64
	// What was counted stays on the screen until the next attempt begins.
	again := func() {
		r.count(n, func(t *Progress) { t.Bytes -= counted })
		counted = 0
	}
	for {
		var resumed bool
		err := r.retry(ctx, n, l, func(f Far, try int) error {
			again()
			if i.part == "" {
				i.part = path.Join(path.Dir(p.target(i)), partName(p.salt(), i))
				if !f.Resumes() {
					i.part = randomPart(i.part)
				}
			}
			if try > 0 && p.Upload && r.arrived(ctx, p, i, f) {
				r.count(n, func(t *Progress) { t.Bytes += i.Size })
				return nil
			}
			tell := func(sent int64, old int64) {
				counted += sent + old
				r.count(n, func(t *Progress) { t.Bytes += sent + old; t.Sent += sent })
				if sent > 0 {
					l.moved()
				}
			}
			var err error
			resumed, err = p.copy(ctx, i, f, fresh, tell)
			return err
		})
		if errors.Is(err, errDiffers) && resumed && !fresh {
			fresh = true // the old part was bad, so start from the beginning
			continue
		}
		if err != nil {
			again()
		}
		return err
	}
}

// arrived finds out whether a file got its name just before the connection
// was lost.
func (r *Run) arrived(ctx context.Context, p *Plan, i *Item, f Far) bool {
	if i.Sum == "" {
		return false
	}
	if _, err := f.Lstat(ctx, i.part); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	st, err := f.Lstat(ctx, p.target(i))
	if err != nil || !st.Mode.IsRegular() || st.Size != i.Size {
		return false
	}
	sum, err := f.Hash(ctx, p.target(i))
	if err != nil || sum != i.Sum {
		return false
	}
	i.Verified = true
	return true
}

// copy brings the content to a part file, checks it and gives it its name.
func (p *Plan) copy(ctx context.Context, i *Item, f Far, fresh bool, tell func(sent, old int64)) (resumed bool, err error) {
	_, dst := p.with(f)
	i.Sum = ""
	var off int64
	st, err := dst.Lstat(ctx, i.part)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return false, err
	case !i.mine && !dst.Owned(ctx, i.part):
		// Something else has this name. Leave it alone.
		i.part = randomPart(i.part)
	default:
		if f.Resumes() && !fresh && st.Size <= i.Size && st.Size > stepBack {
			off = st.Size - stepBack
			err = dst.Chmod(ctx, i.part, partMode)
		} else {
			err = dst.Remove(ctx, i.part)
		}
		if err != nil {
			return false, err
		}
	}
	i.mine = true
	resumed = off > 0
	defer func() {
		// What cannot be continued is in the way.
		if err == nil || ctx.Err() != nil && f.Resumes() {
			return
		}
		if ctx.Err() != nil || local(err) || f.Alive() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
			defer cancel()
			_ = dst.Remove(ctx, i.part)
		}
	}()
	h := sha256.New()
	if off > 0 {
		tell(0, off)
	}
	if p.Upload {
		err = p.send(ctx, i, f, off, h, tell)
	} else {
		err = p.fetch(ctx, i, f, off, h, tell)
	}
	if err != nil {
		return resumed, err
	}
	i.Sum = hex.EncodeToString(h.Sum(nil))
	if p.Options.Verify {
		look := i.Source
		if p.Upload {
			look = i.part
		}
		sum, err := f.Hash(ctx, look)
		if err != nil {
			return resumed, err
		}
		if sum != i.Sum {
			i.Sum = ""
			return resumed, errDiffers
		}
		i.Verified = true
	}
	return resumed, p.name(ctx, i, dst)
}

func randomPart(p string) string { return path.Join(path.Dir(p), ".dast-"+rand.Text()+".part") }

// send uploads the content from off on.
func (p *Plan) send(ctx context.Context, i *Item, f Far, off int64, h hash.Hash, tell func(int64, int64)) error {
	src, st, err := p.near.source(i.Source)
	if err != nil {
		return here{err}
	}
	defer src.Close()
	if !st.same(i.Info) {
		return errChanged
	}
	if _, err := io.Copy(io.Discard, &guarded{ctx: ctx, r: io.LimitReader(src, off), h: h, left: off}); err != nil {
		return err
	}
	g := &guarded{ctx: ctx, r: io.LimitReader(src, i.Size-off), h: h, left: i.Size - off, tell: func(n int) { tell(int64(n), 0) }}
	if err := f.Write(ctx, i.part, off, i.Size, g); err != nil {
		return err
	}
	if st, err := src.Stat(); err != nil {
		return here{err}
	} else if g.left != 0 || !infoOf(st).same(i.Info) {
		return errChanged
	}
	there, err := f.Lstat(ctx, i.part)
	if err == nil && there.Size != i.Size {
		err = here{fmt.Errorf("only %d of %d bytes arrived", there.Size, i.Size)}
	}
	return err
}

// fetch downloads the content from off on.
func (p *Plan) fetch(ctx context.Context, i *Item, f Far, off int64, h hash.Hash, tell func(int64, int64)) error {
	same := func() error {
		st, err := f.Lstat(ctx, i.Source)
		if err != nil {
			return err
		}
		if !st.Mode.IsRegular() || !st.same(i.Info) {
			return errChanged
		}
		return nil
	}
	if err := same(); err != nil {
		return err
	}
	dst, err := p.near.part(i.part, off > 0)
	if err != nil {
		return here{err}
	}
	defer dst.Close()
	if off > 0 {
		if err := dst.Truncate(off); err != nil {
			return here{err}
		}
		if _, err := io.Copy(io.Discard, &guarded{ctx: ctx, r: dst, h: h, left: off}); err != nil {
			return err
		}
	}
	g := &guarded{ctx: ctx, w: dst, h: h, left: i.Size - off, tell: func(n int) { tell(int64(n), 0) }}
	if i.Size > off {
		if err := f.Read(ctx, i.Source, off, g); err != nil {
			return err
		}
	}
	if err := same(); err != nil {
		return err
	}
	if g.left != 0 {
		return here{fmt.Errorf("only %d of %d bytes arrived", i.Size-g.left, i.Size)}
	}
	if err := errors.Join(dst.Sync(), dst.Close()); err != nil {
		return here{err}
	}
	return nil
}

// name finishes a complete file.
func (p *Plan) name(ctx context.Context, i *Item, dst Side) error {
	mode := modeOf(i.Mode, false, p.Options.Mode)
	old := ""
	if i.Old != nil {
		if !p.Options.Mode {
			mode = i.Old.Mode.Perm()
		}
		if p.Options.Exist == Keep {
			old = p.target(i) + "." + time.Now().Format("20060102-150405") + ".dast-old"
		}
	} else if !p.Upload && !p.Options.Mode {
		mode &^= umask
	}
	if p.Options.Times {
		if err := dst.Chtimes(ctx, i.part, i.Time); err != nil {
			return err
		}
	}
	if err := dst.Chmod(ctx, i.part, mode); err != nil {
		return err
	}
	return dst.Place(ctx, i.part, p.target(i), i.Old != nil, old)
}

// Parts counts files that can be continued.
func (r *Run) Parts() int {
	n := 0
	for _, p := range r.Plans {
		for _, i := range p.Items {
			if i.State == Stopped && i.part != "" {
				n++
			}
		}
	}
	return n
}

// Discard deletes the parts that a cancelled run left behind. It returns the
// paths that could not be deleted.
func (r *Run) Discard(ctx context.Context) []string {
	var left []string
	for n, p := range r.Plans {
		f, _, dead := r.lines[n].get()
		if p.Upload && (dead != nil || !f.Alive()) && n < len(r.Dials) && r.Dials[n] != nil {
			if x, err := r.Dials[n](ctx); err == nil {
				r.lines[n].mu.Lock()
				r.lines[n].far, f = x, x
				r.lines[n].mu.Unlock()
			}
		}
		_, dst := p.with(f)
		for _, i := range p.Items {
			if i.State != Stopped || i.part == "" {
				continue
			}
			if err := dst.Remove(ctx, i.part); err != nil {
				if _, e := dst.Lstat(ctx, i.part); !errors.Is(e, fs.ErrNotExist) {
					left = append(left, i.part)
				}
			}
		}
	}
	return left
}

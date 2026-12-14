package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// ref is the complete name of an image.
type ref struct{ Host, Path, Tag, Digest string }

var (
	pathRE   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	hostRE   = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

const hub = "docker.io"

// parseRef completes a name the way Docker does, so that everybody sees where
// an image comes from.
func parseRef(s string) (r ref, err error) {
	bad := fmt.Errorf("%q is not the name of an image, such as registry.example.com/shop/web:2.1", s)
	name, digest, pinned := strings.Cut(s, "@")
	if pinned {
		if r.Digest = digest; !digestRE.MatchString(digest) {
			return r, errors.New("a digest is sha256: and 64 hexadecimal digits")
		}
	}
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		if r.Tag = name[i+1:]; !tagRE.MatchString(r.Tag) {
			return r, bad
		}
		name = name[:i]
	}
	if r.Tag == "" && !pinned {
		r.Tag = "latest"
	}
	r.Host, r.Path = hub, name
	if first, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost" || strings.ToLower(first) != first) {
		r.Host, r.Path = first, rest
	}
	if r.Host == "index.docker.io" {
		r.Host = hub
	}
	if r.Host == hub && !strings.Contains(r.Path, "/") {
		r.Path = "library/" + r.Path
	}
	if len(s) > 400 || !hostRE.MatchString(r.Host) || !pathRE.MatchString(r.Path) {
		return r, bad
	}
	return r, nil
}

func (r ref) repo() string { return r.Host + "/" + r.Path }

// String is the complete name with the registry.
func (r ref) String() string {
	s := r.repo()
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// FullName completes the name of an image with its registry and tag.
func FullName(s string) (string, error) {
	r, err := parseRef(s)
	return r.String(), err
}

// ValidImage checks the name of an image.
func ValidImage(s string) error { _, err := parseRef(s); return err }

// ImageParams names an image.
type ImageParams struct {
	Name string `json:"name"`
}

// imageDetails is what an image asks for. Values of variables stay out.
type imageDetails struct {
	ID      string   `json:"id"`
	Digests []string `json:"digests,omitempty"`
	Created string   `json:"created,omitempty"`
	User    string   `json:"user,omitempty"`
	Ports   []string `json:"ports,omitempty"`
	Volumes []string `json:"volumes,omitempty"`
	Env     []string `json:"env,omitempty"`
	Command string   `json:"command,omitempty"`
	Health  bool     `json:"health,omitempty"`
	Size    int64    `json:"size"`
}

// ImageDetails is the answer of docker.image.
type ImageDetails = imageDetails

// image reads a stored image.
func (e *engine) image(ctx context.Context, name string) (d imageDetails, err error) {
	if !digestRE.MatchString(name) {
		if _, err := parseRef(name); err != nil {
			return d, err
		}
	}
	var r struct {
		Id, Created string
		RepoDigests []string
		Size        int64
		Config      struct {
			User                  string
			ExposedPorts, Volumes map[string]struct{}
			Env, Cmd, Entrypoint  []string
			Healthcheck           *struct{ Test []string }
		}
	}
	if err := e.get(ctx, "/images/"+name+"/json", nil, &r); notFound(err) {
		return d, fmt.Errorf("the image %s is not on this computer. Download it first", name)
	} else if err != nil {
		return d, err
	}
	d = imageDetails{ID: r.Id, Digests: r.RepoDigests, Created: date(r.Created), User: r.Config.User, Size: r.Size,
		Ports: slices.Sorted(maps.Keys(r.Config.ExposedPorts)), Volumes: slices.Sorted(maps.Keys(r.Config.Volumes)),
		Command: strings.Join(append(r.Config.Entrypoint, r.Config.Cmd...), " "), Health: r.Config.Healthcheck != nil && len(r.Config.Healthcheck.Test) > 0}
	for _, kv := range r.Config.Env {
		n, _, _ := strings.Cut(kv, "=")
		d.Env = append(d.Env, n)
	}
	return d, nil
}

func imageNeeds(ctx context.Context, env *operation.Env, name string) (d imageDetails, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return d, err
	}
	return e.image(ctx, name)
}

// --- download

type pull struct {
	p      ImageParams
	ref    ref
	old    string   // ID that the name stands for
	before []string // IDs of all images
	new    imageDetails
}

func (*pull) ID() string             { return PullID }
func (*pull) Level() operation.Level { return operation.Reversible }

// Result implements operation.Resulter.
func (p *pull) Result() any { return p.new }

// idle is how long a download may stand still.
var idle = 3 * time.Minute

func (p *pull) look(ctx context.Context, env *operation.Env) (e *engine, imgs []Image, err error) {
	if e, err = connect(ctx, env); err != nil {
		return
	}
	imgs, err = e.images(ctx)
	return
}

func (p *pull) Validate(_ context.Context, _ *operation.Env) (err error) {
	p.ref, err = parseRef(p.p.Name)
	return err
}

func (p *pull) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	name := p.ref.String()
	out := operation.Plan{Summary: "Download the image " + name, Undo: "the name stands for the old image again, and a new image is removed"}
	e, imgs, err := p.look(ctx, env)
	if err != nil {
		return out, err
	}
	i, err := e.info(ctx)
	if err != nil {
		return out, err
	}
	p.old, p.before = "", nil
	for _, x := range imgs {
		p.before = append(p.before, x.ID)
	}
	from := "the registry " + p.ref.Host
	if p.ref.Host == hub {
		from += " (Docker Hub)"
	}
	out.Changes = []operation.Change{{Subject: "image " + name, Action: "download", Detail: "from " + from}}
	if d, err := e.image(ctx, name); err == nil {
		p.old = d.ID
		if p.ref.Digest != "" {
			out.Nothing = true
		}
		out.Warnings = append(out.Warnings, "if the registry has a newer one, the old image "+short(p.old)+" loses this name but stays. Containers keep the old one until they are created again")
	}
	if p.ref.Digest == "" {
		if p.ref.Tag == "latest" {
			out.Warnings = append(out.Warnings, "latest is whatever was published last. A version such as :2.1 makes clear what you get")
		}
	}
	local := strings.HasPrefix(p.ref.Host, "127.") || strings.HasPrefix(p.ref.Host, "localhost")
	if slices.Contains(i.Insecure, p.ref.Host) && !local {
		out.Warnings = append(out.Warnings, "the settings of Docker allow this registry without encryption. Somebody on the way could exchange the image")
	}
	out.Warnings = append(out.Warnings, "DAST cannot tell whether an image is harmless. Use only images of publishers you trust")
	out.State = operation.Fingerprint(p.old)
	return out, nil
}

// progress shows a download without one line for every step.
type progress struct {
	w           io.Writer
	have, total map[string]int64
	last        time.Time
	shown       string
}

func (p *progress) note(id string, have, total int64, final bool) {
	if p.w == nil {
		return
	}
	if total > 0 {
		p.have[id], p.total[id] = have, total
	}
	if !final && time.Since(p.last) < time.Second {
		return
	}
	var h, t int64
	for _, n := range p.have {
		h += n
	}
	for _, n := range p.total {
		t += n
	}
	if s := fmt.Sprintf("%s of %s", ui.Bytes(uint64(max(0, h))), ui.Bytes(uint64(max(0, t)))); t > 0 && s != p.shown {
		p.shown, p.last = s, time.Now()
		fmt.Fprintln(p.w, s)
	}
}

func (e *engine) pull(ctx context.Context, r ref, w io.Writer) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	still := fmt.Errorf("nothing arrived for %s", idle)
	watch := time.AfterFunc(idle, func() { cancel(still) })
	defer watch.Stop()
	failed := func(err error) error {
		if c := context.Cause(ctx); c != nil {
			return c
		}
		return err
	}
	tag := r.Tag
	if r.Digest != "" {
		tag = r.Digest
	}
	a, err := e.open(ctx, "POST", "/images/create", url.Values{"fromImage": {r.repo()}, "tag": {tag}}, nil)
	if err != nil {
		return failed(err)
	}
	defer a.Body.Close()
	p := progress{w: w, have: map[string]int64{}, total: map[string]int64{}}
	d := json.NewDecoder(bufio.NewReader(a.Body))
	for {
		var m struct {
			Id, Status, Error string
			ProgressDetail    struct{ Current, Total int64 }
		}
		if err := d.Decode(&m); errors.Is(err, io.EOF) {
			p.note("", 0, 0, true)
			return nil
		} else if err != nil {
			return failed(err)
		}
		watch.Reset(idle)
		if m.Error != "" {
			return errors.New("the download failed: " + cut(Plain(m.Error), 500))
		}
		if m.Status == "Downloading" {
			p.note(m.Id, m.ProgressDetail.Current, m.ProgressDetail.Total, false)
		}
	}
}

func (p *pull) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if env.Progress != nil {
		fmt.Fprintln(env.Progress, "Downloading", p.ref)
	}
	return e.pull(ctx, p.ref, env.Progress)
}

func (p *pull) Verify(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if p.new, err = e.image(ctx, p.ref.String()); err != nil {
		return err
	}
	if p.ref.Digest != "" && !slices.ContainsFunc(p.new.Digests, func(s string) bool { return strings.HasSuffix(s, "@"+p.ref.Digest) }) {
		return errors.New("the image has another digest than the one that was asked for")
	}
	return nil
}

func (p *pull) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	now, err := e.image(ctx, p.ref.String())
	if err != nil || now.ID == p.old {
		return nil // the name never moved
	}
	if p.old == "" {
		return e.unname(ctx, p.ref.String())
	}
	if err := e.name(ctx, p.old, p.ref); err != nil {
		return err
	}
	if !slices.Contains(p.before, now.ID) {
		return e.unname(ctx, now.ID)
	}
	return nil
}

// VerifyUndo implements operation.UndoVerifier.
func (p *pull) VerifyUndo(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	if d, _ := e.image(ctx, p.ref.String()); d.ID != p.old {
		return errors.New("the name stands for another image than before")
	}
	return nil
}

// name gives an image a name, unname takes a name or the whole image away.
func (e *engine) name(ctx context.Context, id string, r ref) error {
	return e.call(ctx, "POST", "/images/"+id+"/tag", url.Values{"repo": {r.repo()}, "tag": {r.Tag}}, nil, nil)
}

func (e *engine) unname(ctx context.Context, name string) error {
	// Without noprune Docker also deletes nameless images below it, which
	// nobody was told about.
	return e.call(ctx, "DELETE", "/images/"+name, url.Values{"noprune": {"1"}}, nil, nil)
}

// --- removal

// ImagesParams lists names of images, or IDs of images without a name.
type ImagesParams struct {
	Refs []string `json:"refs"`
}

type dropped struct {
	ref  string
	id   string
	gone bool // it is the last name
}

type dropImages struct {
	p     ImagesParams
	level operation.Level
	list  []dropped
	size  map[string]int64
}

func (*dropImages) ID() string               { return ImagesID }
func (d *dropImages) Level() operation.Level { return d.level }

func (d *dropImages) Validate(ctx context.Context, env *operation.Env) error {
	if len(d.p.Refs) == 0 || len(d.p.Refs) > 500 {
		return errors.New("choose at least one image")
	}
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	imgs, err := e.images(ctx)
	if err != nil {
		return err
	}
	var cs []struct {
		Names   []string
		ImageID string
	}
	if err := e.get(ctx, "/containers/json", url.Values{"all": {"1"}}, &cs); err != nil {
		return err
	}
	d.list, d.size = nil, map[string]int64{}
	left := map[string]int{}
	for _, r := range d.p.Refs {
		i := slices.IndexFunc(imgs, func(x Image) bool { return x.ID == r && len(x.Names) == 0 || slices.Contains(x.Names, r) })
		if i < 0 {
			return fmt.Errorf("there is no image %s, or it has names that must be removed one by one", short(r))
		}
		if slices.ContainsFunc(d.list, func(x dropped) bool { return x.ref == r }) {
			return fmt.Errorf("%s is there twice", r)
		}
		x := imgs[i]
		var users []string
		for _, c := range cs {
			if c.ImageID == x.ID && len(c.Names) > 0 {
				users = append(users, strings.TrimPrefix(c.Names[0], "/"))
			}
		}
		if len(users) > 0 {
			return fmt.Errorf("these containers use the image %s: %s. Remove them first", x.Title(), strings.Join(users, ", "))
		}
		if _, ok := left[x.ID]; !ok {
			left[x.ID] = max(1, len(x.Names))
		}
		left[x.ID]--
		d.size[x.ID] = x.Size
		d.list = append(d.list, dropped{r, x.ID, left[x.ID] == 0})
	}
	return nil
}

func (d *dropImages) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Remove images"}
	state, gone := []string{}, 0
	for _, x := range d.list {
		c := operation.Change{Subject: "name " + x.ref, Action: "remove", Detail: "the image " + short(x.id) + " stays with its other names"}
		if x.gone {
			gone++
			c = operation.Change{Subject: "image " + x.ref, Action: "delete", Detail: ui.Bytes(uint64(max(0, d.size[x.id])))}
			if x.ref == x.id {
				c.Subject = "image without a name " + short(x.id)
			}
		}
		p.Changes = append(p.Changes, c)
		state = append(state, x.ref, x.id)
	}
	p.State = operation.Fingerprint(state...)
	if gone == 0 {
		d.level, p.Undo = operation.Reversible, "the names return"
		return p, nil
	}
	d.level = operation.Destructive
	p.NoUndo = "an image has to be downloaded again, and one that was built here has to be built again"
	if p.Phrase = d.list[0].ref; len(d.list) > 1 {
		p.Phrase = fmt.Sprintf("DELETE %d IMAGES", len(d.list))
	} else if d.list[0].ref == d.list[0].id {
		p.Phrase = short(d.list[0].id)
	}
	return p, nil
}

func (d *dropImages) Apply(ctx context.Context, env *operation.Env) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	var errs []error
	for _, x := range d.list {
		// The name must still stand for the image that was shown.
		if now, err := e.image(ctx, x.ref); err != nil {
			errs = append(errs, err)
			continue
		} else if now.ID != x.id {
			errs = append(errs, fmt.Errorf("%s stands for another image now", x.ref))
			continue
		}
		if err := e.unname(ctx, x.ref); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", x.ref, err))
		}
	}
	return errors.Join(errs...)
}

// left lists what is still there.
func (d *dropImages) left(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	e, err := connect(ctx, env)
	if err != nil {
		return nil, nil, err
	}
	imgs, err := e.images(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, x := range d.list {
		if slices.ContainsFunc(imgs, func(i Image) bool { return x.gone && i.ID == x.id || slices.Contains(i.Names, x.ref) }) {
			missing = append(missing, x.ref+" is still there")
		} else {
			done = append(done, x.ref+" is removed")
		}
	}
	return
}

func (d *dropImages) Verify(ctx context.Context, env *operation.Env) error {
	_, missing, err := d.left(ctx, env)
	if err == nil && len(missing) > 0 {
		err = errors.New(strings.Join(missing, "; "))
	}
	return err
}

// Rollback is only used if no image was deleted.
func (d *dropImages) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	e, err := connect(ctx, env)
	if err != nil {
		return err
	}
	var errs []error
	for _, x := range d.list {
		if now, err := e.image(ctx, x.ref); err == nil && now.ID == x.id {
			continue
		}
		r, err := parseRef(x.ref)
		if err == nil {
			err = e.name(ctx, x.id, r)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (d *dropImages) VerifyUndo(ctx context.Context, env *operation.Env) error {
	done, _, err := d.left(ctx, env)
	if err == nil && len(done) > 0 {
		err = errors.New("not all names are back")
	}
	return err
}

// Report implements operation.Reporter.
func (d *dropImages) Report(ctx context.Context, env *operation.Env) (done, missing []string, err error) {
	return d.left(ctx, env)
}

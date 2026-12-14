package virt

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/ui"
)

// DownloadParams fetches an image into a pool. DAST knows no addresses itself:
// both the address and the checksum come from the person.
type DownloadParams struct {
	URL  string `json:"url"`
	Sum  string `json:"sum"` // SHA-256 or SHA-512
	Pool string `json:"pool"`
	Name string `json:"name"`
}

var sumRE = regexp.MustCompile(`^([0-9a-f]{64}|[0-9a-f]{128})$`)

// ValidSum checks a SHA-256 or SHA-512 checksum.
func ValidSum(s string) error {
	if !sumRE.MatchString(strings.ToLower(strings.TrimSpace(s))) {
		return errors.New("enter the SHA-256 (64 digits) or SHA-512 (128 digits) from the page of the image")
	}
	return nil
}

// ValidURL checks the address of an image.
func ValidURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(s) > 2000 {
		return errors.New("enter an address that begins with https://")
	}
	if u.User != nil {
		return errors.New("an address with a password is not accepted")
	}
	return nil
}

// web is replaced by tests.
var web = &http.Client{
	Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: time.Minute, TLSHandshakeTimeout: 30 * time.Second},
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return errors.New("the server leads to an address without encryption")
		}
		if len(via) > 10 {
			return errors.New("the server leads from one address to the next")
		}
		return nil
	},
}

func download(ctx context.Context, env *operation.Env, t *task, p DownloadParams) error {
	if err := errors.Join(ValidURL(p.URL), ValidSum(p.Sum)); err != nil {
		return err
	}
	p.Sum = strings.ToLower(strings.TrimSpace(p.Sum))
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	x, err := c.poolNamed(ctx, p.Pool)
	if err != nil {
		return err
	}
	if x.Type == LVMPool {
		return errors.New("a download needs a pool that is a directory")
	}
	if err := c.taken(ctx, x, p.Name); err != nil {
		return err
	}
	if err := env.FS.CheckTrusted(x.Path); err != nil {
		return err
	}
	to := path.Join(x.Path, p.Name)
	t.plan.Summary = "Download " + p.Name
	t.change(to, "create", "from %s", p.URL)
	t.change("checksum", "compare", "%s", p.Sum)
	t.plan.Artifacts = []string{to}
	t.plan.Undo = "the file is deleted again"
	t.state(x.UUID)
	id := ""
	t.step("download the file", func(ctx context.Context) (err error) {
		id, err = fetch(ctx, env, p, to, x.Available)
		return err
	}, func(context.Context) error {
		return unmake(env.FS, to, id)
	})
	t.verify = func(ctx context.Context) error {
		if err := c.do(ctx, "pool-refresh", "--pool", x.UUID); err != nil {
			return err
		}
		_, i, err := c.source(ctx, to)
		if err == nil && i.Backing != "" {
			err = fmt.Errorf("the image needs another file (%s), which DAST does not accept", clean(i.Backing))
		}
		return err
	}
	t.same = func(context.Context) error {
		if now, err := identity(env.FS, to); err == nil && now == id {
			return errors.New("the file is still there")
		}
		return nil
	}
	return nil
}

// fetch downloads to a hidden file, which gets its name only if the checksum
// is right. It returns the inode.
func fetch(ctx context.Context, env *operation.Env, p DownloadParams, to string, free int64) (id string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Hour)
	defer cancel()
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return "", err
	}
	r, err := web.Do(q)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the server answers: %s", clean(r.Status))
	}
	const reserve = 64 << 20
	if r.ContentLength > free-reserve {
		return "", fmt.Errorf("the file has %s, but only %s are free", ui.Bytes(uint64(r.ContentLength)), ui.Bytes(uint64(max(0, free))))
	}
	part := path.Join(path.Dir(to), ".dast-"+fsx.RandomID(8)+".part")
	h, err := os.OpenFile(env.FS.Host(part), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", err
	}
	defer os.Remove(env.FS.Host(part)) // gone already if all went well
	defer h.Close()
	s := sha256.New()
	if len(p.Sum) == 128 {
		s = sha512.New()
	}
	w := &counting{ctx: ctx, w: h, sum: s, all: r.ContentLength, out: env.Progress, now: env.Now}
	n, err := io.Copy(w, io.LimitReader(r.Body, max(0, free-reserve)+1))
	switch {
	case err != nil:
		return "", err
	case n > free-reserve:
		return "", errors.New("the file is larger than the free space")
	}
	if got := hex.EncodeToString(s.Sum(nil)); got != p.Sum {
		return "", fmt.Errorf("the checksum is wrong: the file has %s. It may be damaged or forged, and was deleted", got)
	}
	if err := errors.Join(h.Sync(), h.Close()); err != nil {
		return "", err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, env.FS.Host(part), unix.AT_FDCWD, env.FS.Host(to), unix.RENAME_NOREPLACE); err != nil {
		return "", fmt.Errorf("%s: %w", to, err)
	}
	return identity(env.FS, to)
}

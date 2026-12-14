// Package docker shows and manages containers through the interface of the
// Docker Engine, and Compose projects through the program docker compose.
package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

const (
	socketPath = "/run/docker.sock"
	root       = "/var/lib/docker"
	configPath = "/etc/docker/daemon.json"
)

// Versions of the interface that DAST knows. Debian 13 has 1.45; Ubuntu 26.04
// has 1.52 and no longer accepts less than 1.44.
const oldestAPI, newestAPI = 41, 45

var (
	errAbsent  = errors.New("Docker is not installed")
	errStopped = errors.New("Docker is not running. Start it first")
	errPodman  = errors.New("this computer uses Podman, which only imitates Docker. DAST does not manage Podman")
)

// engine is a connection to the daemon.
type engine struct {
	http    *http.Client
	api     string
	version string
	major   int
}

// apiError is a refusal of the daemon.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return "Docker says: " + e.Message }

func notFound(err error) bool {
	var a *apiError
	return errors.As(err, &a) && a.Status == http.StatusNotFound
}

// units are the parts of the service. The socket starts the service as soon as
// somebody connects, so both belong together.
func units(ctx context.Context, run *operation.Env) (svc, sock services.Service, err error) {
	names := []string{"docker"}
	if run.FS.Exists("/run/systemd/system") {
		names = append(names, "docker.socket")
	}
	l, err := services.New(run.Run, run.FS).Get(ctx, names...)
	if err != nil {
		return svc, sock, err
	}
	if len(l) > 1 {
		sock = l[1]
	}
	return l[0], sock, nil
}

// podman tells whether the socket belongs to Podman.
func podman(f fsx.FS) bool {
	to, _ := f.Readlink(socketPath)
	return strings.Contains(to, "podman")
}

// connect opens the connection. It never starts Docker in passing.
func connect(ctx context.Context, env *operation.Env) (*engine, error) {
	if podman(env.FS) {
		return nil, errPodman
	}
	svc, _, err := units(ctx, env)
	if err != nil {
		return nil, err
	}
	switch {
	case !svc.Known():
		return nil, errAbsent
	case !svc.Running():
		return nil, errStopped
	}
	return dial(ctx, env.FS)
}

// dial talks to the socket without looking at the service.
func dial(ctx context.Context, f fsx.FS) (*engine, error) {
	host := f.Host(socketPath)
	e := &engine{http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", host)
		},
		DisableCompression: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: 10 * time.Second,
	}}}
	var v struct {
		Version, ApiVersion, MinAPIVersion string
		Components                         []struct{ Name string }
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := e.call(ctx, "GET", "/version", nil, nil, &v); err != nil {
		return nil, fmt.Errorf("Docker does not answer: %w", err)
	}
	for _, c := range v.Components {
		if strings.Contains(c.Name, "Podman") {
			return nil, errPodman
		}
	}
	top, err1 := minor(v.ApiVersion)
	low, err2 := minor(v.MinAPIVersion)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("Docker names its version %q to %q, which DAST does not understand", v.MinAPIVersion, v.ApiVersion)
	}
	if top < oldestAPI || low > newestAPI {
		return nil, fmt.Errorf("Docker %s is too old or too new for DAST", v.Version)
	}
	e.api, e.version = "/v1."+strconv.Itoa(min(top, newestAPI)), v.Version
	e.major, _ = strconv.Atoi(strings.SplitN(v.Version, ".", 2)[0])
	return e, nil
}

func minor(s string) (int, error) {
	a, b, _ := strings.Cut(s, ".")
	if a != "1" {
		return 0, errors.New("unknown version")
	}
	return strconv.Atoi(b)
}

// maxAnswer limits what is read into memory.
const maxAnswer = 64 << 20

// open sends a request and returns the body of a good answer.
func (e *engine) open(ctx context.Context, method, path string, q url.Values, in any) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	u := url.URL{Scheme: "http", Host: "docker", Path: e.api + path, RawQuery: q.Encode()}
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	a, err := e.http.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which nobody typed
		}
		return nil, err
	}
	if a.StatusCode < 400 {
		return a, nil
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(a.Body, 64<<10))
	var m struct{ Message string }
	if json.Unmarshal(b, &m) != nil || m.Message == "" {
		m.Message = strings.TrimSpace(string(b)) + " (" + a.Status + ")"
	}
	return nil, &apiError{a.StatusCode, strings.TrimSpace(m.Message)}
}

// call sends a request and decodes the answer into out, which may be nil.
func (e *engine) call(ctx context.Context, method, path string, q url.Values, in, out any) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Minute)
		defer cancel()
	}
	a, err := e.open(ctx, method, path, q, in)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer+1))
	switch {
	case err != nil:
		return err
	case len(b) > maxAnswer:
		return errors.New("the answer of Docker is too long")
	case out == nil:
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("the answer of Docker cannot be read: %w", err)
	}
	return nil
}

func (e *engine) get(ctx context.Context, path string, q url.Values, out any) error {
	return e.call(ctx, "GET", path, q, nil, out)
}

// wait gives a daemon that was just started the time to answer.
func wait(ctx context.Context, env *operation.Env) (e *engine, err error) {
	for end := env.Now().Add(patience); ; time.Sleep(pause) {
		if e, err = connect(ctx, env); err == nil || errors.Is(err, errPodman) || env.Now().After(end) {
			return e, err
		}
	}
}

// Times that tests shorten.
var (
	patience = 60 * time.Second
	pause    = 500 * time.Millisecond
	settle   = 3 * time.Second
)

package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

func init() { patience, pause, settle = 300*time.Millisecond, 5*time.Millisecond, 10*time.Millisecond }

const (
	idA     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	imgA    = "sha256:" + idA
	imgB    = "sha256:" + idB
	private = "hunter2-Value"
)

// daemonFake is an Engine with just enough memory for the tests.
type daemonFake struct {
	mu         sync.Mutex
	containers map[string]map[string]any // by ID, as they were created
	status     map[string]string
	images     map[string]string // name to ID
	volumes    map[string]map[string]string
	networks   []map[string]any
	calls      []string
	debug      bool
	failStart  string
	logs       []byte
	hold       chan struct{} // keeps a followed log open
	pull       string
}

func (f *daemonFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	if i := strings.Index(p[1:], "/"); strings.HasPrefix(p, "/v1.") {
		p = p[i+1:]
	}
	if r.Method != "GET" {
		f.calls = append(f.calls, r.Method+" "+p)
	}
	send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	fail := func(code int, s string) { w.WriteHeader(code); send(map[string]string{"message": s}) }
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case p == "/version":
		send(map[string]any{"Version": "29.1.3", "ApiVersion": "1.52", "MinAPIVersion": "1.44"})
	case p == "/info":
		send(map[string]any{"Driver": "overlay2", "DockerRootDir": root, "LoggingDriver": "json-file", "MemTotal": 8 << 30, "NCPU": 4, "Debug": f.debug})
	case p == "/volumes" && r.Method == "GET":
		l := []map[string]any{}
		for n, labels := range f.volumes {
			l = append(l, map[string]any{"Name": n, "Driver": "local", "Labels": labels, "CreatedAt": "2026-01-01"})
		}
		send(map[string]any{"Volumes": l})
	case parts[0] == "volumes" && r.Method == "DELETE":
		delete(f.volumes, parts[1])
	case p == "/networks":
		send(f.networks)
	case p == "/images/json":
		l := map[string]map[string]any{}
		for n, id := range f.images {
			if l[id] == nil {
				l[id] = map[string]any{"Id": id, "RepoTags": []string{}}
			}
			if !strings.HasPrefix(n, "sha256:") {
				l[id]["RepoTags"] = append(l[id]["RepoTags"].([]string), n)
			}
		}
		out := []any{}
		for _, v := range l {
			out = append(out, v)
		}
		send(out)
	case p == "/images/create":
		if f.pull == "" {
			fail(404, "manifest unknown")
			return
		}
		f.images[r.URL.Query().Get("fromImage")+":"+r.URL.Query().Get("tag")] = imgB
		fmt.Fprint(w, f.pull)
	case parts[0] == "images" && r.Method == "GET":
		id := f.images[strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json")]
		if id == "" {
			fail(404, "no such image")
			return
		}
		send(map[string]any{"Id": id, "Config": map[string]any{"Volumes": map[string]any{"/data": map[string]any{}}, "Env": []string{"PATH=/bin"}}})
	case parts[0] == "images" && strings.HasSuffix(p, "/tag"):
		f.images[r.URL.Query().Get("repo")+":"+r.URL.Query().Get("tag")] = strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/tag")
	case parts[0] == "images" && r.Method == "DELETE":
		delete(f.images, strings.TrimPrefix(p, "/images/"))
	case p == "/containers/json":
		l := []map[string]any{}
		for id, c := range f.containers {
			labels, _ := c["Labels"].(map[string]any)
			if q := r.URL.Query().Get("filters"); q != "" && !strings.Contains(q, fmt.Sprintf("%s=%s", labelRun, labels[labelRun])) {
				continue
			}
			l = append(l, map[string]any{"Id": id, "Names": []string{"/" + fmt.Sprint(c["Name"])}, "ImageID": c["ImageID"]})
		}
		send(l)
	case p == "/containers/create":
		var c map[string]any
		_ = json.NewDecoder(r.Body).Decode(&c)
		c["Name"], c["ImageID"] = r.URL.Query().Get("name"), f.images[fmt.Sprint(c["Image"])]
		f.containers[idB], f.status[idB] = c, "created"
		run := c["Labels"].(map[string]any)[labelRun].(string)
		for _, m := range c["HostConfig"].(map[string]any)["Mounts"].([]any) {
			if m := m.(map[string]any); m["Type"] == "volume" && f.volumes[m["Source"].(string)] == nil {
				f.volumes[m["Source"].(string)] = map[string]string{labelRun: run}
			}
		}
		send(map[string]string{"Id": idB})
	case parts[0] == "containers" && f.containers[parts[1]] == nil:
		fail(404, "no such container")
	case parts[0] == "containers" && r.Method == "DELETE":
		delete(f.containers, parts[1])
	case parts[0] == "containers" && len(parts) == 3:
		id, c := parts[1], f.containers[parts[1]]
		switch parts[2] {
		case "json":
			b, _ := json.Marshal(c["HostConfig"])
			var h map[string]any
			_ = json.Unmarshal(b, &h)
			send(map[string]any{"Id": id, "Name": "/" + fmt.Sprint(c["Name"]), "Image": c["ImageID"], "State": map[string]any{"Status": f.status[id], "ExitCode": 3},
				"HostConfig": h, "Config": map[string]any{"Image": c["Image"], "Env": c["Env"], "Labels": c["Labels"], "User": c["User"]}, "Mounts": c["Mounts"], "NetworkSettings": c["NetworkSettings"]})
		case "changes":
			fmt.Fprint(w, "null")
		case "start":
			if f.failStart != "" {
				fail(400, f.failStart)
				return
			}
			f.status[id] = "running"
		case "stop":
			f.status[id] = "exited"
		case "pause":
			f.status[id] = "paused"
		case "unpause":
			f.status[id] = "running"
		case "logs":
			_, _ = w.Write(f.logs)
			if r.URL.Query().Get("follow") == "1" {
				w.(http.Flusher).Flush()
				f.mu.Unlock()
				select {
				case <-r.Context().Done():
				case <-f.hold:
				}
				f.mu.Lock()
			}
		}
	default:
		fail(404, "page not found: "+p)
	}
}

// host is a Runner for a computer with systemd and Docker.
type host struct {
	active  string
	compose string // answer of docker compose config
	steps   string
	ran     []string
}

func (h *host) Look(n string) (string, error) { return "/usr/bin/" + n, nil }
func (h *host) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	key := c.Name + " " + strings.Join(c.Args, " ")
	h.ran = append(h.ran, key)
	switch {
	case strings.HasPrefix(key, "systemctl --no-pager show"):
		out := ""
		for _, n := range []string{"docker.service", "docker.socket"} {
			out += "Id=" + n + "\nNames=" + n + "\nLoadState=loaded\nActiveState=" + h.active + "\nSubState=running\nUnitFileState=enabled\n\n"
		}
		return execx.Result{Stdout: out}, nil
	case strings.HasPrefix(key, "dpkg --print"):
		return execx.Result{Stdout: "amd64\n"}, nil
	case strings.HasPrefix(key, "dpkg-query"):
		return execx.Result{Stdout: "docker.io\tamd64\t29.1.3\tii \tno\tno\toptional\t1\tcontainers\n"}, nil
	case strings.HasPrefix(key, "ip -j -4 route"):
		return execx.Result{Stdout: `[{"dst":"default","dev":"eth0"},{"dst":"10.0.2.0/24","dev":"eth0"},{"dst":"172.17.0.0/16","dev":"docker0"}]`}, nil
	case strings.HasPrefix(key, "ip "):
		return execx.Result{Stdout: "[]"}, nil
	case strings.Contains(key, "config --format json"):
		return execx.Result{Stdout: h.compose}, nil
	case strings.Contains(key, "--dry-run"):
		return execx.Result{Stderr: h.steps}, nil
	}
	return execx.Result{}, nil
}

func setup(t *testing.T) (*operation.Env, *daemonFake, *host) {
	t.Helper()
	dir, err := os.MkdirTemp("", "d") // short, because sockets need that
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := fsx.New(dir)
	for _, d := range []string{"/run/systemd/system", "/etc/docker", "/etc/ssh", "/srv/web", "/var/lib/docker", "/proc/self"} {
		if err := f.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, f, "/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n")
	write(t, f, "/etc/group", "docker:x:120:alice\n")
	d := &daemonFake{containers: map[string]map[string]any{}, status: map[string]string{}, images: map[string]string{"r.example/web:1": imgA}, volumes: map[string]map[string]string{},
		networks: []map[string]any{{"Name": "bridge", "Id": "n1", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.17.0.0/16"}}}}}, hold: make(chan struct{})}
	l, err := net.Listen("unix", f.Host(socketPath))
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: d}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	h := &host{active: "active"}
	return &operation.Env{FS: f, Run: h, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}, d, h
}

func write(t *testing.T, f fsx.FS, p, s string) {
	t.Helper()
	_ = f.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(f.Host(p), []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func build(t *testing.T, id string, params any) operation.Operation {
	t.Helper()
	b, _ := json.Marshal(params)
	op, err := Registry().New(id, b)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

// run plans and executes with the right confirmation.
func run(t *testing.T, env *operation.Env, id string, params any) (operation.Plan, operation.Outcome) {
	t.Helper()
	p, err := operation.Prepare(context.Background(), env, build(t, id, params))
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return p, operation.Execute(context.Background(), env, build(t, id, params), operation.Confirmation{Digest: p.Digest(), Typed: p.Phrase})
}

func refuse(t *testing.T, env *operation.Env, id string, params any, why string) {
	t.Helper()
	if _, err := operation.Prepare(context.Background(), env, build(t, id, params)); err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("%s %+v: %v, want %q", id, params, err, why)
	}
}

func (f *daemonFake) add(id, name, status string) {
	f.containers[id] = map[string]any{"Name": name, "Image": "r.example/web:1", "ImageID": imgA, "Env": []string{"TOKEN=" + private}, "HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": "no"}}}
	f.status[id] = status
}

func TestViewHidesValues(t *testing.T) {
	env, d, h := setup(t)
	d.add(idA, "web", "running")
	v, err := look(context.Background(), env, false)
	if err != nil || len(v.Containers) != 1 || len(v.Images) != 1 || v.Images[0].UsedBy[0] != "web" || !slices.Equal(v.Members, []string{"alice"}) || v.Origin != "the distribution" {
		t.Fatalf("%+v %v", v, err)
	}
	if strings.Contains(encode(v), private) || !slices.Contains(v.Containers[0].Env, "TOKEN") {
		t.Error("the view shows a value, or not the name")
	}
	d.mu.Lock()
	n := len(d.calls)
	d.mu.Unlock()
	h.active = "inactive"
	if v, err = look(context.Background(), env, false); err != nil || v.Engine != nil {
		t.Errorf("a stopped Docker was asked: %+v %v", v, err)
	}
	if n != 0 {
		t.Error("the view changed something")
	}
}

func TestPodmanIsNotManaged(t *testing.T) {
	env, _, _ := setup(t)
	os.Remove(env.FS.Host(socketPath))
	if err := os.Symlink("/run/podman/podman.sock", env.FS.Host(socketPath)); err != nil {
		t.Fatal(err)
	}
	if v, err := look(context.Background(), env, false); err != nil || !v.Podman {
		t.Errorf("%+v %v", v, err)
	}
	refuse(t, env, ActionID, ActionParams{ID: idA, Action: Stop}, "Podman")
}

func TestCreate(t *testing.T) {
	env, d, _ := setup(t)
	p := CreateParams{Image: "r.example/web:1", Name: "shop", Start: true, Env: []Variable{{"TOKEN", private}}, Places: []Place{{Volume: "files", Target: "/f"}, {Source: "/srv/web", Target: "/w"}}}
	plan, o := run(t, env, CreateID, p)
	if o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	if s := encode(plan); strings.Contains(s, private) || !strings.Contains(s, "TOKEN") || !strings.Contains(s, "for /data") || !strings.Contains(s, "run as root") {
		t.Errorf("%s", s)
	}
	if h := d.containers[idB]["HostConfig"].(map[string]any); h["LogConfig"] == nil || h["Privileged"] != nil {
		t.Errorf("%+v", h)
	}

	// A failure removes the container and the new volume, not the old ones.
	d.containers, d.volumes, d.failStart = map[string]map[string]any{}, map[string]map[string]string{"old": {}}, "cannot run with TOKEN="+private
	p.Places = append(p.Places, Place{Volume: "old", Target: "/o"})
	_, o = run(t, env, CreateID, p)
	if o.Status != operation.RolledBack || strings.Contains(encode(o), private) {
		t.Fatalf("%+v", o)
	}
	if len(d.containers) != 0 || len(d.volumes) != 1 || d.volumes["old"] == nil {
		t.Errorf("%v %v", d.containers, d.volumes)
	}
	d.debug = true
	refuse(t, env, CreateID, p, "debug mode")
}

func TestGuardedPlaces(t *testing.T) {
	env, _, _ := setup(t)
	f := env.FS
	for link, to := range map[string]string{"/srv/link": f.Host("/etc"), "/srv/up": "..", "/srv/gone": "/nowhere"} {
		if err := os.Symlink(to, f.Host(link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"/home/alice/.ssh", "/home/alice/web"} {
		_ = f.MkdirAll(d, 0o755)
	}
	for p, why := range map[string]string{"/etc": "/etc", "/etc/ssh": "/etc", "/srv/../etc/ssh": "/etc", "/srv/link": "/etc", "/srv/link/ssh": "/etc", "/srv/up": "leads to /", "/": "leads to", "/var/lib": "leads to",
		"/var/lib/docker": "/var/lib/docker", "/home/alice": "/home", "/home/alice/.ssh": ".ssh", "/srv/gone": "nowhere", "/srv/none": "does not exist", "web": "full path"} {
		refuse(t, env, CreateID, CreateParams{Image: "r.example/web:1", Name: "bad", Places: []Place{{Source: p, Target: "/x"}}}, why)
	}
	if _, err := operation.Prepare(context.Background(), env, build(t, CreateID, CreateParams{Image: "r.example/web:1", Name: "good", Places: []Place{{Source: "/home/alice/web", Target: "/x"}}})); err != nil {
		t.Error(err)
	}
}

func TestRefusedParameters(t *testing.T) {
	env, d, _ := setup(t)
	d.add(idA, "web", "running")
	base := CreateParams{Image: "r.example/web:1", Name: "new"}
	for why, change := range map[string]func(*CreateParams){
		"2 to 63":        func(p *CreateParams) { p.Name = "a b" },
		"already":        func(p *CreateParams) { p.Name = "web" },
		"Download":       func(p *CreateParams) { p.Image = "r.example/none" },
		"there twice":    func(p *CreateParams) { p.Ports = []Port{{"tcp", 80, "", 80}, {"tcp", 81, "127.0.0.1", 80}} },
		"1 to 65535":     func(p *CreateParams) { p.Ports = []Port{{"tcp", 80, "", 0}} },
		"not an address": func(p *CreateParams) { p.Ports = []Port{{"tcp", 80, "x", 80}} },
		"without a net":  func(p *CreateParams) { p.Network, p.Ports = "none", []Port{{"tcp", 80, "", 80}} },
		"no network":     func(p *CreateParams) { p.Network = "host" },
		"less memory":    func(p *CreateParams) { p.Memory = 1 << 50 },
		"4 processors":   func(p *CreateParams) { p.CPUs = 5e9 },
		"policy":         func(p *CreateParams) { p.Restart = "often" },
		"container itse": func(p *CreateParams) { p.Places = []Place{{Volume: "files", Target: "/proc"}} },
		"a variable has": func(p *CreateParams) { p.Env = []Variable{{"A=B", "x"}} },
	} {
		p := base
		change(&p)
		refuse(t, env, CreateID, p, why)
	}
	refuse(t, env, ActionID, ActionParams{ID: "web", Action: Stop}, "not complete")
	refuse(t, env, ActionID, ActionParams{ID: idA, Action: Remove}, "Stop it first")
	refuse(t, env, ActionID, ActionParams{ID: idA, Action: "exec"}, "unknown action")
	refuse(t, env, LogsID, LogParams{IDs: []string{"../x"}}, "not complete")
}

func TestContainerActions(t *testing.T) {
	env, d, _ := setup(t)
	d.add(idA, "web", "running")
	for _, x := range []struct{ action, status string }{{Pause, "paused"}, {Resume, "running"}, {Stop, "exited"}, {Start, "running"}, {Stop, "exited"}} {
		if _, o := run(t, env, ActionID, ActionParams{ID: idA, Action: x.action}); o.Status != operation.Done || d.status[idA] != x.status {
			t.Fatalf("%s: %+v %s", x.action, o, d.status[idA])
		}
	}
	op := build(t, ActionID, ActionParams{ID: idA, Action: Remove})
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil || p.Phrase != "web" || op.Level() != operation.Destructive {
		t.Fatalf("%+v %v", p, err)
	}
	// Something changed after the plan.
	d.containers[idA]["Name"] = "other"
	if o := operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest(), Typed: p.Phrase}); o.Status != operation.Refused || len(d.containers) != 1 {
		t.Fatalf("%+v", o)
	}
	if _, o := run(t, env, ActionID, ActionParams{ID: idA, Action: Remove}); o.Status != operation.Done || len(d.containers) != 0 {
		t.Fatalf("%+v", o)
	}
}

func TestPullAndUndo(t *testing.T) {
	env, d, _ := setup(t)
	d.pull = `{"status":"Downloading","id":"a","progressDetail":{"current":1,"total":2}}` + "\n"
	if _, o := run(t, env, PullID, ImageParams{"r.example/new:1"}); o.Status != operation.Done || d.images["r.example/new:1"] != imgB {
		t.Fatalf("%+v %v", o, d.images)
	}
	// The name moves first, then the download reports a failure.
	delete(d.images, "r.example/new:1")
	d.pull = `{"error":"broken \u001b[31mpipe"}`
	_, o := run(t, env, PullID, ImageParams{"r.example/web:1"})
	if o.Status != operation.RolledBack || d.images["r.example/web:1"] != imgA || strings.Contains(o.Error, "\x1b") {
		t.Fatalf("%+v %v", o, d.images)
	}
	if !slices.Contains(d.calls, "DELETE /images/"+imgB) {
		t.Error("the new image stays")
	}
	d.pull = ""
	if _, o := run(t, env, PullID, ImageParams{"r.example/none:1"}); o.Status != operation.RolledBack {
		t.Fatalf("%+v", o)
	}
}

func TestImageNames(t *testing.T) {
	for in, want := range map[string]string{
		"debian": "docker.io/library/debian:latest", "debian:trixie": "docker.io/library/debian:trixie", "a/b": "docker.io/a/b:latest",
		"r.example/b": "r.example/b:latest", "localhost/b:1": "localhost/b:1", "r:5000/b:1": "r:5000/b:1", "127.0.0.1:5000/x/y": "127.0.0.1:5000/x/y:latest",
		"docker.io/debian": "docker.io/library/debian:latest", "a/b@" + imgA: "docker.io/a/b@" + imgA,
	} {
		if got, err := FullName(in); err != nil || got != want {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
	for _, in := range []string{"", "A", "a b", "-x", "a/../b", "a:b:c", "a@sha256:12", "r.example/", "a//b", "http://a/b", "a?x=1"} {
		if got, err := FullName(in); err == nil {
			t.Errorf("%q became %s", in, got)
		}
	}
}

func TestRemoveImages(t *testing.T) {
	env, d, _ := setup(t)
	d.images["r.example/web:also"] = imgA
	p, o := run(t, env, ImagesID, ImagesParams{[]string{"r.example/web:also"}})
	if o.Status != operation.Done || p.Phrase != "" || len(d.images) != 1 {
		t.Fatalf("%+v %+v", p, o)
	}
	d.add(idA, "web", "exited")
	refuse(t, env, ImagesID, ImagesParams{[]string{"r.example/web:1"}}, "web")
	d.containers = map[string]map[string]any{}
	d.images[imgB] = imgB
	if p, o = run(t, env, ImagesID, ImagesParams{[]string{"r.example/web:1", imgB}}); o.Status != operation.Done || p.Phrase != "DELETE 2 IMAGES" || len(d.images) != 0 {
		t.Fatalf("%+v %+v %v", p, o, d.images)
	}
}

func TestSettingsKeepWhatOthersWrote(t *testing.T) {
	env, _, _ := setup(t)
	in := `{"zeta": {"b":1,"a":2}, "log-opts": {"max-size":"10m","labels":"x"}, "number": 12345678901234567890, "live-restore": true}`
	write(t, env.FS, configPath, in)
	s, err := readSettings(env.FS)
	if err != nil || s.LogSize != 10 || !s.LiveRestore || !slices.Equal(s.Others, []string{"zeta", "number"}) {
		t.Fatalf("%+v %v", s, err)
	}
	n, changes := s.with(Settings{LogSize: 5, LogFiles: 2, DNS: []string{"9.9.9.9"}})
	out := string(n.encode())
	if len(changes) != 3 || !strings.Contains(out, "12345678901234567890") || strings.Index(out, "zeta") > strings.Index(out, "log-opts") || strings.Contains(out, "live-restore") || !strings.Contains(out, `"labels": "x"`) {
		t.Errorf("%s %+v", out, changes)
	}
	if strings.Index(out, `"b"`) > strings.Index(out, `"a"`) {
		t.Error("the order of others changed")
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `[]`, `{"a":1`, `{"a":1} x`, `{"dns":"x"}`, `{"live-restore":"yes"}`} {
		write(t, env.FS, configPath, bad)
		if _, err := readSettings(env.FS); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestRanges(t *testing.T) {
	env, _, _ := setup(t)
	write(t, env.FS, "/etc/libvirt/qemu/networks/lab.xml", `<network><name>lab</name><ip address='172.18.5.1' netmask='255.255.255.0'/></network>`)
	used, err := ranges(context.Background(), env, nil)
	if err != nil {
		t.Fatal(err)
	}
	if u, hit := conflict(netip.MustParsePrefix("172.18.0.0/16"), used); !hit || u.What != "the libvirt network lab" || u.Live {
		t.Errorf("%+v", used)
	}
	if u, hit := conflict(netip.MustParsePrefix("10.0.0.0/8"), used); !hit || !u.Live {
		t.Errorf("%+v", used)
	}
	if _, hit := conflict(netip.MustParsePrefix("172.17.0.0/16"), used); hit {
		t.Error("the rest of an old docker0 counts")
	}
	taken, free := hidden(used)
	if len(taken) != 1 || len(free) != len(defaultPools())-1 {
		t.Errorf("%v %v", taken, free)
	}
	if p, err := freeSubnet(used, []Pool{{"172.18.0.0/15", 16}}); err != nil || p.String() != "172.19.0.0/16" {
		t.Errorf("%v %v", p, err)
	}
	write(t, env.FS, "/etc/libvirt/qemu/networks/bad.xml", "<network><ip address='x'/></network>")
	if _, err := ranges(context.Background(), env, nil); err == nil {
		t.Error("an unreadable network counts as free")
	}
	for _, s := range []string{"10.0.0.1/24", "8.8.8.0/24", "10.0.0.0/8", "10.0.0.0/30", "fd00::/64", "x"} {
		if ValidSubnet(s) == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func frame(which byte, s string) []byte {
	b := []byte{which, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[4:], uint32(len(s)))
	return append(b, s...)
}

func TestLogs(t *testing.T) {
	env, d, _ := setup(t)
	d.add(idA, "web", "running")
	const at = "2026-01-02T03:04:0"
	d.logs = slices.Concat(frame(1, at+"1Z hel"), frame(2, at+"2Z \x1b[31mbad\x1b[0m \x1b]0;t\x07news\n"), frame(1, "lo\n"+at+"3Z third\n"))
	_, o := run(t, env, LogsID, LogParams{IDs: []string{idA}})
	var l Log
	if err := json.Unmarshal(o.Data, &l); err != nil || len(l.Lines) != 3 || l.Lines[0].Text != "hello" || l.Lines[1].Text != "bad news" || !l.Lines[1].Error {
		t.Fatalf("%+v %v", l, err)
	}

	// Following ends with its context, and not before.
	var out syncBuffer
	env.Progress = &out
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan operation.Outcome)
	go func() {
		done <- operation.Execute(ctx, env, build(t, FollowID, LogParams{IDs: []string{idA}}), operation.Confirmation{})
	}()
	for end := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "third"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nothing arrives")
		}
	}
	select {
	case o := <-done:
		t.Fatalf("ended by itself: %+v", o)
	default:
	}
	cancel()
	if o := <-done; o.Status != operation.Done || strings.Contains(out.String(), "\x1b") {
		t.Errorf("%+v %q", o, out.String())
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

const stackJSON = `{"name":"site","services":{
 "good":{"image":"r.example/web:1","environment":{"TOKEN":"` + private + `","BARE":null},"ports":[{"target":80,"published":"8080","protocol":"tcp","host_ip":"127.0.0.1"}],"volumes":[{"type":"volume","source":"keep","target":"/k"}]},
 "bad":{"image":"r.example/other:1","privileged":true,"pid":"host","network_mode":"host","cap_add":["CAP_SYS_ADMIN","CHOWN"],"security_opt":["apparmor=unconfined"],"devices":["/dev/kvm:/dev/kvm"],
  "volumes":[{"type":"bind","source":"/etc","target":"/e","read_only":true},{"type":"volume","source":"trick","target":"/t"}],"secrets":[{"source":"s","target":"s"}],"magic":{"x":1},"read_only":true}},
 "networks":{"default":{"name":"site_default","ipam":{}}},"secrets":{"s":{"name":"s","file":"/etc/ssh/key"}},
 "volumes":{"keep":{"name":"site_keep"},"trick":{"name":"site_trick","driver_opts":{"type":"none","o":"bind","device":"/boot"}}}}`

func TestStack(t *testing.T) {
	env, _, h := setup(t)
	write(t, env.FS, "/srv/web/compose.yaml", "x")
	_ = env.FS.MkdirAll("/boot", 0o755)
	h.compose = stackJSON
	s, err := checkFiles(context.Background(), env, []string{"/srv/web/compose.yaml"})
	if err != nil || s.Project != "site" || len(s.Services) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	if strings.Contains(encode(s), private) {
		t.Error("the check shows a value")
	}
	bad, good := s.Services[0], s.Services[1]
	if len(good.Points) != 0 || !good.Has || !slices.Equal(good.Env, []string{"BARE", "TOKEN"}) || !strings.Contains(good.Ports[0], "only this computer") {
		t.Errorf("%+v", good)
	}
	all := encode(bad.Points)
	for _, w := range []string{"privileged", "programs of this computer", "network of this computer", "SYS_ADMIN", "apparmor", "/dev/kvm", "can read /etc of", "can change /boot", "can read /etc/ssh/key", "setting magic"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in %s", w, all)
		}
	}
	if strings.Contains(all, "CHOWN") || strings.Contains(all, "read_only") || !slices.Equal(s.Missing(), []string{"r.example/other:1"}) {
		t.Errorf("%s %v", all, s.Missing())
	}
	refuse(t, env, ComposeID, ComposeParams{Action: Up, Project: "site", Files: []string{"/srv/web/compose.yaml"}}, "Download them first")
	h.compose = `{"name":"site","services":{"a":{"provider":{"type":"x"}}}}`
	if _, err := checkFiles(context.Background(), env, []string{"/srv/web/compose.yaml"}); err == nil || !strings.Contains(err.Error(), "as root") {
		t.Errorf("%v", err)
	}
	os.Chmod(env.FS.Host("/srv/web/compose.yaml"), 0o666)
	if _, err := checkFiles(context.Background(), env, []string{"/srv/web/compose.yaml"}); err == nil || !strings.Contains(err.Error(), "every user") {
		t.Errorf("%v", err)
	}
}

func TestComposePlan(t *testing.T) {
	env, d, h := setup(t)
	write(t, env.FS, "/srv/web/compose.yaml", "x")
	h.compose = `{"name":"site","services":{"front":{"image":"r.example/web:1","environment":{"T":"` + private + `"}}}}`
	h.steps = " DRY-RUN MODE -  Network site_default  Creating\n DRY-RUN MODE -  Container site-front-1  Creating\n DRY-RUN MODE -  Container site-front-1  Created\n"
	up := ComposeParams{Action: Up, Project: "site", Files: []string{"/srv/web/compose.yaml"}}
	op := build(t, ComposeID, up)
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil || p.Phrase != "" || p.Undo == "" || len(p.Changes) != 2 || strings.Contains(encode(p), private) {
		t.Fatalf("%+v %v", p, err)
	}
	// An update replaces a container of the project.
	d.add(idA, "site-front-1", "running")
	d.containers[idA]["Labels"] = map[string]any{labelProject: "site", labelService: "front"}
	h.steps = " DRY-RUN MODE -  Container site-front-1  Recreate\n DRY-RUN MODE -  Container aaaaaaaaaaaa_site-front-1  Starting\n"
	if p, err = operation.Prepare(context.Background(), env, op); err != nil || p.Phrase != "site" || p.NoUndo == "" || len(p.Changes) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	h.steps = ` Volume "site_x" exists but doesn't match configuration in compose file. Recreate (data will be lost)?`
	if _, err = operation.Prepare(context.Background(), env, op); err == nil || !strings.Contains(err.Error(), "delete its data") {
		t.Errorf("%v", err)
	}
	if p, err = operation.Prepare(context.Background(), env, build(t, ComposeID, ComposeParams{Action: Down, Project: "site"})); err != nil || p.Phrase != "site" {
		t.Errorf("%+v %v", p, err)
	}
	refuse(t, env, ComposeID, ComposeParams{Action: Down, Project: "none"}, "no project")
	refuse(t, env, ComposeID, ComposeParams{Action: Down, Project: "--help"}, "usable name")
}

// Compose prepares services at the same time, so its lines change places.
func TestComposePlanIgnoresOrder(t *testing.T) {
	env, _, h := setup(t)
	write(t, env.FS, "/srv/web/compose.yaml", "x")
	h.compose = `{"name":"site","services":{"a":{"image":"r.example/web:1"},"b":{"image":"r.example/web:1"}}}`
	lines := []string{" Network site_default  Creating", " Volume site_x  Creating", " Container site-a-1  Creating", " Container site-b-1  Creating", " Container site-a-1  Created", " Container site-b-1  Created"}
	up := build(t, ComposeID, ComposeParams{Action: Up, Project: "site", Files: []string{"/srv/web/compose.yaml"}})
	want := ""
	for _, order := range [][]int{{0, 1, 2, 3, 4, 5}, {1, 0, 3, 2, 5, 4}, {1, 0, 3, 5, 2, 4}} {
		h.steps = ""
		for _, i := range order {
			h.steps += lines[i] + "\n"
		}
		p, err := operation.Prepare(context.Background(), env, up)
		if err != nil || len(p.Changes) != 4 {
			t.Fatalf("%+v %v", p, err)
		}
		if want == "" {
			want = p.Digest()
		}
		if p.Digest() != want {
			t.Errorf("another order makes another plan: %+v", p.Changes)
		}
	}
}

func TestHushHidesSecrets(t *testing.T) {
	var b bytes.Buffer
	h := &hush{w: &b, secrets: []string{private, "a", `q"x`}}
	fmt.Fprintf(h, "start %s", private[:4])
	fmt.Fprintf(h, "%s \x1b[1mend\x1b[0m q\\\"x\n", private[4:])
	if b.String() != "start *** end ***\n" {
		t.Errorf("%q", b.String())
	}
}

func TestAudit(t *testing.T) {
	now := time.Now()
	good := Container{Name: "good", ID: idA, Status: "running", User: "1000", ReadOnly: true, Memory: 1, CPUs: 1, LogDriver: "json-file", LogOptions: map[string]string{"max-size": "10m"},
		Ports: []Port{{"tcp", 80, "127.0.0.1", 80}}, Env: []string{"PATH", "PASSWORD_FILE"}}
	img := Image{ID: imgA, Names: []string{"x:1"}, Digests: []string{"x@" + imgA}, Created: now.Unix(), UsedBy: []string{"good"}}
	v := View{SocketMode: "0660 docker", Engine: &Engine{Version: "29.1"}, Containers: []Container{good}, Images: []Image{img}}
	if l := Audit(v, now); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
	bad := Container{Name: "bad", ID: idB, Status: "running", Restarts: 9, OOM: true, Health: "unhealthy", LogDriver: "json-file", Ports: []Port{{"tcp", 80, "", 80}}, Env: []string{"DB_PASSWORD"},
		Points: []Point{{PointPrivileged, "it is privileged"}, {PointUnknown, "odd"}}}
	img.Created, img.Digests = now.Add(-2*oldImage).Unix(), nil
	v = View{SocketMode: "0666 docker", Members: []string{"bob"}, TCP: []Listener{{"0.0.0.0:2375", false}, {"0.0.0.0:2376", true}}, Engine: &Engine{Version: "26.1", Debug: true, Insecure: []string{"r.example"}},
		Containers: []Container{bad}, Images: []Image{img}}
	l := Audit(v, now)
	var s string
	for i, f := range l {
		s += f.What + "\n"
		if f.Why == "" || f.How == "" || i > 0 && f.Severity < l[i-1].Severity {
			t.Errorf("%+v", f)
		}
	}
	for _, w := range []string{":2375", "every user", "bob", "debug", "r.example", "privileged", "odd", "again and again", "lack of memory", "health check", "port 80/tcp", "DB_PASSWORD", "without limit", "as root", "own files", "all memory", "all processors", "no digest", "made on"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in\n%s", w, s)
		}
	}
	if strings.Contains(s, "2376") {
		t.Error("TLS is reported")
	}
}

func TestListeners(t *testing.T) {
	env, _, _ := setup(t)
	write(t, env.FS, "/run/docker.pid", "7")
	write(t, env.FS, "/proc/7/cmdline", "dockerd\x00-H\x00fd://\x00--host=tcp://0.0.0.0:2375\x00")
	if l := listeners(env, Settings{hosts: []string{"tcp://10.0.0.1:2376"}}); len(l) != 2 || l[0].TLS || l[1].Address != "0.0.0.0:2375" {
		t.Errorf("%+v", l)
	}
}

func TestPoints(t *testing.T) {
	for want, s := range map[string]string{
		"":              `{"MaskedPaths":["/proc/kcore"],"SecurityOpt":["no-new-privileges"],"CapAdd":["CHOWN"]}`,
		"privileged":    `{"Privileged":true,"MaskedPaths":null,"SecurityOpt":["label=disable"]}`,
		"host":          `{"PidMode":"host","SecurityOpt":["label=disable"]}`,
		"shield":        `{"SecurityOpt":["label=disable"]}`,
		"shield shield": `{"MaskedPaths":[],"SecurityOpt":["seccomp=unconfined"]}`,
		"rights device": `{"CapAdd":["CAP_SYS_ADMIN"],"DeviceRequests":[{"Driver":"nvidia"}]}`,
		"device device": `{"Devices":[{"PathOnHost":"/dev/kvm"}],"DeviceCgroupRules":["c 1:3 r"]}`,
	} {
		var h hostAccess
		if err := json.Unmarshal([]byte(s), &h); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range h.points("bridge") {
			got = append(got, p.Kind)
		}
		if !slices.Equal(got, strings.Fields(want)) {
			t.Errorf("%s: %v", s, got)
		}
	}
}

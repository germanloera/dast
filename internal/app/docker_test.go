package app_test

import (
	"context"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/tests/fixtures"
)

// canned is an operation that returns what a test prepared, or shows its
// parameters as a plan.
type canned struct {
	id  string
	out any
	p   string
}

func (c canned) ID() string { return c.id }
func (c canned) Level() operation.Level {
	if c.out != nil {
		return operation.ReadOnly
	}
	return operation.Reversible
}
func (canned) Validate(context.Context, *operation.Env) error { return nil }
func (c canned) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "PARAMS " + c.p, Undo: "x"}, nil
}
func (canned) Apply(context.Context, *operation.Env) error            { return nil }
func (canned) Verify(context.Context, *operation.Env) error           { return nil }
func (canned) Rollback(context.Context, *operation.Env, string) error { return nil }
func (c canned) Result() any                                          { return c.out }

func TestDockerScreens(t *testing.T) {
	id := strings.Repeat("a", 64)
	c := docker.Container{ID: id, Name: "web", Image: "evil\x1b]0;title\x07:1", Status: "running", Restart: "always", Env: []string{"DB_PASSWORD"},
		Ports:  []docker.Port{{Proto: "tcp", Container: 80, Host: 8080}, {Proto: "tcp", Container: 81, Address: "127.0.0.1", Host: 8081}},
		Mounts: []docker.Mount{{Type: "volume", Name: "data", Target: "/data"}}, Points: []docker.Point{{Kind: docker.PointPrivileged, Text: "it is privileged"}}}
	old := docker.Container{ID: strings.Repeat("b", 64), Name: "old", Image: "x:1", Status: "exited", ExitCode: 3, Mounts: []docker.Mount{{Type: "volume", Name: id, Target: "/d", Anonymous: true}}}
	v := docker.View{Known: true, Parts: []docker.Part{{Role: "engine", Package: "docker.io", Version: "1"}}, Service: docker.Service{Active: "active", Startup: "enabled", Socket: true},
		Engine: &docker.Engine{Version: "26.1.5", Memory: 1 << 33, CPUs: 4}, Containers: []docker.Container{old, c}, Images: []docker.Image{{ID: "sha256:" + id, Names: []string{"shop:1"}}},
		Volumes: []docker.Volume{{Name: "data", Driver: "local", Size: -1, UsedBy: []string{"web"}}}, Networks: []docker.Network{{ID: "n", Name: "bridge", Driver: "bridge"}}}
	reg := operation.Registry{}
	for name, out := range map[string]any{docker.ViewID: v, docker.DetailsID: docker.Details{Container: c, Changed: 2}, docker.ImageID: docker.ImageDetails{ID: "i", Ports: []string{"80/tcp"}, Volumes: []string{"/data"}},
		docker.LogsID: docker.Log{Lines: []docker.LogLine{{Container: "web", Text: "boom", Error: true}}}, docker.ActionID: nil, docker.CreateID: nil, docker.SettingsID: nil, docker.InstallID: nil,
		docker.CheckFileID: docker.Stack{Project: "site", Files: []string{"/srv/compose.yaml"}, Services: []docker.StackService{{Name: "front", Image: "y:1", Points: []docker.Point{{Text: "it gets the socket"}}}}}} {
		reg[name] = func(b []byte) (operation.Operation, error) { return canned{name, out, string(b)}, nil }
	}
	ask := func(lines ...string) string {
		return asking(t, reg, answers{}, fixtures.Tree{}, append([]string{menu("Docker Management")}, lines...)...)
	}

	expect(t, ask("0"), "Docker 26.1.5 runs", "Containers", "2, 1 of them running", "Security check", "serious", "Remove Docker")
	expect(t, ask("1", "0", "0"), "old", "ended with code 3", "web", "running")
	out := ask("1", "2", "1", "", "0", "0", "0")
	expect(t, out, "Careful: it is privileged", "Changed inside", "2 files", "Ports", "8080/tcp", "everybody who can reach this computer", "8081/tcp", "before version 28", "/data", "the volume data", "DB_PASSWORD")
	if strings.Contains(out, "\x1b]0") {
		t.Error("control sequences reach the terminal")
	}
	expect(t, ask("1", "2", "2", "1", "", "0", "0", "0"), "! boom", "marks the error output")
	// A container with a volume without a name asks what to do with it.
	expect(t, ask("1", "1", "4", "2", "no", "0", "0", "0"), "The data of /d is in volumes without a name", `"action":"remove"`, `"volumes":true`)
	// The audit explains a finding.
	expect(t, ask("6", "1", "", "0", "0", "0"), "The worst comes first", "Why it matters", "What to do")

	// A new container: bad entries are refused, values asked for on their own.
	out = ask("1", "3", "1", "shop", "80:x", "8080:80,53:53/udp", "", "data:/data,/srv/web:/web:ro", "TOKEN", "", "", "256", "0.5", "1000", "yes", `sh -c "a  b"`, "", "s3cret", "no", "0", "0")
	expect(t, out, "It keeps data in /data", "Not accepted: write for example 8080:80", "Values of the variables")
	i := strings.Index(out, "PARAMS ")
	if i < 0 {
		t.Fatal(out)
	}
	got := strings.Join(strings.Fields(out[i:]), "")
	for _, w := range []string{`"address":"127.0.0.1","host":8080`, `"proto":"udp"`, `"volume":"data","target":"/data"`, `"source":"/srv/web","target":"/web","read_only":true`, `"name":"TOKEN"`, `"memory":268435456,"cpus":500000000,"read_only":true`, `"command":["sh","-c","ab"]`, `"start":true`} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}

	expect(t, ask("8", "10", "3", "yes", "10.200.0.0/16 /24", "9.9.9.9", "no", "0"), "Every change is tried out", `"log_size":10`, `"live_restore":true`, `"10.200.0.0/16"`, `"9.9.9.9"`)
	expect(t, ask("5", "1", "/srv/compose.yaml", "", "0", "0", "0"), "What the files ask for", "front: it gets the socket", "has to be downloaded", "Download the missing images")

	reg[docker.ViewID] = func([]byte) (operation.Operation, error) {
		return canned{docker.ViewID, docker.View{Podman: true}, ""}, nil
	}
	out = ask("0")
	expect(t, out, "Podman, which only imitates Docker")
	if strings.Contains(out, "Install") {
		t.Error("offers to install Docker next to Podman")
	}
}

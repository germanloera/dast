package permissions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
)

func testEnv(t *testing.T) *operation.Env {
	f := fsx.New(t.TempDir())
	return &operation.Env{FS: f, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
}

func TestServeRejectsBadRequests(t *testing.T) {
	good, _ := json.Marshal(Request{Version: buildinfo.Version, Action: ActionPlan, Operation: builtin.BackupList, Params: []byte("{}")})
	for name, in := range map[string]string{
		"empty":             "",
		"not json":          "rm -rf /",
		"unknown field":     strings.Replace(string(good), "{", `{"command":"id",`, 1),
		"two requests":      string(good) + string(good),
		"unknown op":        strings.Replace(string(good), builtin.BackupList, "shell.run", 1),
		"unknown action":    strings.Replace(string(good), `"plan"`, `"run"`, 1),
		"other version":     strings.Replace(string(good), buildinfo.Version, "v0", 1),
		"unknown parameter": strings.Replace(string(good), `"params":{}`, `"params":{"x":1}`, 1),
		"too large":         strings.Repeat(" ", maxRequest+1),
	} {
		r, _, err := read(strings.NewReader(in))
		if err == nil && Handle(context.Background(), testEnv(t), builtin.Registry(), r).Error == "" {
			t.Errorf("%s: accepted: %+v", name, r)
		}
	}
	r, raw, err := read(strings.NewReader(string(good)))
	if err != nil || string(raw) != string(good) {
		t.Fatal(err)
	}
	if resp := Handle(context.Background(), testEnv(t), builtin.Registry(), r); resp.Error != "" {
		t.Errorf("good request: %s", resp.Error)
	}
}

func TestPlanThenExecute(t *testing.T) {
	env := testEnv(t)
	if err := env.FS.MkdirAll("/etc", 0o755); err != nil {
		t.Fatal(err)
	}
	c := Client{Local: func(ctx context.Context, r Request) Response { return Handle(ctx, env, builtin.Registry(), r) }}
	params := config.Default().Encode()
	req := Request{Action: ActionPlan, Operation: builtin.SettingsSave, Params: params}
	p, err := c.Call(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.Action = ActionExecute
	if r, err := c.Call(context.Background(), req); err != nil || r.Outcome.Status != operation.Refused {
		t.Fatalf("ran without confirmation: %+v %v", r.Outcome, err)
	}
	req.Confirm.Digest = p.Plan.Digest()
	if r, err := c.Call(context.Background(), req); err != nil || r.Outcome.Status != operation.Done {
		t.Fatalf("%+v %v", r.Outcome, err)
	}
}

// endless shows nothing and waits.
type endless struct{ ended chan struct{} }

func (endless) ID() string                                             { return "test.endless" }
func (endless) Level() operation.Level                                 { return operation.ReadOnly }
func (endless) Validate(context.Context, *operation.Env) error         { return nil }
func (endless) Verify(context.Context, *operation.Env) error           { return nil }
func (endless) Rollback(context.Context, *operation.Env, string) error { return nil }
func (endless) Endless()                                               {}
func (endless) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{}, nil
}
func (e endless) Apply(ctx context.Context, _ *operation.Env) error {
	<-ctx.Done()
	close(e.ended)
	return nil
}

func TestFollowEndsWithItsInput(t *testing.T) {
	op := endless{make(chan struct{})}
	reg := operation.Merge(builtin.Registry(), operation.Registry{op.ID(): func([]byte) (operation.Operation, error) { return op, nil }})
	newEnv := func(bool) (*operation.Env, error) { return testEnv(t), nil }
	line := func(action, id string) string {
		b, _ := json.Marshal(Request{Version: buildinfo.Version, Action: action, Operation: id, Params: []byte("{}")})
		return string(b) + "\n"
	}
	for name, in := range map[string]string{
		"not complete":  strings.TrimSpace(line(ActionExecute, op.ID())),
		"ends itself":   line(ActionExecute, builtin.BackupList),
		"a change":      line(ActionExecute, builtin.SettingsSave),
		"only a plan":   line(ActionPlan, op.ID()),
		"two in a line": strings.TrimSpace(line(ActionExecute, op.ID())) + line(ActionExecute, op.ID()),
		"too large":     strings.Repeat(" ", maxRequest+1) + "\n",
	} {
		if r := follow(context.Background(), strings.NewReader(in), io.Discard, reg, newEnv); r.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	in, w := io.Pipe()
	done := make(chan Response)
	go func() { done <- follow(context.Background(), in, io.Discard, reg, newEnv) }()
	if _, err := io.WriteString(w, line(ActionExecute, op.ID())); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		t.Fatalf("ended by itself: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	w.Close()
	if r := <-done; r.Error != "" || r.Outcome.Status != operation.Done {
		t.Errorf("%+v", r)
	}
	<-op.ended
}

func TestMissingSudo(t *testing.T) {
	c := Client{Runner: &execx.Fake{}, Suspend: func(f func()) { f() }}
	if _, err := c.Call(context.Background(), Request{}); !errors.Is(err, ErrNoSudo) {
		t.Fatal(err)
	}
}

// echo sends back what it reads.
type echo struct{ endless }

func (echo) ID() string { return "test.echo" }
func (echo) Streams()   {}
func (echo) Apply(_ context.Context, env *operation.Env) error {
	_, err := io.Copy(env.Output, env.Input)
	return err
}

func TestFollowPassesBytesOn(t *testing.T) {
	reg := operation.Registry{"test.echo": func([]byte) (operation.Operation, error) { return echo{}, nil }}
	newEnv := func(bool) (*operation.Env, error) { return testEnv(t), nil }
	b, _ := json.Marshal(Request{Version: buildinfo.Version, Action: ActionExecute, Operation: "test.echo", Params: []byte("{}")})
	// More than a request may have, with everything that could disturb.
	data := "\x00\n{\"}" + strings.Repeat("0123456789\r\n", 2*maxFrame/10)
	var wire, got bytes.Buffer
	f := &frames{w: &wire}
	r := follow(context.Background(), strings.NewReader(string(b)+"\n"+data), f, reg, newEnv)
	if err := f.end(r); err != nil || r.Error != "" || r.Outcome.Status != operation.Done {
		t.Fatalf("%+v %v", r, err)
	}
	rest, err := unframe(&wire, &got)
	if err != nil || got.String() != data {
		t.Errorf("%d bytes of %d came back, %v", got.Len(), len(data), err)
	}
	var back Response
	if err := json.Unmarshal(rest, &back); err != nil || back.Outcome == nil || back.Outcome.Status != operation.Done {
		t.Errorf("%s %v", rest, err)
	}
	for _, s := range []string{"", "\x00\x00\x00\x05ab", "\xff\xff\xff\xffx"} {
		if _, err := unframe(strings.NewReader(s), nil); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

package permissions

import (
	"context"
	"encoding/json"
	"errors"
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

func TestMissingSudo(t *testing.T) {
	c := Client{Runner: &execx.Fake{}, Suspend: func(f func()) { f() }}
	if _, err := c.Call(context.Background(), Request{}); !errors.Is(err, ErrNoSudo) {
		t.Fatal(err)
	}
}

package builtin_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
)

func newEnv(t *testing.T) *operation.Env {
	f := fsx.New(t.TempDir())
	os.Mkdir(f.Host("/etc"), 0o755)
	os.WriteFile(f.Host("/etc/fstab"), []byte("v1"), 0o644)
	os.WriteFile(f.Host("/etc/shadow"), []byte("x"), 0o600)
	return &operation.Env{FS: f, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
}

func run(t *testing.T, env *operation.Env, id string, params any) (operation.Plan, operation.Outcome) {
	t.Helper()
	b, _ := json.Marshal(params)
	op, err := builtin.Registry().New(id, b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := operation.Prepare(context.Background(), env, op)
	if err != nil {
		return p, operation.Outcome{Status: operation.Refused, Error: err.Error()}
	}
	return p, operation.Execute(context.Background(), env, op, operation.Confirmation{Digest: p.Digest()})
}

func TestBackupAndRestore(t *testing.T) {
	env := newEnv(t)
	p, o := run(t, env, builtin.BackupCreate, builtin.CreateParams{Roots: []string{"/etc"}, Reason: "r"})
	if o.Status != operation.Done || !strings.Contains(strings.Join(p.Warnings, "\n"), "not included: /etc/shadow") {
		t.Fatalf("%+v %+v", p, o)
	}
	var id string
	json.Unmarshal(o.Data, &id)
	if _, o = run(t, env, builtin.BackupRestore, builtin.RestoreParams{ID: id}); o.Status != operation.Nothing {
		t.Fatalf("%+v", o)
	}
	os.WriteFile(env.FS.Host("/etc/fstab"), []byte("v2"), 0o600)
	p, o = run(t, env, builtin.BackupRestore, builtin.RestoreParams{ID: id})
	if o.Status != operation.Done || len(p.Files) != 1 || !strings.Contains(p.Warnings[0], "next system start") {
		t.Fatalf("%+v %+v", p, o)
	}
	if env.FS.ReadString("/etc/fstab") != "v1" {
		t.Fatal("not restored")
	}
	// The state before the restore can itself be restored.
	if _, o = run(t, env, builtin.BackupRestore, builtin.RestoreParams{ID: o.BackupID}); o.Status != operation.Done || env.FS.ReadString("/etc/fstab") != "v2" {
		t.Fatalf("%+v", o)
	}
	_, o = run(t, env, builtin.BackupList, builtin.ListParams{})
	var infos []builtin.BackupInfo
	if json.Unmarshal(o.Data, &infos); len(infos) != 3 {
		t.Fatalf("%+v", infos)
	}
}

func TestSettings(t *testing.T) {
	env := newEnv(t)
	c := config.Default()
	c.Color = false
	for _, want := range []operation.Status{operation.Done, operation.Nothing} {
		if _, o := run(t, env, builtin.SettingsSave, c); o.Status != want {
			t.Fatalf("%+v", o)
		}
	}
	if got, w := config.Load(env.FS, ""); got != c || w != nil {
		t.Fatal(got, w)
	}
	c.ProbeTimeout = 0
	if _, o := run(t, env, builtin.SettingsSave, c); o.Status != operation.Refused {
		t.Fatalf("%+v", o)
	}
}

func TestBadBackupRequests(t *testing.T) {
	env := newEnv(t)
	for _, p := range []builtin.CreateParams{{}, {Roots: []string{"/root"}}, {Roots: []string{"/etc/../root"}}, {Roots: []string{"/etc/none"}}, {Roots: []string{"/etc"}, Reason: "a\nb"}} {
		if _, o := run(t, env, builtin.BackupCreate, p); o.Status != operation.Refused {
			t.Errorf("%+v: %+v", p, o)
		}
	}
	for _, id := range []string{"", "../x", "20260101T000000Z-00000000"} {
		if _, o := run(t, env, builtin.BackupRestore, builtin.RestoreParams{ID: id}); o.Status != operation.Refused {
			t.Errorf("%q: %+v", id, o)
		}
	}
}

func TestReadLog(t *testing.T) {
	env := newEnv(t)
	env.LogPath = env.FS.Host("/dast.log")
	if _, o := run(t, env, builtin.LogRead, builtin.LogParams{}); o.Status != operation.Done {
		t.Fatalf("missing log: %+v", o)
	}
	l, c, _ := logging.Open(env.LogPath, slog.LevelInfo)
	l.Info("hello", "category", logging.Backup)
	c.Close()
	_, o := run(t, env, builtin.LogRead, builtin.LogParams{Category: logging.Backup})
	var r builtin.LogResult
	if json.Unmarshal(o.Data, &r); len(r.Entries) != 1 || r.Entries[0].Message != "hello" {
		t.Fatalf("%+v", o)
	}
}

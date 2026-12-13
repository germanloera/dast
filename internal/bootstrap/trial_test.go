package bootstrap

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// answers replies to "systemctl is-system-running" one after another.
type answers []string

func (a *answers) Look(name string) (string, error) { return "/usr/bin/" + name, nil }
func (a *answers) Run(context.Context, execx.Cmd) (execx.Result, error) {
	if len(*a) == 0 {
		return execx.Result{Code: -1}, errors.New("killed")
	}
	s := (*a)[0]
	*a = (*a)[1:]
	return execx.Result{Stdout: s, Code: 1}, errors.New("exit status 1")
}

func TestSystemState(t *testing.T) {
	statePause = 0
	env := &operation.Env{FS: fsx.New(t.TempDir())}
	if s, err := systemState(env); s != "stopping" || err != nil {
		t.Errorf("without systemd: %q %v", s, err)
	}
	if err := os.MkdirAll(env.FS.Host("/run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	for want, a := range map[string]answers{
		"stopping": {"", "", "stopping\n"}, // the tool was killed twice
		"degraded": {"degraded\n"},
		"":         {},
	} {
		env.Run = &a
		if s, err := systemState(env); s != want || (err == nil) != (want != "") {
			t.Errorf("want %q, got %q %v", want, s, err)
		}
	}
}

package execx

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestArgumentsAreNotInterpreted(t *testing.T) {
	arg := "$(id); `id` | cat > /tmp/x"
	res, err := System{}.Run(context.Background(), Cmd{Name: "printf", Args: []string{"%s", arg}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != arg {
		t.Fatalf("got %q", res.Stdout)
	}
}

func TestErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (System{}).Run(ctx, Cmd{Name: "dast-no-such-tool"}); !IsMissing(err) {
		t.Fatalf("want missing tool, got %v", err)
	}
	if _, err := (System{}).Run(ctx, Cmd{Name: "/bin/sh"}); err == nil {
		t.Fatal("paths must be rejected")
	}
	var ee *ExitError
	if _, err := (System{}).Run(ctx, Cmd{Name: "false"}); !errors.As(err, &ee) || ee.Code != 1 {
		t.Fatalf("want exit error, got %v", err)
	}
	start := time.Now()
	_, err := System{}.Run(ctx, Cmd{Name: "sleep", Args: []string{"20"}, Timeout: 100 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout not enforced: %v", err)
	}
}

func TestEnvironmentIsFixed(t *testing.T) {
	t.Setenv("DAST_LEAK", "1")
	res, err := System{}.Run(context.Background(), Cmd{Name: "env"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Stdout, "DAST_LEAK") || !strings.Contains(res.Stdout, "LC_ALL=C") {
		t.Fatalf("unexpected environment:\n%s", res.Stdout)
	}
}

func TestOutputIsCapped(t *testing.T) {
	res, err := System{}.Run(context.Background(), Cmd{Name: "head", Args: []string{"-c", "9000000", "/dev/zero"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Stdout) != maxOutput {
		t.Fatalf("truncated=%v len=%d", res.Truncated, len(res.Stdout))
	}
}

// Package scripts depend on an ordinary process environment.
func TestTransactionEnvironment(t *testing.T) {
	var live bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // must not matter
	res, err := System{}.Run(ctx, Cmd{Name: "cat", Args: []string{"/proc/self/status", "/proc/self/stat"}, Transaction: true, Progress: &live})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout, "SigIgn:\t0000000000000000") || live.String() != res.Stdout {
		t.Fatalf("live %d bytes\n%s", live.Len(), res.Stdout)
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	f := strings.Fields(lines[len(lines)-1])
	if f[0] != f[5] { // process ID and session ID
		t.Fatalf("not a session leader: %v", f[:8])
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("terminal is gone") }

func TestLostTerminalDoesNotStopACommand(t *testing.T) {
	res, err := System{}.Run(context.Background(), Cmd{Name: "seq", Args: []string{"100000"}, Progress: broken{}})
	if err != nil || !strings.HasSuffix(res.Stdout, "\n100000\n") {
		t.Fatal(err, len(res.Stdout))
	}
}

package execx

import (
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

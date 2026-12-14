// Package authlog reads what the SSH server recorded about logins.
package authlog

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Files hold the messages on systems that write text logs.
var Files = []string{"/var/log/auth.log", "/var/log/auth.log.1"}

// Trusted selects journal entries that really come from the SSH server. The
// journal adds these fields itself; a program cannot choose them.
var Trusted = []string{"_UID=0", "_COMM=sshd", "+", "_UID=0", "_COMM=sshd-session"}

// Login is a successful login with a key.
type Login struct {
	Time        time.Time `json:"time"`
	User        string    `json:"user"`
	Addr        string    `json:"addr"`
	Port        int       `json:"port,omitempty"` // of the other side
	Fingerprint string    `json:"fingerprint,omitempty"`
}

var (
	lineRE     = regexp.MustCompile(`^(\S+|[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}) \S+ sshd(?:-session)?\[[0-9]+\]: (.*)$`)
	acceptedRE = regexp.MustCompile(`^Accepted ([a-z/-]+) for (\S+) from (\S+) port ([0-9]+) ssh2(?:: \S+ (SHA256:[A-Za-z0-9+/]+))?$`)
)

// Stamp parses the time formats of journalctl and of the usual text logs.
func Stamp(s string, now time.Time) (time.Time, bool) {
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return time.UnixMicro(int64(f * 1e6)), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", s, now.Location())
	if err != nil {
		return t, false
	}
	// This format has no year.
	if t = t.AddDate(now.Year(), 0, 0); t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t, true
}

func parse(text string, now time.Time) (out []Login) {
	for _, l := range strings.Split(text, "\n") {
		m := lineRE.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		a := acceptedRE.FindStringSubmatch(m[2])
		if a == nil {
			continue
		}
		t, ok := Stamp(m[1], now)
		if _, err := netip.ParseAddr(a[3]); err == nil && ok {
			n, _ := strconv.Atoi(a[4])
			out = append(out, Login{Time: t, User: a[2], Addr: a[3], Port: n, Fingerprint: a[5]})
		}
	}
	return
}

// failedRE is anchored at both ends, because the attacker chooses the name in
// the middle and could imitate the rest.
var failedRE = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/\S+) for (?:invalid user )?.* from (\S+) port [0-9]+(?: ssh2)?$`)

// Failed counts wrong passwords since a time, by address. It fails if there is
// neither a journal nor a file.
func Failed(ctx context.Context, run execx.Runner, f fsx.FS, since, now time.Time) (map[string]int, error) {
	out := map[string]int{}
	count := func(text string) {
		for _, l := range strings.Split(text, "\n") {
			m := lineRE.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			a := failedRE.FindStringSubmatch(m[2])
			if t, ok := Stamp(m[1], now); a == nil || !ok || t.Before(since) {
				continue
			}
			if ip, err := netip.ParseAddr(a[1]); err == nil {
				out[ip.WithZone("").Unmap().String()]++
			}
		}
	}
	r, err := run.Run(ctx, execx.Cmd{Name: "journalctl", Timeout: time.Minute, Args: append([]string{"--no-pager", "-q", "-o", "short-unix", "-r", "-n", "20000",
		"--since", "@" + strconv.FormatInt(since.Unix(), 10), "--grep", "^Failed "}, Trusted...)})
	var ee *execx.ExitError
	if errors.As(err, &ee) && ee.Code == 1 && strings.TrimSpace(ee.Stderr) == "" {
		err = nil
	}
	if err == nil {
		count(r.Stdout)
	}
	if len(out) > 0 {
		return out, nil
	}
	for _, p := range Files {
		b, e := f.ReadFile(p)
		if e == nil {
			count(string(b))
			err = nil
		}
	}
	return out, err
}

// Accepted returns successful logins since a time, newest first. Logins
// without a key have no fingerprint.
func Accepted(ctx context.Context, run execx.Runner, f fsx.FS, since, now time.Time) ([]Login, error) {
	r, err := run.Run(ctx, execx.Cmd{Name: "journalctl", Timeout: time.Minute, Args: append([]string{"--no-pager", "-q", "-o", "short-unix", "-r", "-n", "2000",
		"--since", "@" + strconv.FormatInt(since.Unix(), 10), "--grep", "^Accepted "}, Trusted...)})
	var ee *execx.ExitError
	if errors.As(err, &ee) && ee.Code == 1 && strings.TrimSpace(ee.Stderr) == "" {
		err = nil // nothing found
	}
	out := parse(r.Stdout, now)
	if len(out) == 0 {
		for _, p := range Files {
			for _, l := range parse(f.ReadString(p), now) {
				if !l.Time.Before(since) {
					out, err = append(out, l), nil
				}
			}
		}
	}
	if execx.IsMissing(err) {
		err = nil
	}
	slices.SortStableFunc(out, func(a, b Login) int { return b.Time.Compare(a.Time) })
	return out, err
}

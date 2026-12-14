package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func newEnv(t *testing.T, files map[string]string, programs ...string) *operation.Env {
	t.Helper()
	dir := t.TempDir()
	for p, s := range files {
		h := filepath.Join(dir, p)
		os.MkdirAll(filepath.Dir(h), 0o755)
		if err := os.WriteFile(h, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := &execx.Fake{Out: map[string]string{}}
	for _, p := range programs {
		run.Out[p] = ""
	}
	return &operation.Env{FS: fsx.New(dir), Run: run, Now: func() time.Time { return now }}
}

// record is a line of "journalctl -o json".
func record(n int, f map[string]any) []byte {
	m := map[string]any{"__CURSOR": fmt.Sprint("c", n), "__REALTIME_TIMESTAMP": fmt.Sprint(now.Add(time.Duration(n) * time.Second).UnixMicro()), "SYSLOG_IDENTIFIER": "app", "_PID": "7", "PRIORITY": "6"}
	for k, v := range f {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func fakeJournal(t *testing.T, lines ...[]byte) *[][]string {
	t.Helper()
	var calls [][]string
	old := entries
	entries = func(_ context.Context, _ *operation.Env, args []string, f func([]byte) bool) error {
		calls = append(calls, args)
		for _, l := range lines {
			if !f(l) {
				break
			}
		}
		return nil
	}
	t.Cleanup(func() { entries = old })
	return &calls
}

const planted = "hunter2secret"

func TestMask(t *testing.T) {
	for _, s := range []string{
		"mysql --password " + planted + " --host x",
		"run -p x --token=" + planted,
		"the password is " + planted,
		"Cookie: session=" + planted,
		"Authorization: Basic " + planted,
		`"authorization":"Basic ` + planted + `"`,
		"pass\x1b[1mword=\x1b[31m" + planted,
		"pass\x1b]0;title\x07word=" + planted,
		"password=" + planted,
		"https://user:" + planted + "@example.com/",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJ" + planted + ".c2ln" + planted,
		"PresharedKey=" + planted, "preshared-key=" + planted, "private-key: " + planted, "wep-key0=" + planted, "wep_key1=" + planted,
		`"identitytoken":"` + planted + `"`, `"auth": "` + planted + `"`, "password_hash=" + planted, "HashedPassword=" + planted, "$apr1$" + planted + "$x",
		"key AKIAABCDEFGHIJKLMNOP and ghp_" + planted + planted,
	} {
		if got := Mask(s); strings.Contains(got, planted) || strings.Contains(got, "AKIAABCD") {
			t.Errorf("leaked: %q -> %q", s, got)
		}
	}
	for _, s := range []string{
		"Accepted password for ana from 192.0.2.1 port 4711 ssh2",
		"Failed password for invalid user root from 192.0.2.1 port 22 ssh2",
		"Started Password reset service.",
		"pam_unix(sudo:auth): authentication failure; user=ana", "gpio: pin=12 configured",
		"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	} {
		if got := Mask(s); got != s {
			t.Errorf("changed harmless text %q -> %q", s, got)
		}
	}
}

func TestMaskPin(t *testing.T) {
	if got := Mask("gsm: pin=4711 sent"); strings.Contains(got, "4711") {
		t.Error(got)
	}
}

func TestMaskKeyOverLines(t *testing.T) {
	key := []string{"before", "-----BEGIN OPENSSH PRIVATE KEY-----", "c2hvcnQ", "bGluZXM", "-----END OPENSSH PRIVATE KEY-----", "after"}
	for _, backwards := range []bool{false, true} {
		l := slices.Clone(key)
		if backwards {
			slices.Reverse(l)
		}
		m := masker{backwards: backwards}
		var out []string
		for _, s := range l {
			out = append(out, m.mask("app/7", s))
			if got := m.mask("other/8", "hello"); got != "hello" {
				t.Errorf("another program was masked too: %q", got)
			}
		}
		if all := strings.Join(out, " "); strings.Contains(all, "c2hv") || strings.Contains(all, "bGlu") || !strings.Contains(all, "before") || !strings.Contains(all, "after") || m.count != 4 {
			t.Errorf("backwards=%v: %q, count %d", backwards, all, m.count)
		}
	}
}

func TestReadJournal(t *testing.T) {
	env := newEnv(t, map[string]string{"run/systemd/journal/socket": ""}, "journalctl")
	calls := fakeJournal(t,
		record(3, map[string]any{"MESSAGE": "third \x1b[2Jline\x07", "PRIORITY": "3"}),
		record(2, map[string]any{"MESSAGE": []int{'b', 'i', 'n', 0xff, 0x1b, '[', 'H'}}),
		record(1, map[string]any{"MESSAGE": "password=" + planted, "SYSLOG_IDENTIFIER": []string{"a\x1b[2J", "b"}}),
		[]byte("garbage"))
	l, err := Read(context.Background(), env, Params{Category: System, Since: SinceHour, Level: Errors})
	if err != nil || len(l.Lines) != 3 || l.Hidden != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	if l.Lines[0].Text != "third line?" || l.Lines[0].Level != 3 || l.Lines[1].Text != "bin?" || strings.Contains(fmt.Sprint(l), planted) || l.Lines[2].Source != "a" {
		t.Errorf("%+v", l.Lines)
	}
	a := strings.Join((*calls)[0], " ")
	if !strings.Contains(a, "-r") || !strings.Contains(a, "-p 3") || !strings.Contains(a, fmt.Sprintf("--since @%d", now.Add(-time.Hour).Unix())) {
		t.Error(a)
	}
	// A search must not tell whether a hidden text is there.
	if l, _ := Read(context.Background(), env, Params{Category: System, Text: planted}); len(l.Lines) != 0 {
		t.Errorf("the search found a hidden text: %+v", l.Lines)
	}
	if l, _ := Read(context.Background(), env, Params{Category: System, Lines: 1}); len(l.Lines) != 1 || l.Lines[0].Text != "third line?" {
		t.Errorf("%+v", l.Lines)
	}
	// One message that several parts of a category select is shown once.
	if l, _ := Read(context.Background(), env, Params{Category: Security}); len(l.Lines) != 3 {
		t.Errorf("%d messages", len(l.Lines))
	}
}

func TestParams(t *testing.T) {
	env := newEnv(t, nil)
	for _, p := range []Params{{}, {Category: "nothing"}, {Name: "--file=/etc/shadow"}, {Name: "a b"}, {Name: "ssh", Category: SSH}, {Category: SSH, Since: "x"}, {Category: SSH, Level: "x"}, {Category: SSH, Lines: -1}, {Category: SSH, Text: strings.Repeat("x", 300)}} {
		if _, err := Read(context.Background(), env, p); err == nil {
			t.Errorf("accepted: %+v", p)
		}
	}
}

func TestCategories(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Categories {
		if seen[c.ID] || c.Label == "" || len(c.journal) == 0 || (c.what == "") != (len(c.programs)+len(c.files) == 0) {
			t.Errorf("%+v", c)
		}
		seen[c.ID] = true
		for _, s := range c.journal {
			if len(s.match) > 0 && s.match[len(s.match)-1] == "+" {
				t.Errorf("%s ends with +", c.ID)
			}
		}
	}
	if len(Categories) != 17 { // the sixteen of the specification, and Cockpit
		t.Error(len(Categories))
	}
	v := Look(newEnv(t, map[string]string{"var/log/syslog": "", "usr/share/xsessions/xfce.desktop": ""}, "apt-get"))
	missing := map[string]string{}
	for _, s := range v.States {
		missing[s.ID] = s.Missing
	}
	if v.Journal || missing[System] != "" || !strings.Contains(missing[Docker], "Docker is not installed") || missing[Desktops] == "" || missing[APT] == "" {
		t.Errorf("%+v", missing)
	}
}

func TestReadFiles(t *testing.T) {
	env := newEnv(t, map[string]string{
		"var/log/syslog": "Dec 14 11:00:00 pc kernel: usb 1-1: new device\n" +
			"Dec 14 11:30:00 pc app[7]: password=" + planted + "\n" +
			"2026-12-14T11:59:00.123+00:00 pc app[7]: it failed\x1b[2J\n",
		"var/log/syslog.1": "Dec  1 10:00:00 pc app[6]: long ago\n",
		"var/log/kern.log": "Dec 14 11:00:00 pc kernel: usb 1-1: new device\n",
		"var/log/dpkg.log": "2026-12-13 10:00:00 install foo:amd64 <none> 1\n2026-12-14 11:00:00 remove bar:amd64 1 <none>\n",
		"proc/stat":        fmt.Sprintf("cpu 1\nbtime %d\n", now.Add(-45*time.Minute).Unix()),
	})
	get := func(p Params) (out []string) {
		t.Helper()
		l, err := Read(context.Background(), env, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range l.Lines {
			out = append(out, x.Source+"|"+x.Text)
		}
		return
	}
	if got := get(Params{Category: System}); len(got) != 4 || got[0] != "app|it failed" || got[3] != "app|long ago" || strings.Contains(fmt.Sprint(got), planted) {
		t.Errorf("%q", got)
	}
	if got := get(Params{Category: System, Since: SinceStart}); len(got) != 2 {
		t.Errorf("%q", got)
	}
	if got := get(Params{Category: System, Since: SincePrevious}); len(got) != 2 {
		t.Errorf("%q", got)
	}
	if got := get(Params{Category: System, Level: Errors}); len(got) != 1 || got[0] != "app|it failed" {
		t.Errorf("%q", got)
	}
	// The same line in two files is one message.
	if got := get(Params{Category: Kernel}); len(got) != 1 || got[0] != "kernel|usb 1-1: new device" {
		t.Errorf("%q", got)
	}
	if got := get(Params{Category: APT, Since: SinceDay}); len(got) != 1 || !strings.Contains(got[0], "remove bar") {
		t.Errorf("%q", got)
	}
}

func TestLinksAreNotFollowed(t *testing.T) {
	env := newEnv(t, map[string]string{"etc/shadow": "root:" + planted, "var/log/Xorg.1.log": "fine\n"})
	if err := os.Symlink(env.FS.Host("/etc/shadow"), env.FS.Host("/var/log/Xorg.0.log")); err != nil {
		t.Fatal(err)
	}
	l, err := Read(context.Background(), env, Params{Category: Sessions})
	if err != nil || len(l.Lines) != 1 || strings.Contains(fmt.Sprint(l), planted) || !strings.Contains(strings.Join(l.Notes, " "), "Xorg.0.log cannot be read") {
		t.Errorf("%+v %v", l, err)
	}
}

type lockedBuffer struct {
	c chan string
}

func (b lockedBuffer) Write(p []byte) (int, error) {
	b.c <- string(p)
	return len(p), nil
}

func TestFollowFiles(t *testing.T) {
	env := newEnv(t, map[string]string{"var/log/kern.log": "Dec 14 11:00:00 pc kernel: old\n"})
	out := lockedBuffer{make(chan string, 10)}
	env.Progress = out
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- (&follow{p: Params{Category: Kernel}}).Apply(ctx, env) }()
	next := func(want string) {
		t.Helper()
		select {
		case s := <-out.c:
			if !strings.Contains(s, want) || strings.Contains(s, planted) || strings.Contains(s, "old") {
				t.Errorf("%q, want %q", s, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%q did not come", want)
		}
	}
	time.Sleep(200 * time.Millisecond) // the file is open by then
	p := env.FS.Host("/var/log/kern.log")
	h, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintf(h, "Dec 14 11:00:01 pc kernel: token=%s new\n", planted)
	h.Close()
	next("REDACTED")
	os.Rename(p, p+".1")
	os.WriteFile(p, []byte("Dec 14 11:00:02 pc kernel: rotated\n"), 0o644)
	next("rotated")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it did not end")
	}
}

func TestLines(t *testing.T) {
	var got []int
	err := lines(bytes.NewReader([]byte("a\n\n"+strings.Repeat("x", 3<<20)+"\nend")), func(b []byte) bool {
		got = append(got, len(b))
		return true
	})
	if err != nil || len(got) != 4 || got[0] != 1 || got[2] > biggest+(64<<10) || got[3] != 3 {
		t.Error(got, err)
	}
}

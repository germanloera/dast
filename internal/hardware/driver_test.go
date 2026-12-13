package hardware

import (
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/tests/fixtures"
)

// says answers commands by their beginning, the longest first, and notes them.
type says struct {
	out  map[string]string
	fail map[string]error
	ran  []string
}

func (s *says) Look(n string) (string, error) {
	for k := range s.out {
		if k == n || strings.HasPrefix(k, n+" ") {
			return "/usr/bin/" + n, nil
		}
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (s *says) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	s.ran = append(s.ran, line)
	best, ok := "", false
	for k := range s.out {
		if strings.HasPrefix(line, k) && len(k) >= len(best) {
			best, ok = k, true
		}
	}
	for k, err := range s.fail {
		if strings.HasPrefix(line, k) {
			return execx.Result{}, err
		}
	}
	if !ok {
		return execx.Result{}, fmt.Errorf("unexpected: %s", line)
	}
	return execx.Result{Stdout: s.out[best]}, nil
}

func environment(root string, run execx.Runner) *operation.Env {
	f := fsx.New(root)
	return &operation.Env{FS: f, Run: run, Now: time.Now, Log: logging.Discard(), Self: func() ([]byte, error) { return []byte("program"), nil },
		Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}}
}

func TestKernels(t *testing.T) {
	f := fsx.New(fixtures.Build(t, fixtures.Tree{"/boot/vmlinuz-6.12.9+deb13-amd64": "", "/boot/vmlinuz-6.12.121+deb13-amd64": "", "/boot/vmlinuz-6.12.43+deb13-amd64": "", "/boot/config-7": ""}))
	if got := kernels(f); !slices.Equal(got, []string{"6.12.9+deb13-amd64", "6.12.43+deb13-amd64", "6.12.121+deb13-amd64"}) {
		t.Error(got)
	}
	if got := startable(f, "6.12.43+deb13-amd64"); !slices.Equal(got, []string{"6.12.43+deb13-amd64", "6.12.121+deb13-amd64"}) {
		t.Error(got)
	}
	for release, want := range map[string]string{"6.12.121+deb13-amd64": "amd64", "6.12.121+deb13.1-amd64": "amd64", "6.12.121+deb13-cloud-amd64": "cloud-amd64", "6.1.0-28-amd64": "amd64", "7.0.0-44-generic": "generic"} {
		m := flavourRE.FindStringSubmatch(release)
		if m == nil || m[1] != want {
			t.Errorf("%s: %v, want %s", release, m, want)
		}
	}
}

func TestMaker(t *testing.T) {
	for _, x := range []struct{ maintainer, version, want string }{
		{"Debian NVIDIA Maintainers <pkg-nvidia-devel@lists.alioth.debian.org>", "550.163.01-2", ""},
		{"Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", "580.196.07-0ubuntu0.26.04.1", ""},
		{"Ubuntu Developers <x@y>", "580.1-0ubuntu0~gpu26.04.1", "an additional repository (PPA)"},
		{"NVIDIA CORPORATION <sw@nvidia.com>", "620.70.10-1", "NVIDIA CORPORATION"},
	} {
		if got := maker(x.maintainer, x.version, nil); got != x.want {
			t.Errorf("%s: %q", x.maintainer, got)
		}
	}
	if maker("", "", errors.New("x")) == "" {
		t.Error("an unknown maker counts as the distribution")
	}
}

func TestDebianChoice(t *testing.T) {
	f := fsx.New(fixtures.Build(t, fixtures.Tree{"/boot/vmlinuz-6.12.121+deb13-amd64": ""}))
	for _, x := range []struct{ id, candidate, pkg, needs, problem string }{
		{"10de:1f15", "550.163.01-2", "nvidia-driver", "", ""},
		{"10de:1f15", "", "", NeedsComponent, ""},
		{"10de:1f15", "620.70.10-1", "", "", "version 620.70.10-1"},
		{"10de:0fc6", "550.163.01-2", "", "", "too old"},
		{"10de:2c02", "550.163.01-2", "", "", "does not know"},
	} {
		v := GraphicsView{Kernel: "6.12.121+deb13-amd64"}
		c := Card{}
		c.ID = x.id
		if err := v.debian(f, c, packages.Policy{Candidate: x.candidate}); err != nil {
			t.Fatal(err)
		}
		pkg := ""
		if v.Choice != nil {
			pkg = v.Choice.Package
			if !slices.Equal(v.Choice.With, []string{"linux-headers-6.12.121+deb13-amd64", "linux-headers-amd64"}) {
				t.Error(v.Choice.With)
			}
		}
		if pkg != x.pkg || v.Needs != x.needs || !strings.Contains(v.Problem, x.problem) || (x.problem == "") != (v.Problem == "") {
			t.Errorf("%s %q: %q, %q, %q", x.id, x.candidate, pkg, v.Needs, v.Problem)
		}
	}
}

func TestUbuntuChoice(t *testing.T) {
	have := map[string]packages.Installed{NeedsTool: {State: "i"}}
	const meta = "linux-modules-nvidia-620-open-generic"
	for _, x := range []struct {
		out, pkg string
		with     []string
		problem  string
	}{
		{"Warning: old kernel\nnvidia-driver-620-open " + meta + "\n", "nvidia-driver-620-open", []string{meta, "linux-modules-nvidia-620-open-7.0.0-44-generic"}, ""},
		{"nvidia-driver-620-open\n", "", nil, "no ready module"},
		{"\n", "", nil, "recommends no driver"},
	} {
		run := &says{out: map[string]string{"ubuntu-drivers list --recommended": x.out,
			"apt-cache policy": "linux-modules-nvidia-620-open-7.0.0-44-generic:\n  Installed: (none)\n  Candidate: 1\n"}}
		v := GraphicsView{Kernel: "7.0.0-44-generic"}
		if err := v.ubuntu(context.Background(), run, have, nil); err != nil {
			t.Fatal(err)
		}
		if x.pkg == "" {
			if v.Choice != nil || !strings.Contains(v.Problem, x.problem) {
				t.Errorf("%q: %v, %q", x.out, v.Choice, v.Problem)
			}
		} else if v.Choice == nil || v.Choice.Package != x.pkg || !slices.Equal(v.Choice.With, x.with) || v.Choice.Built {
			t.Errorf("%q: %+v", x.out, v.Choice)
		}
	}
	v := GraphicsView{}
	if err := v.ubuntu(context.Background(), &says{}, nil, map[string]packages.Policy{NeedsTool: {Candidate: "1"}}); err != nil || v.Needs != NeedsTool {
		t.Error(err, v.Needs)
	}
}

func TestModuleForSecureBoot(t *testing.T) {
	secure := fixtures.Tree{"/sys/firmware/efi/efivars/SecureBoot-8be4df61": "\x06\x00\x00\x00\x01"}
	info := map[string]string{"modinfo -F vermagic -k 6.12 -- nvidia": "6.12 SMP\n", "modinfo -F signer": "\n"}
	plain, locked := fsx.New(t.TempDir()), fsx.New(fixtures.Build(t, secure))
	if !SecureBoot(locked) || SecureBoot(plain) {
		t.Fatal("state of Secure Boot")
	}
	if err := hasModule(context.Background(), &says{out: info}, plain, "6.12"); err != nil {
		t.Error(err)
	}
	if err := hasModule(context.Background(), &says{out: info}, locked, "6.12"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Error(err)
	}
	if err := hasModule(context.Background(), &says{out: map[string]string{"modinfo -F vermagic": "6.11 SMP\n"}}, plain, "6.12"); err == nil {
		t.Error("module of another kernel accepted")
	}
	if err := hasModule(context.Background(), &says{}, plain, "6.12"); err == nil {
		t.Error("missing module accepted")
	}
}

func TestKeyState(t *testing.T) {
	const der = "certificate"
	sum := sha1.Sum([]byte(der))
	var print []string
	for _, b := range sum {
		print = append(print, fmt.Sprintf("%02x", b))
	}
	line := "SHA1 Fingerprint: " + strings.Join(print, ":") + "\n"
	secure := fixtures.Tree{"/sys/firmware/efi/efivars/SecureBoot-8be4df61": "\x06\x00\x00\x00\x01"}
	with := fixtures.Tree{keyFile: der}
	tools := map[string]string{"dkms": "", "mokutil --list-enrolled": "SHA1 Fingerprint: 00:11\n", "mokutil --list-new": ""}
	merge := func(k, v string) map[string]string {
		m := map[string]string{k: v}
		for a, b := range tools {
			if a != k {
				m[a] = b
			}
		}
		return m
	}
	for _, x := range []struct {
		want  string
		trees []fixtures.Tree
		out   map[string]string
	}{
		{KeyUnneeded, nil, tools},
		{KeyNoTools, []fixtures.Tree{secure}, nil},
		{KeyNew, []fixtures.Tree{secure}, tools},
		{KeyNew, []fixtures.Tree{secure, with}, tools},
		{KeyAsked, []fixtures.Tree{secure, with}, merge("mokutil --list-new", line)},
		{KeyKnown, []fixtures.Tree{secure, with}, merge("mokutil --list-enrolled", line)},
	} {
		got, err := KeyState(context.Background(), &says{out: x.out}, fsx.New(fixtures.Build(t, x.trees...)))
		if err != nil || got != x.want {
			t.Errorf("%s, %v, want %s", got, err, x.want)
		}
	}
}

func TestFromAfar(t *testing.T) {
	for _, x := range []struct {
		parent string
		want   bool
	}{{"sshd-session", true}, {"sshd", true}, {"login", false}, {"x) (sshd", false}} {
		f := fsx.New(fixtures.Build(t, fixtures.Tree{"/proc/self/stat": "50 (dast) S 40 1 1", "/proc/40/stat": "40 (sudo) S 30 1 1",
			"/proc/30/stat": "30 (bash) S 20 1 1", "/proc/20/stat": "20 (" + x.parent + ") S 1 1 1", "/proc/1/stat": "1 (systemd) S 0 1 1"}))
		if got := FromAfar(f); got != x.want {
			t.Errorf("%s: %v", x.parent, got)
		}
	}
	afar := fixtures.Build(t, fixtures.Tree{"/proc/self/stat": "50 (dast) S 20 1 1", "/proc/20/stat": "20 (sshd) S 1 1 1"})
	err := (&key{p: KeyParams{Password: "12345678"}}).Validate(context.Background(), environment(afar, &says{}))
	if err == nil || !strings.Contains(err.Error(), "another computer") {
		t.Error(err)
	}
	if (&key{p: KeyParams{Password: "secret-1"}}).Validate(context.Background(), environment(afar, &says{})) == nil {
		t.Error("a password with letters was accepted")
	}
}

// TestCheck goes through what can happen at the next start.
func TestCheck(t *testing.T) {
	driverPause, driverTries = 0, 2
	const slot = "0000:01:00.0"
	base := fixtures.Tree{"/run/systemd/system/": "", "/etc/issue": "x"}
	bound := fixtures.Tree{"/sys/bus/pci/devices/" + slot + "/driver": "-> ../../drivers/nvidia"}
	tools := func(target string) *says {
		return &says{out: map[string]string{"systemctl get-default": target + "\n", "systemctl": "", "modprobe nvidia": ""}}
	}
	run := func(x *says, tries int, trees ...fixtures.Tree) (Record, *operation.Env) {
		env := environment(fixtures.Build(t, append([]fixtures.Tree{base}, trees...)...), x)
		if err := arm(env, Record{Driver: "nvidia-driver", Slots: []string{slot}, Target: screenTarget, State: Waiting, Tries: tries}); err != nil {
			t.Fatal(err)
		}
		if err := Check(context.Background(), env, false); err != nil {
			t.Fatal(err)
		}
		r, _, err := readRecord(env.FS)
		if err != nil {
			t.Fatal(err)
		}
		return r, env
	}
	if r, env := run(tools(textTarget), 0, bound); r.State != Works || env.FS.Exists(checkUnit) || env.FS.Exists(checkProgram) {
		t.Errorf("without graphics: %+v", r)
	}
	if r, env := run(tools(screenTarget), 0, bound); r.State != Waiting || r.Tries != 1 || !env.FS.Exists(screenUnit) {
		t.Errorf("before the login screen: %+v", r)
	}
	for name, x := range map[string]struct {
		says  *says
		tries int
		why   string
		trees []fixtures.Tree
	}{
		"not loaded":  {&says{out: tools(screenTarget).out, fail: map[string]error{"modprobe": errors.New("Key was rejected\nby service")}}, 0, "Key was rejected by service", nil},
		"not in use":  {tools(screenTarget), 0, "does not operate the card", nil},
		"frozen once": {tools(screenTarget), 1, "last start ended", []fixtures.Tree{bound}},
	} {
		r, env := run(x.says, x.tries, x.trees...)
		if r.State != Failed || !strings.Contains(r.Why, x.why) {
			t.Errorf("%s: %+v", name, r)
		}
		if s := env.FS.ReadString(issueFile); !strings.Contains(s, x.why) || !strings.Contains(s, "sudo dast") || env.FS.ReadString(motdFile) == "" {
			t.Errorf("%s: message %q", name, s)
		}
		if env.FS.Exists(checkUnit) || !slices.Contains(x.says.ran, "systemctl set-default multi-user.target") || !slices.Contains(x.says.ran, "systemctl --no-block isolate multi-user.target") {
			t.Errorf("%s: %v", name, x.says.ran)
		}
	}
	// Later starts do nothing.
	env := environment(fixtures.Build(t), &says{})
	if err := (Record{State: Failed}).write(env.FS); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(Check(context.Background(), env, false), Check(context.Background(), env, true)); err != nil {
		t.Error(err)
	}
}

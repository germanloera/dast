package app_test

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/journal"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/operation/builtin"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/internal/ui/tui"
	"github.com/germanloera/dast/tests/fixtures"
)

func newApp(t *testing.T, front ui.Frontend, dryRun bool) *app.App {
	h := fixtures.Host(fixtures.Build(t, fixtures.Base, fixtures.Systemd, fixtures.Distributions["ubuntu-lts"],
		fixtures.Tree{"/etc/fstab": "v1", "/etc/ssh/sshd_config": "Port 22\n", "/etc/ssh/ssh_host_rsa_key": "SECRET", "/etc/hosts": "evil \x1b]0;x\x07"}), nil)
	env := &operation.Env{FS: h.FS, Run: h.Run, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: h.FS, Dir: backup.DefaultDir, Now: time.Now}}
	return &app.App{UI: front, Host: h, Config: config.Default(), Log: logging.Discard(), Root: true, DryRun: dryRun,
		Client: &permissions.Client{Suspend: front.Suspend, Local: func(ctx context.Context, r permissions.Request) permissions.Response {
			e := *env
			return permissions.Handle(ctx, &e, operation.Merge(builtin.Registry(), journal.Registry()), r)
		}}}
}

// script runs the app with typed lines and returns everything printed.
func script(t *testing.T, a *app.App, out *bytes.Buffer) string {
	t.Helper()
	if err := a.UI.Run(a.Main); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func newText(t *testing.T, dryRun bool, lines ...string) (*app.App, *bytes.Buffer) {
	var out bytes.Buffer
	return newApp(t, text.New(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out), dryRun), &out
}

// menu returns the number of a module in the main menu.
func menu(title string) string {
	for _, m := range app.Modules {
		if m.Label == title {
			return strconv.Itoa(m.Number)
		}
	}
	panic("no module " + title)
}

func expect(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		i := strings.Index(out, w)
		if i < 0 {
			t.Fatalf("missing %q in order in:\n%s", w, out)
		}
		out = out[i+len(w):]
	}
}

func TestEverySectionInTextMode(t *testing.T) {
	lines := []string{menu("System Overview")}
	for _, n := range strings.Fields("1 2 3 4 5 6 7 8 9 10 11 12 13 14 15") {
		lines = append(lines, n, "") // open, then Enter to go back
	}
	a, out := newText(t, false, append(lines, "16", "0", "99", "0")...)
	expect(t, script(t, a, out), "Ubuntu 24.04.3 LTS", "Base release  noble", "Mounted filesystems", "/srv/my data",
		"Security facts", "Please enter a number", "0. Exit")
}

func TestBackupThenRestoreInTextMode(t *testing.T) {
	a, out := newText(t, false,
		menu("Backup & Restore"), "1", "5", "/etc/fstab", "", "maybe", "no", "yes", "", // create; "maybe" is not an option
		"0", "0")
	fstab := a.Host.FS.Host("/etc/fstab")
	s := script(t, a, out)
	expect(t, s, "Not accepted: choose one of", "Back up 1 files from /etc/fstab", "Back up now?", "The change was made and checked")

	os.WriteFile(fstab, []byte("v2"), 0o644)
	for _, c := range []struct{ answer, want string }{{"", "v2"}, {"yes", "v1"}} { // the default answer is no
		var buf bytes.Buffer
		a.UI = text.New(strings.NewReader(menu("Backup & Restore")+"\n2\n1\n2\n"+c.answer+"\n\n0\n0\n0\n"), &buf)
		expect(t, script(t, a, &buf), "affects the next system start", "/etc/fstab  replace content")
		if b, _ := os.ReadFile(fstab); string(b) != c.want {
			t.Fatalf("answer %q: %q\n%s", c.answer, b, buf.String())
		}
	}
}

// keys are the shortcuts of the main menu. People know them by heart, so this
// list only ever grows.
var keys = map[string]rune{"Dashboard": '1', "System Overview": '2', "Software & Packages": '3', "Software Patterns": '4', "Users & Groups": '5',
	"Services": '6', "Hardware & Drivers": '7', "Storage Management": '8', "Docker Management": '9', "Virtualization": 'a', "Network Management": 'b',
	"Wi-Fi Management": 'c', "Firewall": 'd', "Security & SSH": 'e', "SCP - Secure Copy": 'f', "Desktop Environment Manager": 'g', "Backup & Restore": 'h',
	"Logs & Diagnostics": 'i', "Settings": 'j', "About": 'k', "Cockpit": 'l', "Security Audit": 'm'}

func menuKey(label string) rune { return keys[label] }

func TestKeysOfTheMainMenu(t *testing.T) {
	if len(app.Modules) != len(keys) {
		t.Errorf("%d modules, %d keys", len(app.Modules), len(keys))
	}
	for n, m := range app.Modules {
		if k := (ui.Item{Number: m.Number}).Key(n); k != keys[m.Label] {
			t.Errorf("%s has the key %c", m.Label, k)
		}
	}
	// The numbers of text mode, and the letters on a small screen.
	a, out := newText(t, false, "20", "", "0")
	expect(t, script(t, a, out), " 10. Virtualization", " 21. Cockpit", " 11. Network Management", " 20. About", "About DAST")
	scr := tcell.NewSimulationScreen("UTF-8")
	scr.Init()
	scr.SetSize(80, 24)
	front := tui.New("test", true, scr)
	done := make(chan error, 1)
	a = newApp(t, front, false)
	go func() { done <- front.Run(a.Main) }()
	wait := watch(t, scr)
	wait("(a) Virtualization")
	wait("(l) Cockpit")
	wait("(b) Network Management")
	wait("more below")
	scr.InjectKey(tcell.KeyRune, 'k', tcell.ModNone)
	wait("About DAST")
	scr.InjectKey(tcell.KeyCtrlC, 0, tcell.ModNone)
	<-done
}

func TestSettingsAndEndOfInput(t *testing.T) {
	a, out := newText(t, false, menu("Settings"), "text", "", "500", "5", "", "9", "2", "yes", "", "") // input ends in a menu
	expect(t, script(t, a, out), "Not accepted: enter a whole number from 1 to 60", "Please confirm", "Done")
	c, _ := config.Load(a.Host.FS, "")
	if c.Interface != "text" || c.ProbeTimeout != 5 || c.Parallel != 2 || a.Config != c {
		t.Fatalf("%+v", c)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	a, out := newText(t, true, menu("Settings"), "text", "", "", "", "", "", "0")
	expect(t, script(t, a, out), "nothing is changed", "Dry run - this would happen", "/etc/dast/config.json")
	if a.Host.FS.Exists("/etc/dast") || a.Host.FS.Exists("/var/lib/dast") {
		t.Fatal("dry run changed the system")
	}
}

// watch returns a function that waits until a text is on the screen.
func watch(t *testing.T, scr tcell.SimulationScreen) func(string) {
	content := func() string {
		var b strings.Builder
		w, h := scr.Size()
		for y := range h {
			b.WriteByte('\n')
			for x := range w {
				r, _, _, _ := scr.GetContent(x, y)
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	return func(s string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !strings.Contains(content(), s); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%q not shown:%s", s, content())
			}
		}
	}
}

func TestFullScreen(t *testing.T) {
	scr := tcell.NewSimulationScreen("UTF-8")
	scr.Init()
	scr.SetSize(80, 24)
	front := tui.New("test", true, scr)
	a := newApp(t, front, false)
	done := make(chan error, 1)
	go func() { done <- front.Run(a.Main) }()

	wait := watch(t, scr)
	key := func(k tcell.Key, r rune) { scr.InjectKey(k, r, tcell.ModNone) }

	wait("System Overview")
	key(tcell.KeyRune, menuKey("Settings"))
	wait("Settings for all users")
	for range 5 {
		key(tcell.KeyTab, 0)
	}
	key(tcell.KeyEnter, 0)
	wait("Please confirm")
	wait("/etc/dast/config.json")
	key(tcell.KeyEnter, 0) // Cancel has the focus
	wait("System Overview")
	if a.Host.FS.Exists("/etc/dast") {
		t.Fatal("saved without confirmation")
	}
	key(tcell.KeyRune, menuKey("Settings"))
	wait("Settings for all users")
	for range 5 {
		key(tcell.KeyTab, 0)
	}
	key(tcell.KeyEnter, 0)
	wait("Please confirm")
	key(tcell.KeyTab, 0)
	key(tcell.KeyEnter, 0)
	wait("The change was made and checked")
	key(tcell.KeyCtrlC, 0)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not quit")
	}
}

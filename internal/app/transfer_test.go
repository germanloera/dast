package app_test

import (
	"bytes"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/transfer"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/internal/ui/tui"
	"github.com/germanloera/dast/tests/sshbox"
)

// traveller is an app whose home directory has files to copy.
func traveller(t *testing.T, front ui.Frontend, dry bool, home string) *app.App {
	t.Setenv("SSH_AUTH_SOCK", "")
	a := newApp(t, front, dry)
	a.Home, a.User, a.Root = home, "ana", false
	a.UserPath, a.UserLog = home+"/.config/dast/config.json", home+"/.state/dast.log"
	if err := os.MkdirAll(a.Host.FS.Host(home), 0o755); err != nil {
		t.Fatal(err)
	}
	return a
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTransferInTextMode(t *testing.T) {
	home, b := t.TempDir(), sshbox.New(t)
	os.WriteFile(home+"/a.txt", []byte("one"), 0o644)
	os.WriteFile(home+"/b.txt", []byte("two"), 0o644)
	os.WriteFile(home+"/.hidden", []byte("h"), 0o644)
	os.WriteFile(b.Home+"/there.txt", []byte("remote"), 0o644)
	scp, port := menu("SCP - Secure Copy"), strconv.Itoa(b.Port)
	var all bytes.Buffer
	run := func(dry bool, lines ...string) string {
		t.Helper()
		var out bytes.Buffer
		a := traveller(t, text.New(strings.NewReader(strings.Join(append(lines, "0", "0"), "\n")+"\n"), &out), dry, home)
		// What the server showed at first is remembered.
		if known, err := os.ReadFile(home + "/known"); err == nil {
			os.MkdirAll(a.Host.FS.Host(home+"/.ssh"), 0o700)
			os.WriteFile(a.Host.FS.Host(home+"/.ssh/known_hosts"), known, 0o600)
		}
		a.Log = slog.New(logging.NewHandler(&all, slog.LevelDebug))
		s := script(t, a, &out)
		all.WriteString(s)
		if k := a.Host.FS.ReadString(home + "/.ssh/known_hosts"); k != "" {
			os.WriteFile(home+"/known", []byte(k+"\n"), 0o600)
		}
		return s
	}
	// A dry run does not trust the server and so does not log in.
	s := run(true, scp, "1", "m 2 3", "d", "ana@127.0.0.1", port, "", "", "", "", "", "")
	expect(t, s, "First contact with this server", "SHA256:")

	s = run(false, scp, "1", "m 2 3", "d", "ana@127.0.0.1", port, "", "", "", "", "", "yes", "1", sshbox.Password, "d", "yes", "")
	expect(t, s, "[ ] a.txt", "[x] a.txt", "First contact", "Please confirm", "Upload to", "2 files, 6 B", "SHA-256 of every file", "Done", "2 files, 6 B", "all files are identical")
	if strings.Contains(s, ".hidden") {
		t.Error("a hidden file is listed")
	}
	if read(t, b.Home+"/a.txt")+read(t, b.Home+"/b.txt") != "onetwo" {
		t.Error("wrong content")
	}

	// Again, now as a dry run with a known server: everything exists.
	s = run(true, scp, "1", "m 2 3", "d", "ana@127.0.0.1", port, "", "", "", "", "", "1", sshbox.Password, "d", "")
	expect(t, s, "Nothing to do", "Left alone", "2 files, because they exist there")
	s = run(true, scp, "1", "m 2", "d", "ana@127.0.0.1", port, "replace", "", "", "", "SCP", "", "1", sshbox.Password, "d", "")
	expect(t, s, "Dry run - this would happen", "REPLACED", "/a.txt", "SCP")

	s = run(false, scp, "2", "ana@127.0.0.1", port, "1", sshbox.Password, "/there", "m 4", "d", "g", "new/dir", "", "", "", "", "", "renamed", "yes", "")
	expect(t, s, "Download: what?", "there.txt", "Please confirm", home+"/new/dir", "this directory will be created", "renamed", "Done")
	if read(t, home+"/new/dir/renamed") != "remote" {
		t.Error("wrong content")
	}

	// A transfer that DAST did not live to end.
	os.WriteFile(home+"/c.txt", []byte("three"), 0o644)
	h := transfer.History{Dir: home + "/.state/transfers"}
	w, err := h.Begin(transfer.Header{Started: time.Now().Add(time.Second), Upload: true, Sources: []transfer.Name{transfer.Name(home + "/c.txt")},
		Options: transfer.Options{Exist: transfer.Skip, Verify: true}, Places: []transfer.Place{{Label: "box", User: "ana", Host: "127.0.0.1", Port: b.Port, Base: transfer.Name(b.Home), Planned: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if s = run(false, scp, "3", ""); !strings.Contains(s, "0 unfinished") || !strings.Contains(s, "3 transfers") {
		t.Errorf("a running transfer is offered:\n%s", s)
	}
	orphan(t, h)
	w.End()
	s = run(false, scp, "3", "1", "1", sshbox.Password, "yes", "", "4", "2", "1", "", "0")
	expect(t, s, "1 unfinished", "0 of 1 files", "Done", "0 unfinished", "(complete)", "State", "done")
	if read(t, b.Home+"/c.txt") != "three" {
		t.Error("wrong content")
	}

	if strings.Contains(all.String(), sshbox.Password) {
		t.Error("the password was shown or logged")
	}
	filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && strings.Contains(read(t, p), sshbox.Password) {
			t.Errorf("the password is in %s", p)
		}
		return nil
	})
}

// orphan makes the newest record look as if DAST had been killed: a copy of
// the file is not locked by anybody.
func orphan(t *testing.T, h transfer.History) {
	l, _, err := h.Load()
	if err != nil || len(l) == 0 || !l[0].Running {
		t.Fatalf("%+v %v", l, err)
	}
	p := h.Dir + "/" + l[0].ID + ".jsonl"
	text := read(t, p)
	os.Remove(p)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTransferFullScreen(t *testing.T) {
	home, b := t.TempDir(), sshbox.New(t)
	os.Mkdir(home+"/dir", 0o755)
	big := strings.Repeat("0123456789abcdef", 1<<20)
	os.WriteFile(home+"/dir/big", []byte(big), 0o644)
	scr := tcell.NewSimulationScreen("UTF-8")
	scr.Init()
	scr.SetSize(100, 40)
	front := tui.New("test", false, scr)
	a := traveller(t, front, false, home)
	done := make(chan error, 1)
	go func() { done <- front.Run(a.Main) }()
	wait := watch(t, scr)
	key := func(k tcell.Key, r rune) { scr.InjectKey(k, r, tcell.ModNone) }
	typed := func(s string) {
		for _, r := range s {
			key(tcell.KeyRune, r)
			time.Sleep(2 * time.Millisecond) // the queue of the screen is short
		}
	}
	wait("System Overview")
	key(tcell.KeyRune, menuKey("SCP - Secure Copy"))
	wait("Continue or retry")
	typed("1")
	wait("[ ] dir/")
	key(tcell.KeyDown, 0)
	key(tcell.KeyEnter, 0)
	wait("[ ] big")
	key(tcell.KeyEnter, 0) // ".." leads back
	wait("[ ] dir/")
	key(tcell.KeyDown, 0)
	typed(" ")
	wait("[x] dir/")
	typed("/zzz")
	key(tcell.KeyEnter, 0)
	typed("/")
	key(tcell.KeyEscape, 0) // clears the filter
	wait("[x] dir/")
	typed("d")
	wait("User and server")
	typed("ana@127.0.0.1")
	key(tcell.KeyTab, 0)
	key(tcell.KeyCtrlU, 0)
	typed(strconv.Itoa(b.Port))
	key(tcell.KeyTab, 0)
	key(tcell.KeyEnter, 0)
	wait("Check with SHA-256")
	for range 6 {
		key(tcell.KeyTab, 0)
	}
	key(tcell.KeyEnter, 0)
	wait("First contact")
	key(tcell.KeyTab, 0)
	key(tcell.KeyEnter, 0)
	wait("How do you log in")
	typed("1")
	wait("Password of")
	typed(sshbox.Password)
	key(tcell.KeyTab, 0)
	key(tcell.KeyEnter, 0)
	wait("into which directory on")
	typed("d")
	wait("Please confirm")
	wait("1 files, 16.0 MiB")
	key(tcell.KeyTab, 0)
	key(tcell.KeyEnter, 0)
	wait("all files are identical")
	if read(t, b.Home+"/dir/big") != big {
		t.Error("wrong content")
	}
	key(tcell.KeyCtrlC, 0)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

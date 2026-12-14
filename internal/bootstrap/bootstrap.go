// Package bootstrap prepares the process: terminal, logs, rights and settings.
package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2/terminfo"
	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/audit"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/internal/ui/tui"
)

// SystemLog records every privileged change.
const SystemLog = "/var/log/dast/dast.log"

// Options are the command line choices.
type Options struct{ Text, DryRun bool }

// Terminal describes where DAST runs.
type Terminal struct {
	Term          string
	TTY           bool
	Width, Height int
	Known         bool // the terminal type is in the embedded database
}

// Smallest terminal for the full-screen interface.
const minWidth, minHeight = 60, 16

// Choose returns "tui" or "text", and why text was chosen.
func Choose(mode string, t Terminal) (kind, reason string) {
	switch {
	case mode == "text":
		return "text", ""
	case !t.TTY:
		return "text", "input or output is not a terminal"
	case t.Term == "" || t.Term == "dumb":
		return "text", "the terminal type is not set or has no cursor control"
	case !t.Known:
		return "text", "the terminal type " + t.Term + " is unknown"
	case mode != "tui" && (t.Width < minWidth || t.Height < minHeight):
		return "text", fmt.Sprintf("the terminal is smaller than %dx%d", minWidth, minHeight)
	}
	return "tui", ""
}

func terminal() Terminal {
	t := Terminal{Term: os.Getenv("TERM")}
	t.TTY = term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	t.Width, t.Height, _ = term.GetSize(int(os.Stdout.Fd()))
	if t.TTY && t.Width == 0 && t.Height == 0 {
		// Serial consoles do not report a size; assume the classic one.
		t.Width, t.Height = 80, 24
	}
	// Looking here first keeps tcell from running the external infocmp tool.
	_, err := terminfo.LookupTerminfo(t.Term)
	t.Known = err == nil
	return t
}

// echo switches whether the terminal shows what is typed.
func echo(on bool) {
	fd := int(os.Stdin.Fd())
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return
	}
	if t.Lflag |= unix.ECHO; !on {
		t.Lflag &^= unix.ECHO
	}
	_ = unix.IoctlSetTermios(fd, unix.TCSETS, t)
}

func userDir(env, fallback string) string {
	if d := os.Getenv(env); filepath.IsAbs(d) {
		return filepath.Join(d, "dast")
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	return filepath.Join(home, fallback, "dast")
}

// home is the home directory of the person, or "".
func home() string {
	if h, err := os.UserHomeDir(); err == nil && filepath.IsAbs(h) {
		return filepath.Clean(h)
	}
	return ""
}

// UserConfig returns the path of the user's settings file, or "".
func UserConfig() string {
	if d := userDir("XDG_CONFIG_HOME", ".config"); d != "" {
		return filepath.Join(d, "config.json")
	}
	return ""
}

// systemEnv is the environment of privileged operations.
func systemEnv(dryRun bool, level slog.Level, actor string) (*operation.Env, error) {
	f := fsx.New("/")
	env := &operation.Env{FS: f, Run: execx.System{}, Now: time.Now, Log: logging.Discard(), LogPath: SystemLog,
		Backups: backup.Store{FS: f, Dir: backup.DefaultDir, Now: time.Now}, Actor: actor, User: login(), DryRun: dryRun}
	if dryRun {
		return env, nil
	}
	// Changes must be recorded, so a log that cannot be opened is an error.
	log, _, err := logging.Open(SystemLog, level) // closed when the process ends
	if err != nil {
		return nil, fmt.Errorf("the log of changes cannot be opened: %w", err)
	}
	env.Log = log.With("version", buildinfo.Version)
	env.Progress = os.Stderr
	env.Watch = func(id string) error { return watch(env, id) }
	env.Self = func() ([]byte, error) {
		p, err := permissions.TrustedSelf()
		if err != nil {
			return nil, err
		}
		return os.ReadFile(p)
	}
	return env, nil
}

// Audit looks at the security of this computer with the rights of the caller.
// It changes nothing and writes no log.
func Audit() (audit.Report, error) {
	env, err := systemEnv(true, slog.LevelInfo, actor())
	if err != nil {
		return audit.Report{}, err
	}
	return audit.Run(context.Background(), env), nil
}

// watch starts the process that takes back an unconfirmed change. With systemd
// it becomes a unit, which no end of a login session can stop.
func watch(env *operation.Env, id string) error {
	self, err := permissions.TrustedSelf()
	if err != nil {
		return err
	}
	if env.FS.Exists("/run/systemd/system") {
		_, err := env.Run.Run(context.Background(), execx.Cmd{Name: "systemd-run", Args: []string{"--quiet", "--collect", "--unit=dast-trial-" + id,
			"--description=DAST: take back a change that is not confirmed", "--property=Type=exec",
			// A stop must not reach the tools it runs, only DAST itself.
			"--property=KillMode=mixed",
			// When the computer shuts down, units stop in the reverse order: the
			// login manager first, so that it cannot store anything afterwards,
			// and what is needed to take the change back last.
			"--property=After=dbus.service polkit.service accounts-daemon.service", "--property=Before=display-manager.service", "--", self, permissions.HelperArg, permissions.TrialArg, id}})
		return err
	}
	cmd := exec.Command(self, permissions.HelperArg, permissions.TrialArg, id)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// Trial is the process started by watch.
func Trial(id string) error {
	if os.Geteuid() != 0 {
		return errors.New("this part of DAST is started by DAST itself and needs root")
	}
	permissions.Uninterrupted()
	env, err := systemEnv(false, slog.LevelInfo, "automatic return")
	if err != nil {
		return err
	}
	env.Progress = nil
	term, stop := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(term, syscall.SIGTERM)
	go func() {
		for range term {
			// Only the end of the whole system counts; nothing else may stop
			// the automatic return.
			state, err := systemState(env)
			if state == "stopping" {
				close(stop)
				return
			}
			env.Log.Warn("request to end the automatic return ignored", "state", state, "error", err)
		}
	}()
	return operation.Watch(context.Background(), env, Registry(), id, stop)
}

// Return is run by a unit early in the start of the computer.
func Return() error {
	if os.Geteuid() != 0 {
		return errors.New("this part of DAST is started by DAST itself and needs root")
	}
	env, err := systemEnv(false, slog.LevelInfo, "automatic return")
	if err != nil {
		return err
	}
	env.Progress = nil
	return operation.Return(context.Background(), env, Registry())
}

// CheckDriver is run by units at the start after a graphics driver was
// installed.
func CheckDriver(screen bool) error {
	if os.Geteuid() != 0 {
		return errors.New("this part of DAST is started by DAST itself and needs root")
	}
	env, err := systemEnv(false, slog.LevelInfo, "check of the graphics driver")
	if err != nil {
		return err
	}
	env.Progress = nil
	return hardware.Check(context.Background(), env, screen)
}

var statePause = 300 * time.Millisecond

// systemState asks systemd what the computer is doing. Without systemd a
// request to end only comes from a shutdown. The answer decides whether a
// change returns in time, so a question without one is repeated.
func systemState(env *operation.Env) (state string, err error) {
	if !env.FS.Exists("/run/systemd/system") {
		return "stopping", nil
	}
	for range 10 {
		var r execx.Result
		// An exit status above 0 is normal: it stands for every other state
		// than "running".
		r, err = env.Run.Run(context.Background(), execx.Cmd{Name: "systemctl", Args: []string{"is-system-running"}})
		if state = strings.TrimSpace(r.Stdout); state != "" {
			return state, nil
		}
		time.Sleep(statePause)
	}
	return "", err
}

// Helper runs the privileged helper.
func Helper(detached bool) error {
	return permissions.Serve(os.Stdin, os.Stdout, detached, Registry(), helperEnv)
}

// Follow is the helper that shows something until the person ends it.
func Follow() error {
	return permissions.ServeFollow(os.Stdin, os.Stdout, Registry(), helperEnv)
}

func helperEnv(dryRun bool) (*operation.Env, error) {
	// Only the system-wide settings count here: the user's are untrusted.
	c, _ := config.Load(fsx.New("/"), "")
	return systemEnv(dryRun, atMostInfo(c.LogLevel), actor())
}

// atMostInfo keeps completed changes in the log whatever the settings say.
func atMostInfo(s string) slog.Level { return min(logging.ParseLevel(s), slog.LevelInfo) }

// actor names the person behind a privileged process, as reported by sudo.
func actor() string {
	if n := os.Getenv("SUDO_USER"); n != "" {
		return n + " (uid " + os.Getenv("SUDO_UID") + ")"
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return fmt.Sprintf("uid %d", os.Getuid())
}

// login is the name of the person's own account.
func login() string {
	if n := os.Getenv("SUDO_USER"); n != "" {
		return n
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// Run starts the interface.
func Run(o Options) error {
	root := os.Geteuid() == 0
	a := &app.App{Host: detection.NewHost(), UserPath: UserConfig(), User: login(), Home: home(), Root: root, DryRun: o.DryRun, Log: logging.Discard()}
	a.Config, a.Warnings = config.Load(a.Host.FS, a.UserPath)

	a.UserLog = SystemLog
	if !root {
		if d := userDir("XDG_STATE_HOME", ".local/state"); d != "" {
			a.UserLog = filepath.Join(d, "dast.log")
		} else {
			a.UserLog = ""
		}
	}
	if !o.DryRun && a.UserLog != "" {
		l, c, err := logging.Open(a.UserLog, logging.ParseLevel(a.Config.LogLevel))
		if err != nil {
			a.Warnings = append(a.Warnings, "this session is not logged: "+err.Error())
		} else {
			defer c.Close()
			a.Log = l
		}
	}

	mode := a.Config.Interface
	if o.Text {
		mode = "text"
	}
	t := terminal()
	kind, reason := Choose(mode, t)
	var front ui.Frontend
	if kind == "tui" {
		who := "root"
		if !root {
			who = actor()
		}
		host, _ := os.Hostname()
		header := "DAST " + buildinfo.Version + "   " + who + " on " + host
		f := tui.New(header, a.Config.Color && os.Getenv("NO_COLOR") == "", nil)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGHUP)
		go func() { <-sig; f.Stop() }()
		front = f
	} else {
		f := text.New(os.Stdin, os.Stdout)
		if t.TTY {
			f.Echo = echo
			f.Size = func() (int, int) { t := terminal(); return t.Width, t.Height }
		}
		if reason != "" {
			fmt.Println("Using text menus because " + reason + ".")
		}
		front = f
	}
	a.UI = front
	a.Client = &permissions.Client{Runner: execx.System{}, Suspend: front.Suspend, Root: root && !o.DryRun}
	if root {
		syscall.Umask(0o022) // tools started later inherit it; own files have explicit modes
	}
	if root || o.DryRun {
		env, err := systemEnv(o.DryRun, atMostInfo(a.Config.LogLevel), actor())
		if err != nil {
			return err
		}
		a.Client.Local = handler(env)
	}
	a.Log.Info("session started", "category", logging.System, "interface", kind, "dry_run", o.DryRun)
	err := front.Run(a.Main)
	a.Log.Info("session ended", "category", logging.System)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

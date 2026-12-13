package app_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/desktop"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/ui/text"
	"github.com/germanloera/dast/tests/fixtures"
)

// distro offers every package and answers read-only commands. It refuses
// everything that would change something.
type distro struct {
	fs        fsx.FS
	installed []string
}

func (d distro) Look(n string) (string, error) {
	if p := "/usr/bin/" + n; d.fs.Exists(p) {
		return p, nil
	}
	return "", &execx.ErrMissingTool{Name: n}
}

func (d distro) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	var b strings.Builder
	var names []string
	if i := slices.Index(c.Args, "--"); i >= 0 {
		names = c.Args[i+1:]
	}
	switch {
	case c.Name == "dpkg":
		b.WriteString("amd64\n")
	case c.Name == "dpkg-query":
		for _, n := range append([]string{"bash"}, d.installed...) {
			fmt.Fprintf(&b, "%s\tall\t1\tii \tno\tno\toptional\t10\tx\n", n)
		}
	case c.Name == "apt-cache":
		for _, n := range names {
			switch {
			case c.Args[0] == "show":
				fmt.Fprintf(&b, "Package: %s\nInstalled-Size: 2048\n\n", n)
			case c.Args[0] == "depends":
				fmt.Fprintf(&b, "%s\n  Depends: xfce4-appfinder\n", n)
			case strings.Contains(n, "wingpanel"):
			default:
				fmt.Fprintf(&b, "%s:\n  Installed: (none)\n  Candidate: 1\n", n)
			}
		}
	case c.Name == "apt-get" && slices.Contains(c.Args, "-s"):
		if slices.Contains(c.Args, "install") {
			for _, n := range append(names, "thunar", "xfce4-appfinder") {
				fmt.Fprintf(&b, "Inst %s (1 Debian:13/stable [all])\n", n)
			}
		} else {
			for _, n := range names {
				fmt.Fprintf(&b, "Remv %s [1]\n", n)
			}
		}
	case c.Name == "apt-get" && slices.Contains(c.Args, "--print-uris"):
	case c.Name == "systemctl" && c.Args[0] == "get-default":
		b.WriteString("multi-user.target\n")
	case c.Name == "systemctl":
		for _, n := range c.Args {
			if strings.HasSuffix(n, ".service") {
				b.WriteString("LoadState=not-found\nActiveState=inactive\nUnitFileState=\n\n")
			}
		}
	case c.Name == "loginctl":
	default:
		return execx.Result{}, &execx.ErrMissingTool{Name: c.Name}
	}
	return execx.Result{Stdout: b.String()}, nil
}

func desktopApp(t *testing.T, files map[string]string, installed []string, lines ...string) string {
	host := fixtures.Host(t.TempDir(), nil)
	d := distro{host.FS, installed}
	host.Run = d
	files["/etc/passwd"] = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	files["/run/systemd/system/x"], files["/etc/X11/x"] = "", ""
	for p, s := range files {
		if err := os.MkdirAll(filepath.Dir(d.fs.Host(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.fs.Host(p), []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := &operation.Env{FS: d.fs, Run: d, Now: time.Now, Log: logging.Discard(), Backups: backup.Store{FS: d.fs, Dir: backup.DefaultDir, Now: time.Now}}
	var out bytes.Buffer
	front := text.New(strings.NewReader(strings.Join(append([]string{menu("Desktop Environment Manager")}, lines...), "\n")+"\n"), &out)
	a := &app.App{UI: front, Host: host, Config: config.Default(), Log: logging.Discard(), Root: true, User: "root",
		Client: &permissions.Client{Suspend: front.Suspend, Local: func(ctx context.Context, r permissions.Request) permissions.Response {
			e := *env
			return permissions.Handle(ctx, &e, desktop.Registry(), r)
		}}}
	return script(t, a, &out)
}

func TestInstallWizard(t *testing.T) {
	// Xfce is the last one; parts cannot all be left out.
	out := desktopApp(t, map[string]string{}, nil,
		"2", "9", "2", // install, Xfce, custom
		"1", "", // one part more
		"1", "1", // LightDM, text console stays
		"no", "0", "0")
	expect(t, out, "Installed: no desktop. The computer starts with a text console",
		"Pantheon", "not available", "Xfce", "available",
		"Always included: ", "xfce4-appfinder (needed by ",
		"has no graphical login manager yet", "LightDM", "starts with a text console",
		"Install Xfce and the login manager LightDM", "needs about", "default session", "Xfce, the only desktop")

	out = desktopApp(t, map[string]string{}, nil, "2", "8", "", "0", "0", "0")
	expect(t, out, "The package sources of this computer do not offer it")
}

func TestDesktopScreens(t *testing.T) {
	files := map[string]string{"/usr/share/xsessions/xfce.desktop": "[Desktop Entry]\nName=Xfce Session\nExec=xfce4-session\n", "/usr/share/xsessions/gone.desktop": "[Desktop Entry]\nName=Gone\nExec=gone\n"}
	for _, n := range []string{"Xorg", "xfce4-session", "xfwm4", "xfce4-panel"} {
		files["/usr/bin/"+n] = ""
	}
	out := desktopApp(t, files, []string{"xfce4-session", "xfwm4", "xfce4-panel", "xfdesktop4"},
		"1", "", // overview
		"3", "", // default: no login manager
		"4", "1", "1", "", // once, from here: not a text console
		"7", "1", "", "1", "no", // remove with the suggestion
		"0", "0")
	expect(t, out, "Installed: Xfce. ", "Desktops on this computer", "xfce (x11)", "Gone", "gone is missing",
		"There is no login manager that could start a default desktop",
		"Xfce Session - X11", "Not possible here", "Nothing was started",
		"Packages of Xfce", "Remove Packages and System Configuration", "Remove Xfce. ", "no other desktop of the catalog is installed", "files and settings in home directories stay")
}

func TestDesktopProfileFile(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "p.json"), filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"format":1,"desktops":[{"id":"windows"}],"start":"text"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := desktopApp(t, map[string]string{}, nil, "8", "1", good, "", "8", "2", good, "", "8", "2", bad, "", "0", "0")
	expect(t, out, "The profile was written to", "This computer matches the profile", `unknown desktop "windows"`)
	if b, err := os.ReadFile(good); err != nil || !strings.Contains(string(b), `"start": "text"`) {
		t.Errorf("%s %v", b, err)
	}
}

package desktop

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

// Manager is a program that shows the graphical login screen.
type Manager struct {
	Name       string
	Label      string
	Components []Component
	// Sessions reports whether DAST can set the session it starts by default.
	Sessions bool
}

func need(kind string, names ...string) Component {
	return Component{Kind: kind, Level: Required, Any: names}
}

// bus is listed for each of them, because their packages depend on it: if it
// went with a desktop, the login manager would go too.
var bus = need("bus", "dbus-user-session")

// managers lists what a login manager needs to show its screen. That can be
// more than its package says: SDDM of Ubuntu shows nothing without Xorg.
var managers = []Manager{
	{"gdm3", "GDM", []Component{need("greeter", "gdm3"), bus}, true},
	{"sddm", "SDDM", []Component{need("greeter", "sddm"), bus, need("display", "xserver-xorg"),
		{Kind: "theme", Level: Standard, Any: []string{"sddm-theme-debian-breeze", "sddm-theme-breeze"}}}, true},
	{"lightdm", "LightDM", []Component{need("greeter", "lightdm"), bus, need("greeter", "lightdm-gtk-greeter", "slick-greeter", "arctica-greeter", "ukui-greeter", "unity-greeter"),
		need("icons", "adwaita-icon-theme"), need("display", "xserver-xorg"), need("session", "accountsservice")}, true},
	{"lxdm", "LXDM", []Component{need("greeter", "lxdm"), bus, need("display", "xserver-xorg")}, false},
	{"xdm", "XDM", []Component{need("greeter", "xdm"), bus, need("display", "xserver-xorg")}, false},
	{"wdm", "WDM", []Component{need("greeter", "wdm"), bus, need("display", "xserver-xorg")}, false},
	{"slim", "SLiM", []Component{need("greeter", "slim"), bus, need("display", "xserver-xorg")}, false},
	{"greetd", "greetd", []Component{need("greeter", "greetd"), bus}, false},
}

func managerByName(n string) (Manager, bool) {
	i := slices.IndexFunc(managers, func(m Manager) bool { return m.Name == n })
	if i < 0 {
		return Manager{}, false
	}
	return managers[i], true
}

// Files that name the login manager. Debian's packages read the first one, and
// systemd follows the second.
const (
	defaultFile = "/etc/X11/default-display-manager"
	defaultUnit = "/etc/systemd/system/display-manager.service"
	targetFile  = "/etc/systemd/system/default.target"
)

// touched returns the change of a path that will be written or removed.
func touched(f fsx.FS, p, existing string) operation.FileChange {
	if _, err := f.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return operation.FileChange{Path: p, Action: "create"}
	}
	return operation.FileChange{Path: p, Action: existing}
}

func managerFiles(env *operation.Env, existing string) []operation.FileChange {
	out := []operation.FileChange{touched(env.FS, defaultFile, existing)}
	if env.FS.Exists("/run/systemd/system") {
		out = append(out, touched(env.FS, defaultUnit, existing))
	}
	return out
}

func reload(ctx context.Context, env *operation.Env) error {
	if !env.FS.Exists("/run/systemd/system") {
		return nil
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}, Timeout: time.Minute})
	return err
}

// setManager makes name the login manager that the computer starts. All three
// places are written: the packages of other login managers look at their own
// database of answers and would otherwise bring back the old one.
func setManager(ctx context.Context, env *operation.Env, name string) error {
	bin, err := env.Run.Look(name)
	if err != nil {
		return err
	}
	if err := env.FS.MkdirAll("/etc/X11", 0o755); err != nil {
		return err
	}
	if err := env.FS.WriteAtomic(defaultFile, []byte(bin+"\n"), fsx.Meta{Mode: 0o644}); err != nil {
		return err
	}
	if env.FS.Exists("/run/systemd/system") {
		unit := "/lib/systemd/system/" + name + ".service"
		if !env.FS.Exists(unit) {
			return fmt.Errorf("%s has no service", name)
		}
		if err := env.FS.WriteSymlink(defaultUnit, unit, 0, 0); err != nil {
			return err
		}
	}
	if err := answer(ctx, env, name); err != nil {
		return err
	}
	return reload(ctx, env)
}

// answer stores the choice where the packages ask for it.
func answer(ctx context.Context, env *operation.Env, name string) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "debconf-set-selections", Timeout: time.Minute,
		Stdin: []byte(name + " shared/default-x-display-manager select " + name + "\n")})
	if execx.IsMissing(err) {
		return nil
	}
	return err
}

// clearManager is for a computer without any login manager.
func clearManager(ctx context.Context, env *operation.Env) error {
	return errors.Join(env.FS.Remove(defaultFile), env.FS.Remove(defaultUnit), reload(ctx, env))
}

// restoreManager completes the return of the files from a backup.
func restoreManager(ctx context.Context, env *operation.Env) error {
	if n := base(env.FS.ReadString(defaultFile)); n != "." {
		if err := answer(ctx, env, n); err != nil {
			return err
		}
	}
	return reload(ctx, env)
}

// checkManager makes sure that the computer will start name.
func checkManager(ctx context.Context, env *operation.Env, name string) error {
	if got := base(env.FS.ReadString(defaultFile)); got != name {
		return fmt.Errorf("the default login manager is still %s", got)
	}
	if !env.FS.Exists("/run/systemd/system") {
		return nil
	}
	l, err := services.New(env.Run, env.FS).Get(ctx, "display-manager", name)
	if err == nil && (l[0].File == "" || l[0].File != l[1].File) {
		err = fmt.Errorf("systemd would start %s instead of %s", orNothing(l[0].Name), name)
	}
	return err
}

func orNothing(s string) string {
	if s == "" {
		return "nothing"
	}
	return s
}

// WaitScreen waits until a login manager shows its screen, or a person is
// already in a graphical session that it started by itself.
func WaitScreen(ctx context.Context, env *operation.Env, name string) error {
	m := services.New(env.Run, env.FS)
	for i := 0; ; i++ {
		l, err := m.Get(ctx, name)
		if err != nil {
			return err
		}
		if l[0].Running() {
			v, err := Read(ctx, env.Run, env.FS)
			if err == nil && (v.Greeter || len(v.Graphics()) > 0 || !v.Systemd && i > 5) {
				// A faulty one appears for a moment and is started again and again.
				time.Sleep(screenPause)
				if l, err = m.Get(ctx, name); err == nil && l[0].Running() {
					return nil
				}
			}
		}
		if i == screenTries {
			return fmt.Errorf("%s does not show a login screen (%s); see the log of the service %s", name, l[0].Active, name)
		}
		time.Sleep(time.Second)
	}
}

var (
	screenPause = 3 * time.Second
	screenTries = 45
)

// --- start with the computer

// startFiles returns what setStart changes.
func startFiles(env *operation.Env) []operation.FileChange {
	if env.FS.Exists("/run/systemd/system") {
		return []operation.FileChange{touched(env.FS, targetFile, "replace")}
	}
	return nil
}

// setStart decides whether the login screen starts with the computer.
func setStart(ctx context.Context, env *operation.Env, graphical bool) error {
	if env.FS.Exists("/run/systemd/system") {
		t := "multi-user.target"
		if graphical {
			t = "graphical.target"
		}
		_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"set-default", t}, Timeout: time.Minute})
		return err
	}
	dm := base(env.FS.ReadString(defaultFile))
	if _, ok := managerByName(dm); !ok {
		return errors.New("there is no default login manager")
	}
	action := services.Disable
	if graphical {
		action = services.Enable
	}
	return services.New(env.Run, env.FS).Do(ctx, action, dm)
}

// starts reports whether graphics are set to start with the computer.
func starts(ctx context.Context, env *operation.Env) (bool, error) {
	if env.FS.Exists("/run/systemd/system") {
		r, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"get-default"}})
		return strings.TrimSpace(r.Stdout) == "graphical.target", err
	}
	v, err := Read(ctx, env.Run, env.FS)
	return v.Graphical, err
}

func sysvStarts(ctx context.Context, run execx.Runner, f fsx.FS, v View) bool {
	dm, ok := v.Default()
	if !ok {
		return false
	}
	l, err := services.New(run, f).Get(ctx, dm.Name)
	return err == nil && l[0].Enabled()
}

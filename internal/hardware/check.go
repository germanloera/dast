package hardware

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/desktop"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/operation"
)

var (
	driverPause = time.Second
	driverTries = 20
)

// Check runs at the start after a driver was installed. With screen it runs
// after the login manager, otherwise before. If the driver does not work, the
// computer continues in text mode.
func Check(ctx context.Context, env *operation.Env, screen bool) error {
	r, ok, err := readRecord(env.FS)
	if err != nil || !ok || r.State != Waiting {
		return err
	}
	if screen {
		v, err := desktop.Read(ctx, env.Run, env.FS)
		if err != nil {
			return err
		}
		dm, ok := v.Default()
		if !ok {
			return works(ctx, env, r)
		}
		if err := desktop.WaitScreen(ctx, env, dm.Name); err != nil {
			return textMode(ctx, env, r, err.Error())
		}
		return works(ctx, env, r)
	}
	r.Tries++
	if err := r.write(env.FS); err != nil {
		return err
	}
	if r.Tries > 1 {
		return textMode(ctx, env, r, "the last start ended before the check was finished, perhaps because the computer froze or was switched off")
	}
	if err := waitDriver(ctx, env, r); err != nil {
		return textMode(ctx, env, r, err.Error())
	}
	t, err := defaultTarget(ctx, env.Run)
	if err != nil || t != screenTarget {
		return errors.Join(err, works(ctx, env, r)) // nothing graphical follows
	}
	return nil // the second part decides
}

// waitDriver waits until the driver operates the cards.
func waitDriver(ctx context.Context, env *operation.Env, r Record) error {
	var why error
	for i := range driverTries {
		missing := ""
		for _, s := range r.Slots {
			if l, err := env.FS.Readlink("/sys/bus/pci/devices/" + s + "/driver"); err != nil || path.Base(l) != "nvidia" {
				missing = s
			}
		}
		if missing == "" {
			return nil
		}
		if i == 0 {
			// Usually it is loaded already. If not, this tells why.
			_, why = env.Run.Run(ctx, execx.Cmd{Name: "modprobe", Args: []string{"nvidia"}, Timeout: time.Minute})
		}
		time.Sleep(driverPause)
	}
	if why != nil {
		return fmt.Errorf("the driver could not be loaded: %s", strings.Join(strings.Fields(why.Error()), " "))
	}
	return errors.New("the driver is loaded, but does not operate the card")
}

// works ends the checks.
func works(ctx context.Context, env *operation.Env, r Record) error {
	r.State, r.Why, r.Tries = Works, "", 0
	env.Log.Info("the graphics driver works", "category", logging.Operation, "driver", r.Driver)
	return errors.Join(r.write(env.FS), disarm(env.FS), reload(ctx, env))
}

// textMode makes the computer start without graphics, now and later, and says
// why wherever somebody logs in.
func textMode(ctx context.Context, env *operation.Env, r Record, why string) error {
	r.State, r.Why = Failed, why
	env.Log.Error("the graphics driver does not work, continuing in text mode", "category", logging.Operation, "driver", r.Driver, "error", why)
	text := fmt.Sprintf("\nDAST: the graphics driver %s does not work, so this computer started in text mode.\nReason: %s.\nLog in and run \"sudo dast\". Under \"Hardware & Drivers\", \"Graphics drivers\" you can go\nback to the free driver or check the new one again.\n\n", r.Driver, strings.TrimSuffix(why, "."))
	errs := []error{r.write(env.FS), disarm(env.FS)}
	for _, p := range []string{issueFile, motdFile} {
		errs = append(errs, env.FS.MkdirAll(path.Dir(p), 0o755),
			// In /etc/issue a backslash starts a special sequence.
			env.FS.WriteAtomic(p, []byte(strings.ReplaceAll(text, `\`, "/")), fsx.Meta{Mode: 0o644}))
	}
	errs = append(errs, setTarget(ctx, env.Run, textTarget), reload(ctx, env))
	// A login prompt that is on the screen already shows the message only when
	// it is told to. Without that the message still comes after the login.
	if _, err := env.Run.Run(ctx, execx.Cmd{Name: "agetty", Args: []string{"--reload"}, Timeout: time.Minute}); err != nil {
		env.Log.Warn("the login prompt was not refreshed", "error", err)
	}
	// This is the last step, because it also stops the check itself.
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"--no-block", "isolate", textTarget}, Timeout: time.Minute})
	return errors.Join(append(errs, err)...)
}

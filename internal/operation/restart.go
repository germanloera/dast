package operation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/logging"
)

// What a change leaves behind until it is confirmed, so that the old state
// returns even if the computer restarts. All of it is removed afterwards.
const (
	// StartPath is the copy of the trial that survives a restart.
	StartPath = "/var/lib/dast/trial.json"
	// StartProgram is a copy of DAST, because the one in use may be anywhere.
	StartProgram = "/usr/local/lib/dast/dast-return"
	startUnit    = "/etc/systemd/system/dast-return.service"
	startWants   = "/etc/systemd/system/sysinit.target.wants/dast-return.service"
	// StartArg makes StartProgram take the change back.
	StartArg = "__return"
)

// The unit runs after the disks are there and before anything reads the
// settings of the network.
const startText = `# Written by DAST and removed when the change was confirmed or taken back.
[Unit]
Description=DAST: take back a change that was not confirmed
DefaultDependencies=no
ConditionPathExists=` + StartPath + `
RequiresMountsFor=` + StartPath + ` ` + StartProgram + ` /var/log /etc
After=local-fs.target systemd-remount-fs.service
Before=sysinit.target network-pre.target netplan-configure.service systemd-networkd.service NetworkManager.service networking.service ufw.service firewalld.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=` + StartProgram + ` ` + StartArg + `
TimeoutStartSec=60

[Install]
WantedBy=sysinit.target
`

// SurvivesRestart reports whether a trial can return after a restart here.
func SurvivesRestart(f fsx.FS) bool { return f.Exists("/run/systemd/system") }

// ReturnByItself makes a change wait for a confirmation, also after a restart
// where that is possible, and says so in the plan.
func ReturnByItself(env *Env, p *Plan) {
	p.Trial, p.Restart = DefaultTrial, SurvivesRestart(env.FS)
	text := fmt.Sprintf("the old settings return by themselves after %.0f minutes unless you confirm that everything still works", p.Trial.Minutes())
	if p.Restart {
		text += ". They also return if the computer restarts before that"
	} else {
		text += ". Do not restart the computer in that time: without systemd the new settings would stay"
	}
	p.Warnings = append(p.Warnings, text)
}

func armStart(env *Env, record []byte) error {
	if !SurvivesRestart(env.FS) || env.Self == nil {
		return errors.New("the return after a restart needs systemd")
	}
	self, err := env.Self()
	if err != nil {
		return err
	}
	meta := func(mode fs.FileMode) fsx.Meta { return fsx.Meta{Mode: mode, UID: os.Geteuid(), GID: os.Getegid()} }
	for _, d := range []string{path.Dir(StartProgram), path.Dir(startWants)} {
		if err := env.FS.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	// The record comes last: without it the unit does nothing.
	return errors.Join(
		env.FS.WriteAtomic(StartProgram, self, meta(0o755)),
		env.FS.WriteAtomic(startUnit, []byte(startText), meta(0o644)),
		env.FS.WriteSymlink(startWants, startUnit, os.Geteuid(), os.Getegid()),
		env.FS.WriteAtomic(StartPath, record, meta(0o600)))
}

// disarmStart reports only whether the change is now safe from a return. What
// else stays behind does no harm.
func disarmStart(env *Env) error {
	if _, err := env.FS.Lstat(StartPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := env.FS.Remove(StartPath); err != nil {
		return err
	}
	for _, p := range []string{startWants, startUnit, StartProgram} {
		if err := env.FS.Remove(p); err != nil {
			env.Log.Warn("a file of the automatic return was not removed", "path", p, "error", err)
		}
	}
	if l, err := env.FS.ReadDir(path.Dir(StartProgram)); err == nil && len(l) == 0 {
		_ = env.FS.Remove(path.Dir(StartProgram)) // an empty directory does no harm
	}
	return nil
}

// Return takes back the change that waited for a confirmation when the
// computer went down. It runs early in the start. If that does not work, the
// usual process tries again as soon as the services run.
func Return(ctx context.Context, env *Env, reg Registry) error {
	log := env.Log.With("category", logging.Operation, "operation", "trial")
	b, err := env.FS.ReadFile(StartPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var t Trial
	if err := json.Unmarshal(b, &t); err != nil {
		return fmt.Errorf("%s is damaged: %w", StartPath, err)
	}
	unlock, err := lock(env)
	if err != nil {
		return err
	}
	defer unlock()
	err = guard(func() error { return atStart(ctx, env, reg, t) })
	if err == nil {
		log.Warn("the computer restarted before the change was confirmed, so it was taken back", "summary", t.Summary, "backup", t.Backup, "trial", t.ID)
		return disarmStart(env)
	}
	log.Error("taking back a change at the start failed; trying again when the services run", "error", err, "trial", t.ID)
	t.Deadline = 0
	if b, err = json.Marshal(t); err == nil {
		err = publish(env, b)
	}
	if err == nil {
		err = env.Watch(t.ID)
	}
	return err
}

func atStart(ctx context.Context, env *Env, reg Registry, t Trial) error {
	op, err := reg.New(t.Operation, t.Params)
	if err != nil {
		return err
	}
	s, ok := op.(Starter)
	if !ok {
		return errors.New("this change cannot be taken back while the computer starts")
	}
	if t.Backup != "" {
		if _, err := env.Backups.Restore(t.Backup); err != nil {
			return err
		}
		if diff, err := env.Backups.Diff(t.Backup); err != nil || len(diff) > 0 {
			return errors.Join(err, fmt.Errorf("%d files still differ from the backup", len(diff)))
		}
	}
	return s.AtStart(ctx, env)
}

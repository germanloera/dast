package archive

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/sshd"
)

func has(env *operation.Env, tool string) bool {
	_, err := env.Run.Look(tool)
	return err == nil
}

func running(ctx context.Context, env *operation.Env, unit string) bool {
	if !env.FS.Exists("/run/systemd/system") {
		return false
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"is-active", "--quiet", unit}})
	return err == nil
}

func aptCheck(ctx context.Context, env *operation.Env) error {
	if err := optional(ctx, env, "apt-config", "dump"); err != nil {
		return fmt.Errorf("APT does not accept its settings: %w", err)
	}
	if err := optional(ctx, env, "apt-get", "indextargets"); err != nil {
		return fmt.Errorf("APT does not accept the sources: %w", err)
	}
	return nil
}

// --- network

func networkCheck(ctx context.Context, env *operation.Env) error {
	if err := optional(ctx, env, "netplan", "generate"); err != nil {
		return fmt.Errorf("Netplan does not accept the files: %w", err)
	}
	return nil
}

func networkUse(ctx context.Context, env *operation.Env) error {
	if has(env, "netplan") && len(env.FS.Glob("/etc/netplan/*.yaml")) > 0 {
		return run(ctx, env, "netplan", "apply")
	}
	var errs []error
	if running(ctx, env, "systemd-networkd.service") {
		errs = append(errs, run(ctx, env, "networkctl", "reload"))
	}
	if running(ctx, env, "NetworkManager.service") {
		errs = append(errs, run(ctx, env, "nmcli", "connection", "reload"))
	}
	return errors.Join(errs...)
}

// --- firewall

var ufwOn = regexp.MustCompile(`(?m)^ENABLED=yes`)

func wallCheck(ctx context.Context, env *operation.Env) error {
	if running(ctx, env, "firewalld.service") {
		if err := run(ctx, env, "firewall-cmd", "--check-config"); err != nil {
			return fmt.Errorf("firewalld does not accept the settings: %w", err)
		}
	}
	if has(env, "nft") && env.FS.Exists("/etc/nftables.conf") {
		if err := run(ctx, env, "nft", "-c", "-f", "/etc/nftables.conf"); err != nil {
			return fmt.Errorf("nftables does not accept its file: %w", err)
		}
	}
	return nil
}

func wallUse(ctx context.Context, env *operation.Env) error {
	var errs []error
	if has(env, "ufw") {
		r, err := env.Run.Run(ctx, execx.Cmd{Name: "ufw", Args: []string{"status"}, Env: []string{"LC_ALL=C"}})
		on, want := strings.Contains(r.Stdout, "Status: active"), ufwOn.MatchString(env.FS.ReadString("/etc/ufw/ufw.conf"))
		switch {
		case err != nil:
		case want && on:
			err = run(ctx, env, "ufw", "reload")
		case want:
			err = run(ctx, env, "ufw", "--force", "enable")
		case on:
			err = run(ctx, env, "ufw", "--force", "disable")
		}
		errs = append(errs, err)
	}
	if running(ctx, env, "firewalld.service") {
		errs = append(errs, run(ctx, env, "firewall-cmd", "--reload"))
	}
	return errors.Join(errs...)
}

// --- the others

func sshUse(ctx context.Context, env *operation.Env) error {
	if !has(env, "sshd") {
		return nil
	}
	return sshd.Reload(ctx, env)
}

func policyCheck(ctx context.Context, env *operation.Env) error {
	if err := optional(ctx, env, "visudo", "-c", "-q"); err != nil {
		return fmt.Errorf("sudo does not accept its rules: %w", err)
	}
	return nil
}

func dockerCheck(ctx context.Context, env *operation.Env) error {
	const f = "/etc/docker/daemon.json"
	if !env.FS.Exists(f) {
		return nil
	}
	if err := optional(ctx, env, "dockerd", "--validate", "--config-file", f); err != nil {
		return fmt.Errorf("Docker does not accept the settings: %w", err)
	}
	return nil
}

func cockpitCheck(_ context.Context, env *operation.Env) error { return cockpit.CheckDropIn(env) }

func cockpitUse(ctx context.Context, env *operation.Env) error {
	if !env.FS.Exists("/run/systemd/system") || !env.FS.Exists("/usr/lib/systemd/system/cockpit.socket") {
		return nil
	}
	if err := run(ctx, env, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if !running(ctx, env, "cockpit.socket") {
		return nil
	}
	if err := run(ctx, env, "systemctl", "restart", "cockpit.socket"); err != nil {
		return fmt.Errorf("Cockpit cannot open its port with these settings: %w", err)
	}
	return run(ctx, env, "systemctl", "try-restart", "cockpit.service")
}

func dconfUse(ctx context.Context, env *operation.Env) error {
	return optional(ctx, env, "dconf", "update")
}

func managerCheck(_ context.Context, env *operation.Env) error {
	const f = "/etc/X11/default-display-manager"
	if p := env.FS.ReadString(f); p != "" && !env.FS.Exists(p) {
		return fmt.Errorf("the login screen %s is not installed here. Install it first", clean(p))
	}
	return nil
}

func mountCheck(ctx context.Context, env *operation.Env) error {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "findmnt", Args: []string{"--verify"}, Env: []string{"LC_ALL=C"}})
	if execx.IsMissing(err) {
		return nil
	}
	if err != nil {
		l := strings.Split(strings.TrimSpace(r.Stdout), "\n")
		l = slices.DeleteFunc(l, func(s string) bool { return !strings.Contains(s, "[E]") && !strings.Contains(s, "parse error") })
		return fmt.Errorf("the list of mounted disks has errors: %s (%w)", clean(strings.Join(l, "; ")), err)
	}
	return nil
}

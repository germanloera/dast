package detection

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/guard"
)

// Security collects basic facts. It is not an audit and gives no rating.
type Security struct {
	SSHServer         string            `json:"ssh_server"`
	SSHSettings       map[string]string `json:"ssh_settings,omitempty"`
	AppArmor          string            `json:"apparmor"`
	SELinux           string            `json:"selinux"`
	SecureBoot        string            `json:"secure_boot"`
	AutomaticUpdates  string            `json:"automatic_updates"`
	RebootRequired    bool              `json:"reboot_required"`
	SudoInstalled     bool              `json:"sudo_installed"`
	BruteForceService string            `json:"brute_force_service"`
}

func probeSecurity(ctx context.Context, h *Host) (Security, Check) {
	c := Check{Status: OK}
	s := Security{SSHServer: "not installed", AppArmor: "not loaded", SELinux: "not loaded", SecureBoot: "unknown",
		AutomaticUpdates: "not configured", SudoInstalled: h.HasTool("sudo"), BruteForceService: "not installed",
		RebootRequired: h.FS.Exists("/run/reboot-required") || h.FS.Exists("/var/run/reboot-required")}

	units, note := h.units(ctx, unitQuery{"ssh", "sshd"}, unitQuery{"ssh.socket", ""}, unitQuery{"fail2ban", "fail2ban-server"})
	if note != "" {
		c.note("%s", note)
	}
	if h.HasTool("sshd") {
		s.SSHServer = "stopped"
		if units["ssh"].Active {
			s.SSHServer = "running"
		} else if units["ssh.socket"].Active {
			s.SSHServer = "starts on demand"
		} else if note != "" {
			s.SSHServer = "installed, state unknown"
		}
		// Defaults of OpenSSH as packaged by Debian and Ubuntu.
		defaults := map[string]string{"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "pubkeyauthentication": "yes", "port": "22"}
		set := map[string]string{}
		if s.SSHSettings = h.effectiveSSH(ctx, defaults); s.SSHSettings != nil {
			c.note("SSH settings are those of the SSH server itself; rules for single users or networks may differ")
		} else if err := h.sshSettings("/etc/ssh/sshd_config", set, 0); err != nil {
			c.fail("sshd_config", err)
		} else {
			s.SSHSettings = map[string]string{}
			for k, def := range defaults {
				if v, ok := set[k]; ok {
					s.SSHSettings[k] = v
				} else {
					s.SSHSettings[k] = def + " (default)"
				}
			}
			c.note("SSH settings come from the configuration files; Match blocks are not evaluated")
		}
	}
	switch h.FS.ReadString("/sys/module/apparmor/parameters/enabled") {
	case "Y":
		s.AppArmor = "enabled"
	case "N":
		s.AppArmor = "disabled"
	}
	switch h.FS.ReadString("/sys/fs/selinux/enforce") {
	case "1":
		s.SELinux = "enforcing"
	case "0":
		s.SELinux = "permissive"
	}
	if !h.FS.Exists("/sys/firmware/efi") {
		s.SecureBoot = "not available (no UEFI)"
	} else if v := h.FS.Glob("/sys/firmware/efi/efivars/SecureBoot-*"); len(v) == 1 {
		// Four attribute bytes followed by the value.
		if b, err := h.FS.ReadFile(v[0]); err == nil && len(b) == 5 {
			s.SecureBoot = "disabled"
			if b[4] == 1 {
				s.SecureBoot = "enabled"
			}
		}
	}
	s.AutomaticUpdates = AutomaticUpdates(h.FS)
	if g, err := guard.Ask(h.FS); err == nil && g.Active {
		s.BruteForceService = "DAST protection running"
	} else if err == nil {
		s.BruteForceService = "DAST protection not working"
	} else if h.FS.Exists(guard.Program) {
		s.BruteForceService = "DAST protection installed, not running"
	}
	if u := units["fail2ban"]; u.Active && s.BruteForceService == "DAST protection running" {
		s.BruteForceService += ", fail2ban running"
	} else if u.Active {
		s.BruteForceService = "fail2ban running"
	} else if u.Installed && s.BruteForceService == "not installed" {
		s.BruteForceService = "fail2ban installed, not running"
	}
	return s, c
}

// AutomaticUpdates tells whether security updates are installed by themselves:
// "enabled", "installed, not enabled" or "not configured".
func AutomaticUpdates(f fsx.FS) string {
	state := "not configured"
	if f.Exists("/usr/bin/unattended-upgrade") || f.Exists("/usr/bin/unattended-upgrades") {
		state = "installed, not enabled"
		for _, p := range f.Glob("/etc/apt/apt.conf.d/*") {
			for _, l := range strings.Split(f.ReadString(p), "\n") {
				w := strings.Fields(strings.NewReplacer(`"`, " ", ";", " ").Replace(l))
				if len(w) == 2 && w[0] == "APT::Periodic::Unattended-Upgrade" { // later files win
					state = "enabled"
					if w[1] == "0" {
						state = "installed, not enabled"
					}
				}
			}
		}
	}
	return state
}

// sshSettings collects global options. As in sshd, the first value wins and
// Include is expanded in place.
func (h *Host) sshSettings(p string, set map[string]string, depth int) error {
	if depth > 8 {
		return errors.New("includes are nested too deeply")
	}
	b, err := h.FS.ReadFile(p)
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(strings.Replace(l, "=", " ", 1))
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch k := strings.ToLower(f[0]); k {
		case "match":
			return nil
		case "include":
			for _, g := range f[1:] {
				if !path.IsAbs(g) {
					g = "/etc/ssh/" + g
				}
				for _, q := range h.FS.Glob(g) {
					if err := h.sshSettings(q, set, depth+1); err != nil && !errors.Is(err, fs.ErrNotExist) {
						return err
					}
				}
			}
		default:
			if _, ok := set[k]; !ok {
				set[k] = strings.Trim(f[1], `"`)
			}
		}
	}
	return nil
}

// effectiveSSH asks the server for its settings. It answers only to root, and
// returns nil if it does not answer.
func (h *Host) effectiveSSH(ctx context.Context, keys map[string]string) map[string]string {
	r, err := h.Run.Run(ctx, execx.Cmd{Name: "sshd", Args: []string{"-T"}})
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, l := range strings.Split(r.Stdout, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if _, ok := keys[k]; !ok {
			continue
		}
		if v == "without-password" { // the old name of the same value
			v = "prohibit-password"
		}
		if out[k] != "" { // several ports
			v = out[k] + " " + v
		}
		out[k] = v
	}
	if len(out) < len(keys) {
		return nil
	}
	return out
}

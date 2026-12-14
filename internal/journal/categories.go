// Package journal reads the messages of the whole computer, sorted into
// categories: from systemd's journal where there is one, else from text files.
package journal

import (
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// IDs of the categories.
const (
	System   = "system"
	Kernel   = "kernel"
	Services = "services"
	APT      = "apt"
	Docker   = "docker"
	Libvirt  = "libvirt"
	Machines = "machines"
	Network  = "network"
	Firewall = "firewall"
	Security = "security"
	SSH      = "ssh"
	SCP      = "scp"
	Hardware = "hardware"
	Desktops = "desktops"
	Managers = "managers"
	Sessions = "sessions"
	Cockpit  = "cockpit"
)

// source is a part of the journal.
type source struct {
	// match are the conditions of journalctl. "+" separates alternatives.
	match []string
	// only keeps the messages that fit.
	only *regexp.Regexp
}

// text is a set of log files.
type text struct {
	glob string
	only *regexp.Regexp
	// always reads the file also where there is a journal, because the
	// program writes nothing there.
	always bool
}

// Category is a kind of messages.
type Category struct {
	ID, Label, Help string

	journal []source
	texts   []text
	// programs of which one has to be there, files likewise. None means that
	// every system has such messages.
	programs, files []string
	what            string
	note            string // always told with the messages
}

// units selects what services write, and what systemd says about them.
func units(names ...string) source {
	own, about := []string{}, []string{"_PID=1"}
	for _, n := range names {
		if !strings.Contains(n, ".") {
			n += ".service"
		}
		own, about = append(own, "_SYSTEMD_UNIT="+n), append(about, "UNIT="+n)
	}
	return source{match: append(append(own, "+"), about...)}
}

// programs selects by the name of the program, which the kernel cuts after 15
// characters.
func programs(names ...string) source {
	var m []string
	for _, n := range names {
		m = append(m, "_COMM="+n[:min(len(n), 15)])
	}
	return source{match: m}
}

func expr(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

// byName finds lines of text files by the program that wrote them.
func byName(names ...string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:\S+|[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}) \S+ (?:` + strings.Join(names, "|") + `)(?:\[[0-9]+\])?:`)
}

const (
	kernelTransport = "_TRANSPORT=kernel"
	wallPattern     = `\[UFW [A-Z ]+\]|_(?:REJECT|DROP|DENIED): |dast_guard|nf_tables|nf_conntrack`
	partsPattern    = `\b(?:usb|pci|pcieport|nvme|ata[0-9]|scsi|sd[a-z]|mce|edac|thermal|acpi|iommu|dmar|firmware|bluetooth|drm|nvidia|amdgpu|i915|nouveau|iwlwifi|r8169|e1000e?|igb|snd_[a-z_]+|hid|input|battery|i2c|tpm)\b|hardware error|machine check|i/o error|medium error|temperature`
	copyPattern     = `subsystem request for sftp|sftp-server|internal-sftp|\bscp\b|starting session: subsystem 'sftp'`
)

var syslog = []string{"/var/log/syslog", "/var/log/messages"}

func inSyslog(only *regexp.Regexp) (out []text) {
	for _, p := range syslog {
		out = append(out, text{glob: p, only: only})
	}
	return
}

// Categories in the order of the menu.
var Categories = []Category{
	{ID: System, Label: "System", Help: "everything", journal: []source{{}}, texts: inSyslog(nil)},
	{ID: Kernel, Label: "Kernel", journal: []source{{match: []string{kernelTransport}}}, texts: append([]text{{glob: "/var/log/kern.log"}}, inSyslog(byName("kernel"))...)},
	{ID: Services, Label: "Services", Help: "what was started, stopped or failed", journal: []source{{match: []string{"_PID=1"}}},
		texts: append([]text{{glob: "/var/log/boot"}, {glob: "/var/log/daemon.log"}}, inSyslog(byName("systemd", "init", "cron", "CRON", "rc"))...)},
	{ID: APT, Label: "APT", Help: "installed, updated and removed packages", journal: []source{units("apt-daily", "apt-daily-upgrade", "unattended-upgrades", "packagekit")},
		texts:    []text{{glob: "/var/log/apt/history.log", always: true}, {glob: "/var/log/apt/term.log", always: true}, {glob: "/var/log/dpkg.log", always: true}, {glob: "/var/log/unattended-upgrades/unattended-upgrades.log", always: true}},
		programs: []string{"apt-get"}, what: "APT"},
	{ID: Docker, Label: "Docker", Help: "the service; messages of containers are in Docker Management", journal: []source{units("docker", "docker.socket", "containerd")},
		texts: append([]text{{glob: "/var/log/docker.log"}}, inSyslog(byName("dockerd", "containerd"))...), programs: []string{"dockerd"}, what: "Docker"},
	{ID: Libvirt, Label: "libvirt", journal: []source{units("libvirtd", "libvirtd.socket", "virtqemud", "virtnetworkd", "virtstoraged", "virtlogd", "virtlockd", "virtproxyd", "libvirt-dbus")},
		texts: append([]text{{glob: "/var/log/libvirt/libvirtd.log", always: true}}, inSyslog(byName("libvirtd", "virtqemud", "virtlogd"))...), programs: []string{"libvirtd", "virtqemud"}, what: "libvirt"},
	{ID: Machines, Label: "Virtual machines", journal: []source{units("systemd-machined", "libvirt-guests"), {match: []string{"_PID=1"}, only: expr(`machine-qemu|virtual machine`)}},
		texts: []text{{glob: "/var/log/libvirt/qemu/*.log", always: true}}, programs: []string{"libvirtd", "virtqemud"}, what: "libvirt"},
	{ID: Network, Label: "Network", journal: []source{units("NetworkManager", "NetworkManager-dispatcher", "NetworkManager-wait-online", "systemd-networkd", "systemd-networkd-wait-online", "systemd-resolved", "networking", "wpa_supplicant", "iwd", "ModemManager", "netplan-configure"),
		programs("dhclient", "dhcpcd", "ifup", "ifdown")}, texts: inSyslog(byName("NetworkManager", "dhclient", "dhcpcd", "ifup", "ifdown", "wpa_supplicant", "ModemManager", "avahi-daemon"))},
	{ID: Firewall, Label: "Firewall", Help: "refused connections, and the programs that make the rules", journal: []source{{match: []string{kernelTransport}, only: expr(wallPattern)}, units("ufw", "firewalld", "nftables", "netfilter-persistent", "dast-guard")},
		texts:    append([]text{{glob: "/var/log/ufw.log"}, {glob: "/var/log/firewalld", always: true}, {glob: "/var/log/kern.log", only: expr(wallPattern)}}, inSyslog(expr(wallPattern))...),
		programs: []string{"ufw", "firewall-cmd", "nft", "iptables"}, what: "a firewall"},
	{ID: Security, Label: "Security", Help: "logins, sudo, blocked programs", journal: []source{{match: []string{"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10", "+", "_TRANSPORT=audit"}}, units("dast-guard", "fail2ban", "apparmor", "polkit")},
		texts: []text{{glob: "/var/log/auth.log"}, {glob: "/var/log/secure"}, {glob: "/var/log/fail2ban.log", always: true}, {glob: "/var/log/kern.log", only: expr(`apparmor|audit`)}}},
	{ID: SSH, Label: "SSH", journal: []source{programs("sshd", "sshd-session", "sshd-auth"), units("ssh", "ssh.socket")},
		texts: []text{{glob: "/var/log/auth.log", only: byName(`sshd(?:-session|-auth)?`)}, {glob: "/var/log/secure", only: byName(`sshd(?:-session|-auth)?`)}}, programs: []string{"sshd"}, what: "the SSH server"},
	{ID: SCP, Label: "SCP", Help: "copies over SSH to and from this computer", journal: []source{{match: []string{"_COMM=sshd", "_COMM=sshd-session", "_COMM=sftp-server"}, only: expr(copyPattern)}},
		texts: []text{{glob: "/var/log/auth.log", only: expr(copyPattern)}, {glob: "/var/log/secure", only: expr(copyPattern)}}, programs: []string{"sshd"}, what: "the SSH server",
		note: "the SSH server notes copies from other computers only with the setting LogLevel VERBOSE; the logins for them are under SSH. Your own copies with DAST are always here"},
	{ID: Hardware, Label: "Hardware", journal: []source{{match: []string{kernelTransport}, only: expr(partsPattern)}, units("systemd-udevd", "bluetooth", "cups", "upower", "fwupd", "smartmontools", "smartd", "mdmonitor", "thermald", "bolt")},
		texts: append([]text{{glob: "/var/log/kern.log", only: expr(partsPattern)}}, inSyslog(byName("udevd", "systemd-udevd", "smartd", "mdadm", "cupsd", "bluetoothd"))...)},
	{ID: Desktops, Label: "Desktop environments", journal: []source{programs("gnome-shell", "gnome-control-center", "nautilus", "plasmashell", "kwin_x11", "kwin_wayland", "kded5", "kded6", "krunner", "xfce4-panel", "xfdesktop", "xfwm4", "xfsettingsd", "thunar", "Thunar",
		"cinnamon", "nemo", "nemo-desktop", "mate-panel", "marco", "caja", "lxqt-panel", "pcmanfm-qt", "lxpanel", "pcmanfm", "openbox", "labwc", "budgie-panel", "budgie-wm", "budgie-desktop")},
		files: []string{"/usr/share/xsessions/*.desktop", "/usr/share/wayland-sessions/*.desktop"}, what: "a desktop"},
	{ID: Managers, Label: "Display managers", journal: []source{units("display-manager", "gdm", "gdm3", "sddm", "lightdm", "lxdm", "xdm", "greetd"), programs("gdm3", "gdm-session-worker", "gdm-x-session", "gdm-wayland-session", "sddm", "sddm-helper", "sddm-greeter", "sddm-greeter-qt6", "lightdm", "lightdm-gtk-greeter", "slick-greeter", "lxdm")},
		texts:    []text{{glob: "/var/log/lightdm/*.log", always: true}, {glob: "/var/log/sddm.log", always: true}, {glob: "/var/log/gdm3/*.log", always: true}, {glob: "/var/log/lxdm.log", always: true}, {glob: "/var/log/xdm.log", always: true}},
		programs: []string{"gdm3", "gdm", "sddm", "lightdm", "lxdm", "xdm", "wdm", "slim", "greetd"}, what: "a login manager"},
	{ID: Sessions, Label: "Graphical sessions", Help: "their start and end, and the display server", journal: []source{units("systemd-logind"), programs("Xorg", "Xwayland", "gnome-session-binary", "gnome-session-init-worker", "gnome-session-service", "ksmserver", "startplasma-wayland", "startplasma-x11", "xfce4-session", "lxqt-session", "mate-session", "cinnamon-session", "cinnamon-session-binary", "lxsession", "budgie-session")},
		texts: []text{{glob: "/var/log/Xorg.*.log", always: true}}, files: []string{"/usr/share/xsessions/*.desktop", "/usr/share/wayland-sessions/*.desktop"}, what: "a desktop"},
	{ID: Cockpit, Label: "Cockpit", journal: []source{units("cockpit", "cockpit.socket", "cockpit-wsinstance-http", "cockpit-wsinstance-https-factory.socket"), programs("cockpit-tls", "cockpit-ws", "cockpit-session", "cockpit-bridge", "cockpit-certificate-ensure")},
		files: []string{"/usr/lib/systemd/system/cockpit.socket", "/lib/systemd/system/cockpit.socket"}, what: "Cockpit"},
}

// Find returns a category.
func Find(id string) (Category, bool) {
	i := slices.IndexFunc(Categories, func(c Category) bool { return c.ID == id })
	if i < 0 {
		return Category{}, false
	}
	return Categories[i], true
}

// Missing says what is not installed, or "". Older messages can still be there.
func (c Category) Missing(f fsx.FS, run execx.Runner) string {
	if c.what == "" {
		return ""
	}
	for _, p := range c.programs {
		if _, err := run.Look(p); err == nil {
			return ""
		}
	}
	for _, g := range c.files {
		if len(f.Glob(g)) > 0 {
			return ""
		}
	}
	if w, ok := strings.CutPrefix(c.what, "a "); ok {
		return "no " + w + " is installed on this computer"
	}
	return c.what + " is not installed on this computer"
}

// hasJournal tells where the messages are.
func hasJournal(env *operation.Env) bool {
	_, err := env.Run.Look("journalctl")
	return err == nil && env.FS.Exists("/run/systemd/journal/socket")
}

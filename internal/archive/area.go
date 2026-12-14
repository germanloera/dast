package archive

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// Area is a part of the configuration.
type Area struct {
	ID, Label, Help string
	// files are patterns of paths; /** at the end stands for everything below.
	files []string
	// home are patterns below the home directories.
	home []string
	// links may also lead to these.
	links []string
	// skip are patterns of files that other programs write all the time.
	skip []string
	// secret are patterns of files that are secret as a whole.
	secret []string
	// more finds files whose place is not known before, and belongs checks
	// such a path again when it comes out of an archive.
	more    func(context.Context, *operation.Env) ([]string, []string, error)
	belongs func(string) bool
	// data makes what does not come from files.
	data    func(ctx context.Context, env *operation.Env, secrets bool) (map[string][]byte, []string, error)
	dataRE  *regexp.Regexp
	private *regexp.Regexp // data that is secret
	use     use
}

// areas in the order of the screens.
var areas = []Area{
	{ID: "dast", Label: "Settings of DAST", Help: "also the rules of the brute force protection", files: []string{"/etc/dast/*"}, home: []string{".config/dast/config.json"}},
	{ID: "profiles", Label: "Patterns and desktop profiles of DAST", files: []string{"/etc/dast/patterns/**", "/var/lib/dast/desktops.json"}, home: []string{".config/dast/patterns/*"}},
	{ID: "apt", Label: "Package sources (APT)", Help: "repositories, their keys, and pinning", files: []string{"/etc/apt/**"}, secret: []string{"/etc/apt/auth.conf", "/etc/apt/auth.conf.d/*"},
		skip: []string{"/etc/apt/*~", "/etc/apt/sources.list.d/*.save"}, more: signingKeys, belongs: func(p string) bool { return match("/usr/share/keyrings/*", p) }, use: use{same: true, check: aptCheck}},
	{ID: "network", Label: "Network", files: []string{"/etc/network/interfaces", "/etc/network/interfaces.d/*", "/etc/netplan/*", "/etc/systemd/network/**", "/etc/NetworkManager/system-connections/*", "/etc/NetworkManager/conf.d/*", "/etc/NetworkManager/NetworkManager.conf",
		"/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/etc/systemd/resolved.conf", "/etc/systemd/resolved.conf.d/*", "/etc/wpa_supplicant/*.conf"},
		links: []string{"/run/systemd/resolve/*", "/run/NetworkManager/*", "/usr/lib/systemd/resolv.conf"}, use: use{own: true, trial: true, note: "the name of the computer, and connections of ifupdown and NetworkManager that are in use, change at the next start", check: networkCheck, apply: networkUse}},
	{ID: "firewall", Label: "Firewall", files: []string{"/etc/ufw/**", "/etc/default/ufw", "/etc/firewalld/**", "/etc/nftables.conf", "/etc/nftables.d/*"}, use: use{trial: true, note: "/etc/nftables.conf is checked, and counts from the next start of the computer", check: wallCheck, apply: wallUse}},
	{ID: "ssh", Label: "SSH server", files: []string{"/etc/ssh/**", "/etc/systemd/system/ssh.socket.d/*", "/etc/systemd/system/ssh.service.d/*"}, secret: []string{"/etc/ssh/ssh_host_*_key"}, use: use{trial: true, apply: sshUse}},
	{ID: "policies", Label: "Security policies", Help: "sudo, PAM, limits, kernel settings, AppArmor, fail2ban", files: []string{"/etc/sudoers", "/etc/sudoers.d/*", "/etc/pam.d/*", "/etc/security/**", "/etc/login.defs", "/etc/sysctl.conf", "/etc/sysctl.d/*",
		"/etc/apparmor.d/local/*", "/etc/fail2ban/*.local", "/etc/fail2ban/jail.d/*", "/etc/polkit-1/rules.d/*"}, secret: []string{"/etc/security/opasswd"}, links: []string{"/etc/sysctl.conf", "/usr/lib/sysctl.d/*"}, use: use{trial: true, note: "kernel settings, AppArmor and fail2ban use their files when they start again", check: policyCheck}},
	{ID: "users", Label: "Users and groups", Help: "accounts of people; missing ones can be added again", data: accounts, dataRE: regexp.MustCompile(`^users\.json$`)},
	{ID: "docker", Label: "Docker", Help: "settings of the service", files: []string{"/etc/docker/**", "/etc/default/docker", "/etc/systemd/system/docker.service.d/*", "/etc/systemd/system/docker.socket.d/*", "/etc/containerd/config.toml"}, secret: []string{"/etc/docker/key.json", "/etc/docker/*.pem", "/etc/docker/certs.d/*/*.key"},
		use: use{note: "Docker uses the settings when it is started again, which stops containers for a moment", check: dockerCheck, reload: true}},
	{ID: "compose", Label: "Projects of Docker Compose", Help: "the files of projects that Docker knows", more: projects, belongs: composeFile, secret: []string{"**/.env"}},
	{ID: "libvirt", Label: "libvirt", Help: "settings of the service, networks and storage pools", files: []string{"/etc/libvirt/*.conf", "/etc/libvirt/hooks/**", "/etc/default/libvirt-guests", "/etc/default/libvirtd"}, data: libvirtData("net", "pool"), dataRE: regexp.MustCompile(`^(net|pool)/` + xmlName + `$`),
		use: use{note: "libvirt uses changed settings of the service when it is started again"}},
	{ID: "machines", Label: "Virtual machines", Help: "their definitions, without the disks", data: libvirtData("machine"), dataRE: regexp.MustCompile(`^machine/` + xmlName + `$`)},
	{ID: "disks", Label: "Disks of virtual machines", Help: "only a list of the backups made under Virtualization", data: disks, dataRE: regexp.MustCompile(`^disks\.json$`), use: use{none: "the disks themselves are in the backups made under Virtualization, and are restored there"}},
	{ID: "cockpit", Label: "Cockpit", files: []string{"/etc/cockpit/**", "/etc/systemd/system/cockpit.socket.d/*"}, secret: []string{"/etc/cockpit/ws-certs.d/*.key"}, use: use{keep: []string{cockpit.Drop}, check: cockpitCheck, apply: cockpitUse}},
	{ID: "desktop", Label: "Desktop settings for everybody", files: []string{"/etc/dconf/**", "/etc/xdg/autostart/*", "/etc/xdg/kdeglobals", "/etc/xdg/kwinrc", "/etc/xdg/xfce4/**", "/etc/xdg/labwc/*", "/etc/default/keyboard", "/etc/default/locale", "/etc/locale.conf"}, links: []string{"/etc/default/locale"},
		use: use{apply: dconfUse}},
	{ID: "managers", Label: "Login screens", files: []string{"/etc/gdm3/**", "/etc/lightdm/**", "/etc/sddm.conf", "/etc/sddm.conf.d/*", "/etc/greetd/*", "/etc/X11/default-display-manager"}, use: use{note: "the login screen uses the settings at the next start of the computer", check: managerCheck}},
	{ID: "sessions", Label: "Desktop settings of the users", files: []string{"/var/lib/AccountsService/users/*"}, home: []string{".dmrc", ".xinitrc", ".xsession", ".xprofile", ".config/kdeglobals", ".config/kwinrc", ".config/plasmarc", ".config/plasma-org.kde.plasma.desktop-appletsrc",
		".config/kglobalshortcutsrc", ".config/mimeapps.list", ".config/user-dirs.dirs", ".config/monitors.xml", ".config/dconf/user", ".config/autostart/*.desktop", ".config/xfce4/xfconf/xfce-perchannel-xml/*.xml", ".config/hypr/*.conf", ".config/sway/config", ".config/i3/config", ".config/labwc/*"},
		use: use{note: "users should be logged out. A running session writes its own settings over the restored ones"}},
	{ID: "mounts", Label: "Mounted disks", files: []string{"/etc/fstab", "/etc/crypttab"}, use: use{own: true, note: "the disks are mounted like this at the next start of the computer", check: mountCheck, reload: true}},
}

const xmlName = `[A-Za-z0-9_.+-][A-Za-z0-9_.+ -]{0,99}\.xml`

// Restorable tells whether a restore does anything for the area.
func (a Area) Restorable() bool { return a.use.none == "" }

// All lists the areas.
func All() []Area { return areas }

func find(id string) *Area {
	for i := range areas {
		if areas[i].ID == id {
			return &areas[i]
		}
	}
	return nil
}

// match compares a path with a pattern.
func match(pattern, p string) bool {
	if root, ok := strings.CutPrefix(pattern, "**/"); ok {
		return path.Base(p) == root
	}
	if root, ok := strings.CutSuffix(pattern, "/**"); ok {
		return strings.HasPrefix(p, root+"/")
	}
	ok, _ := path.Match(pattern, p)
	return ok
}

func anyOf(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(x string) bool { return match(x, p) })
}

// inHome splits a path into the home directory and the rest. Only homes below
// /home count, and root's own.
func inHome(p string) (dir, rest string, ok bool) {
	if r, is := strings.CutPrefix(p, "/root/"); is {
		return "/root", r, true
	}
	if r, is := strings.CutPrefix(p, "/home/"); is {
		if u, r, is := strings.Cut(r, "/"); is && u != "" {
			return "/home/" + u, r, true
		}
	}
	return "", "", false
}

// has tells whether a path belongs to the area.
func (a *Area) has(p string) bool {
	if anyOf(a.files, p) || a.belongs != nil && a.belongs(p) {
		return !anyOf(a.skip, p)
	}
	_, rest, ok := inHome(p)
	return ok && anyOf(a.home, rest)
}

func (a *Area) holds(name string) bool { return a.dataRE != nil && a.dataRE.MatchString(name) }

// leads tells whether a link stays within the area.
func (a *Area) leads(p, target string) bool {
	if target == "" {
		return false
	}
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(p), target)
	}
	target = path.Clean(target)
	_, _, user := inHome(target)
	return !user && (anyOf(a.files, target) || anyOf(a.links, target))
}

// hidden finds contents that nobody should read by accident. It is better to
// leave out one file too many.
var hidden = []*regexp.Regexp{
	regexp.MustCompile(`(?im)^\s*(?:-\s+|export\s+|<)?["']?[\w./-]*(?:passw(?:or)?d|passphrase|secret|psk|token|private[-_]?key|api[-_]?key|access[-_]?key|wep-key[0-9]?|credentials?)["']?\s*[:=]\s*["']?[^\s"'#]`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`),
	regexp.MustCompile(`://[^/\s:@"']+:[^@/\s"']+@`),
	regexp.MustCompile(`(?i)\bpasswd=['"]`),
}

func (a *Area) isSecret(p string, b []byte) bool {
	if anyOf(a.secret, p) {
		return true
	}
	// These are known by name, except where the content decides.
	if backup.Sensitive(p) && !match("/etc/netplan/*", p) && !match("/etc/NetworkManager/system-connections/*", p) && !match("/etc/wpa_supplicant/*", p) {
		return true
	}
	return slices.ContainsFunc(hidden, func(r *regexp.Regexp) bool { return r.Match(b) })
}

// --- collecting

type collector struct {
	env     *operation.Env
	db      *users.DB
	secrets bool
	out     Archive
	total   int64
}

// Collect reads areas. Nothing is written.
func Collect(ctx context.Context, env *operation.Env, ids []string, secrets bool) (Archive, error) {
	db, err := users.Load(env.FS)
	if err != nil {
		return Archive{}, err
	}
	c := &collector{env: env, db: db, secrets: secrets, out: Archive{Content: map[string][]byte{}}}
	c.out.Secrets = secrets
	for i := range areas {
		a := &areas[i]
		if !slices.Contains(ids, a.ID) {
			continue
		}
		if err := c.area(ctx, a); err != nil {
			return Archive{}, fmt.Errorf("%s: %w", a.Label, err)
		}
	}
	slices.SortStableFunc(c.out.Entries, func(a, b Entry) int { return cmp.Compare(a.name(), b.name()) })
	return c.out, nil
}

func (c *collector) area(ctx context.Context, a *Area) error {
	p := Part{Area: a.ID}
	var paths []string
	for _, x := range a.files {
		l, err := expand(c.env.FS, x)
		if err != nil {
			return err
		}
		paths = append(paths, l...)
	}
	if a.more != nil {
		l, notes, err := a.more(ctx, c.env)
		if err != nil {
			return err
		}
		paths, p.Notes = append(paths, l...), append(p.Notes, notes...)
	}
	if len(a.home) > 0 {
		for _, u := range c.db.Users {
			if _, _, ok := inHome(u.Home + "/x"); !ok || u.System && u.Name != "root" {
				if !u.System {
					p.Notes = append(p.Notes, "the home directory of "+clean(u.Name)+" is not below /home and was not searched")
				}
				continue
			}
			for _, x := range a.home {
				paths = append(paths, c.env.FS.Glob(u.Home+"/"+x)...)
			}
		}
	}
	slices.Sort(paths)
	for _, f := range slices.Compact(paths) {
		if !a.has(f) {
			continue
		}
		if err := c.file(a, &p, f); err != nil {
			return err
		}
	}
	if a.data != nil {
		m, notes, err := a.data(ctx, c.env, c.secrets)
		if err != nil {
			return err
		}
		p.Notes = append(p.Notes, notes...)
		for n, b := range m {
			e := Entry{Area: a.ID, Path: n, Kind: Data, Mode: 0o600, Size: int64(len(b)), SHA256: sum(b), Secret: c.secrets}
			if !a.holds(n) {
				p.Notes = append(p.Notes, clean(n)+" has a name that cannot be saved")
				continue
			}
			if err := c.add(&p, e, b); err != nil {
				return err
			}
		}
	}
	slices.Sort(p.Left)
	slices.Sort(p.Notes)
	p.Notes = slices.Compact(p.Notes)
	c.out.Parts = append(c.out.Parts, p)
	return nil
}

func (c *collector) add(p *Part, e Entry, b []byte) error {
	if c.total += e.Size; c.total > maxTotal || len(c.out.Entries) >= maxEntries {
		return errors.New("there is too much for a backup of settings. Leave out an area, and save large files in another way")
	}
	p.Files++
	c.out.Entries = append(c.out.Entries, e)
	c.out.Content[e.name()] = b
	return nil
}

func (c *collector) file(a *Area, p *Part, f string) error {
	if !plain(f, 1000) {
		p.Notes = append(p.Notes, clean(f)+" has a name that cannot be saved")
		return nil
	}
	b, st, err := read(c.env.FS, f)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil // gone since it was listed
	case errors.Is(err, errSpecial):
		p.Notes = append(p.Notes, f+" is not an ordinary file and was left out")
		return nil
	case errors.Is(err, errLarge):
		p.Notes = append(p.Notes, f+" is larger than 16 MiB and was left out")
		return nil
	case err != nil:
		return err
	}
	e := Entry{Area: a.ID, Path: f, Kind: File, Mode: uint32(st.Mode().Perm()), Size: int64(len(b)), SHA256: sum(b)}
	e.Owner, e.Group = c.names(st)
	if st.Mode()&fs.ModeSymlink != 0 {
		e.Kind, e.Target, e.Size, e.SHA256, e.Mode = Symlink, string(b), 0, "", 0o777
		b = nil
		if _, _, user := inHome(f); user || !a.leads(f, e.Target) || !plain(e.Target, 1000) {
			p.Notes = append(p.Notes, f+" is a link to "+clean(e.Target)+" and was left out")
			return nil
		}
	} else if e.Secret = a.isSecret(f, b); e.Secret && !c.secrets {
		p.Left = append(p.Left, f)
		return nil
	}
	return c.add(p, e, b)
}

func (c *collector) names(st fs.FileInfo) (user, group string) {
	x := st.Sys().(*syscall.Stat_t)
	user, group = fmt.Sprint(x.Uid), fmt.Sprint(x.Gid)
	for _, u := range c.db.Users {
		if u.UID == int(x.Uid) && ownerRE.MatchString(u.Name) {
			user = u.Name
			break
		}
	}
	for _, g := range c.db.Groups {
		if g.GID == int(x.Gid) && ownerRE.MatchString(g.Name) {
			group = g.Name
			break
		}
	}
	return
}

var (
	errSpecial = errors.New("not an ordinary file")
	errLarge   = errors.New("too large")
)

// read reads a file, or the target of a link. Homes belong to their users, who
// could put a link to a secret of somebody else in the way: below them no link
// may lead out of the home.
func read(f fsx.FS, p string) ([]byte, fs.FileInfo, error) {
	st, err := f.Lstat(p)
	if err != nil {
		return nil, nil, err
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		t, err := f.Readlink(p)
		return []byte(t), st, err
	}
	if !st.Mode().IsRegular() {
		return nil, st, errSpecial
	}
	if st.Size() > maxFile {
		return nil, st, errLarge
	}
	var h *os.File
	if dir, rest, ok := inHome(p); ok {
		r, err := os.OpenRoot(f.Host(dir))
		if err != nil {
			return nil, st, err
		}
		defer r.Close()
		h, err = r.OpenFile(rest, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, st, err
		}
	} else if h, err = os.OpenFile(f.Host(p), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0); err != nil {
		return nil, st, err
	}
	defer h.Close()
	// What was opened counts, not what was there a moment before.
	if st, err = h.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, st, errors.Join(err, errSpecial)
	}
	b, err := io.ReadAll(io.LimitReader(h, maxFile+1))
	if len(b) > maxFile {
		return nil, st, errLarge
	}
	return b, st, err
}

// expand lists the files of a pattern.
func expand(f fsx.FS, pattern string) (out []string, err error) {
	root, all := strings.CutSuffix(pattern, "/**")
	if !all {
		for _, p := range f.Glob(pattern) {
			if st, err := f.Lstat(p); err == nil && !st.IsDir() {
				out = append(out, p)
			}
		}
		return out, nil
	}
	err = filepath.WalkDir(f.Host(root), func(h string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, err := filepath.Rel(f.Host(root), h)
			if err != nil {
				return err
			}
			out = append(out, path.Join(root, rel))
		}
		if len(out) > maxEntries {
			return errors.New("there are too many files below " + root)
		}
		return nil
	})
	return out, err
}

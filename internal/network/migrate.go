package network

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// MigrateID moves links from networkd to NetworkManager.
const MigrateID = "network.migrate"

// Steps of the move.
const (
	ToRenderer = "renderer" // Netplan stays the source and passes it on
	ToProfiles = "profiles" // NetworkManager keeps its own profiles
)

// MigrateParams names the step.
type MigrateParams struct {
	Step      string `json:"step"`
	CloudInit bool   `json:"cloud_init,omitempty"`
}

// managedFile lets NetworkManager have network cards although the system says
// otherwise: a file in /etc replaces the one of the same name in /usr/lib.
const (
	managedName = "10-globally-managed-devices.conf"
	managedFile = "/etc/NetworkManager/conf.d/" + managedName
	managedText = "# Written by DAST: NetworkManager controls all network cards.\n"
)

// takeFile makes NetworkManager apply its own settings to network cards that
// already have an address. On systems whose first stage of the start asks for
// addresses by DHCP, such as Ubuntu 26.04, it would otherwise keep those, and
// a fixed address would be gone after a restart.
const (
	takeFile = "/etc/NetworkManager/conf.d/90-dast.conf"
	takeText = "# Written by DAST: use the stored settings even if a card already has an\n# address from an earlier stage of the start.\n[device-dast]\nmatch-device=type:ethernet\nkeep-configuration=no\n"
)

// keepsEarly reports whether NetworkManager would keep such addresses.
func (s System) keepsEarly() bool {
	return s.FS.Exists("/run/systemd/network/zzzz-dracut-default.network") && !slices.ContainsFunc(s.FS.Glob("/etc/NetworkManager/conf.d/*.conf"), func(p string) bool {
		return strings.Contains(s.FS.ReadString(p), "keep-configuration")
	})
}

type migrate struct {
	p     MigrateParams
	files files
	links []Link // whose control moves
	// others are with NetworkManager already. It restarts and only watches
	// those that exist in software until it is told to take them again.
	others []Link
	// loose links got their address through a general rule of networkd.
	loose []string
	gw    string
}

// Movable tells which step of the move is possible, or "" and why not.
func (s System) Movable(o *Overview) (step, why string) {
	var networkd, nm bool
	for _, l := range o.Links {
		if slices.Contains(append(slices.Clone(l.Others), l.Manager), Networkd) && strings.HasPrefix(l.Source, "/etc/systemd/") {
			return "", l.Name + " is set up by hand for networkd in " + l.Source + " and would be cut off"
		}
		if l.Manager == Netplan {
			if l.UUID == "" || slices.Contains(l.Others, NetworkManager) {
				networkd = true
			} else {
				nm = true
			}
		}
	}
	switch {
	case networkd && !s.has("nmcli"):
		return "", "NetworkManager is not installed"
	case networkd:
		return ToRenderer, ""
	case nm && s.ubuntu():
		return "", "NetworkManager on Ubuntu keeps its connections in Netplan"
	case nm:
		return ToProfiles, ""
	}
	return "", "no link is controlled by Netplan"
}

// Installed reports whether NetworkManager is there.
func (s System) Installed() bool { return s.has("nmcli") }

func (s System) ubuntu() bool {
	return regexp.MustCompile(`(?m)^ID(_LIKE)?=.*ubuntu`).MatchString(s.FS.ReadString("/etc/os-release"))
}

func (*migrate) ID() string             { return MigrateID }
func (*migrate) Level() operation.Level { return operation.Reversible }
func (m *migrate) Validate(context.Context, *operation.Env) error {
	if m.p.Step != ToRenderer && m.p.Step != ToProfiles {
		return fmt.Errorf("unknown step %q", m.p.Step)
	}
	return nil
}

// networkdUnits are the links that start networkd with the system.
func networkdUnits(f fsx.FS) (out []string) {
	// The generator is switched off together with networkd.
	l := append(f.Glob("/etc/systemd/system/*.wants/systemd-networkd*"), f.Glob("/etc/systemd/system/*.wants/systemd-network-generator.service")...)
	for _, p := range append(l, "/etc/systemd/system/dbus-org.freedesktop.network1.service") {
		if st, err := f.Lstat(p); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			out = append(out, p)
		}
	}
	return
}

func (m *migrate) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	y := system(env)
	p := operation.Plan{Summary: "Let NetworkManager control the network, with Netplan as the source"}
	o, err := y.Look(ctx)
	if err != nil {
		return p, err
	}
	step, why := y.Movable(o)
	if step != m.p.Step {
		if why == "" {
			why = "this step was already done or comes later"
		}
		return p, errors.New(why)
	}
	for _, l := range o.Links {
		if l.Manager == Netplan {
			m.links = append(m.links, l)
			p.Changes = append(p.Changes, operation.Change{Subject: l.Name, Action: "controlled by NetworkManager", Detail: "now " + Networkd})
		} else if l.Manager == NetworkManager {
			m.others = append(m.others, l)
		} else if l.Manager == Networkd && step == ToRenderer {
			m.loose = append(m.loose, l.Name)
		}
	}
	if d := o.Default(); d != nil {
		m.gw = d.Device
	}
	if step == ToRenderer {
		err = m.renderer(ctx, y, &p)
	} else {
		p.Summary = "Store the connections in NetworkManager instead of Netplan"
		for i := range p.Changes {
			p.Changes[i].Action, p.Changes[i].Detail = "stored in NetworkManager", "now in Netplan"
		}
		err = m.profiles(y, &p)
	}
	if err != nil {
		return p, err
	}
	if y.keepsEarly() {
		m.files[takeFile] = []byte(takeText)
	}
	if cloudInit(env.FS) {
		if !m.p.CloudInit {
			return p, errors.New("cloud-init writes the network settings of this computer and could bring the old ones back. Allow DAST to stop that part of it")
		}
		m.files[cloudFile] = []byte(cloudText)
		p.Changes = append(p.Changes, operation.Change{Subject: "cloud-init", Action: "stop", Detail: "it no longer writes network settings"})
	}
	var cut []string
	for _, l := range m.links {
		cut = append(cut, l.Sessions...)
	}
	if len(cut) > 0 {
		p.Warnings = append(p.Warnings, "this can cut open SSH connections ("+strings.Join(cut, ", ")+"). Addresses from DHCP can change, because NetworkManager identifies the computer differently. Then log in again and start DAST to confirm")
	}
	state := []string{step}
	for _, f := range sorted(m.files) {
		if err := copyable(f, []byte(env.FS.ReadString(f))); err != nil {
			return p, err
		}
		action := "change"
		if !env.FS.Exists(f) {
			action = "create"
		} else if m.files[f] == nil {
			action = "delete"
		}
		p.Files = append(p.Files, operation.FileChange{Path: f, Action: action})
		state = append(state, f, env.FS.ReadString(f), string(m.files[f]))
	}
	p.State = operation.Fingerprint(state...)
	p.Undo = "the old files return, and " + Networkd + " takes over again"
	if step == ToProfiles {
		p.Undo = "the Netplan files return, and NetworkManager reads them again"
	}
	operation.ReturnByItself(env, &p)
	return p, nil
}

func (m *migrate) renderer(ctx context.Context, y System, p *operation.Plan) error {
	c, end, err := netplanWriter{y}.scratch()
	if err != nil {
		return err
	}
	defer end()
	home := ownNetplan
	for _, f := range sorted(c.want) {
		n := len(regexp.MustCompile(`(?m)^\s*["']?renderer["']?\s*:`).FindAll(c.want[f], -1))
		if n == 0 {
			continue
		}
		if n > 1 || !regexp.MustCompile(`(?m)^  renderer:`).Match(c.want[f]) {
			return fmt.Errorf("%s chooses the program for single links. Change that by hand first", f)
		}
		if err := c.set(ctx, f, "renderer", nil); err != nil {
			return err
		}
		home = f
	}
	if err := c.set(ctx, home, "renderer", NetworkManager); err != nil {
		return err
	}
	if m.files, err = c.result(ctx); err != nil {
		return err
	}
	for _, u := range networkdUnits(y.FS) {
		p.Files = append(p.Files, operation.FileChange{Path: u, Action: "delete"})
	}
	p.Changes = append(p.Changes, operation.Change{Subject: Networkd, Action: "stop and disable", Detail: "two programs for one link undo each other's settings"})
	p.Commands = []string{"systemctl disable --now systemd-networkd", "netplan apply"}
	p.Warnings = append(p.Warnings, "network cards that nobody has set up until now will be connected by NetworkManager through DHCP")
	return nil
}

func (m *migrate) profiles(y System, p *operation.Plan) error {
	m.files = files{}
	for _, f := range y.FS.Glob("/run/NetworkManager/system-connections/netplan-*.nmconnection") {
		b, err := y.FS.ReadFile(f)
		if err != nil {
			return err
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path.Base(f), "netplan-"), ".nmconnection")
		text := regexp.MustCompile(`(?m)^id=.*$`).ReplaceAllLiteralString(string(b), "id="+id)
		if parseINI(text).get("connection", "uuid") == "" {
			text = strings.Replace(text, "[connection]\n", "[connection]\nuuid="+ownUUID("netplan "+id)+"\n", 1)
		}
		to := profileDir + strings.ReplaceAll(id, "/", "_") + ".nmconnection"
		if y.FS.Exists(to) {
			return fmt.Errorf("%s already exists", to)
		}
		m.files[to] = []byte(text)
	}
	if len(m.files) == 0 {
		return errors.New("Netplan has made no profiles for NetworkManager")
	}
	for _, f := range y.FS.Glob(netplanDir + "/*.yaml") {
		m.files[f] = nil
	}
	if y.FS.Exists("/usr/lib/NetworkManager/conf.d/"+managedName) && !y.FS.Exists(managedFile) {
		m.files[managedFile] = []byte(managedText)
	}
	p.Commands = []string{"netplan generate", "systemctl restart NetworkManager"}
	p.Warnings = append(p.Warnings, "the Netplan files are removed; they stay available in the backup")
	return nil
}

func (m *migrate) Apply(ctx context.Context, env *operation.Env) error {
	y := system(env)
	if err := put(env, m.files); err != nil {
		return err
	}
	if m.p.Step == ToProfiles {
		return y.toProfiles(ctx, m.names())
	}
	var units []string
	for _, u := range networkdUnits(env.FS) {
		if strings.Contains(u, ".wants/") && !slices.Contains(units, path.Base(u)) {
			units = append(units, path.Base(u))
		}
	}
	if len(units) > 0 {
		if _, err := y.run(ctx, nil, "systemctl", append([]string{"disable"}, units...)...); err != nil {
			return err
		}
	}
	if err := y.stopNetworkd(ctx); err != nil {
		return err
	}
	y.often(ctx)
	if _, err := y.run(ctx, nil, "systemctl", "start", "NetworkManager.service"); err != nil {
		return err
	}
	if err := (netplanWriter{y}).after(ctx, []string{""}, false); err != nil {
		return err
	}
	if err := y.raise(ctx, m.names()); err != nil {
		return err
	}
	// networkd took its addresses along. A failure here cuts nothing off that
	// somebody had set up.
	for _, l := range m.loose {
		if _, err := y.run(ctx, nil, "nmcli", "--wait", "45", "device", "connect", l); err != nil {
			env.Log.Warn("a link was not connected again", "link", l, "error", err)
		}
	}
	return nil
}

func (m *migrate) names() (out []string) {
	for _, l := range append(slices.Clone(m.links), m.others...) {
		if l.Master == "" { // before its members
			out = append(out, l.Name)
		}
	}
	for _, l := range append(slices.Clone(m.links), m.others...) {
		if l.Master != "" {
			out = append(out, l.Name)
		}
	}
	return
}

// raise makes NetworkManager activate its stored profiles. It only watches a
// link that another program had set up.
func (s System) raise(ctx context.Context, links []string) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	conns, err := s.nmcli(ctx, "UUID,FILENAME,DEVICE", "connection")
	if err != nil {
		return err
	}
	var active []string
	if l, err := s.nmcli(ctx, "UUID,STATE", "connection", "show", "--active"); err == nil {
		for _, x := range l {
			if x[1] == "activated" {
				active = append(active, x[0])
			}
		}
	}
	for _, l := range links {
		for _, c := range conns {
			own := strings.HasPrefix(c[1], profileDir) || strings.HasPrefix(path.Base(c[1]), "netplan-")
			conf := parseINI(s.FS.ReadString(c[1]))
			if !own || conf.get("connection", "interface-name") != l {
				continue
			}
			// After a quick restart, NetworkManager may call a member active
			// that its bond has lost.
			lost := (conf.get("connection", "master") != "" || conf.get("connection", "controller") != "") && !s.FS.Exists("/sys/class/net/"+l+"/master")
			if c[2] == l && slices.Contains(active, c[0]) && !lost {
				break // it already works
			}
			if _, err := s.run(ctx, nil, "nmcli", "--wait", "45", "connection", "up", "uuid", c[0]); err != nil && s.FS.ReadString("/sys/class/net/"+l+"/carrier") == "1" {
				return err
			}
			break
		}
	}
	return nil
}

func (s System) toProfiles(ctx context.Context, links []string) error {
	if err := generate(ctx, s); err != nil {
		return err
	}
	// Reading the files again is not enough: links lose their old profile
	// under way, and nothing would connect them.
	s.often(ctx)
	if _, err := s.run(ctx, nil, "systemctl", "restart", "NetworkManager.service"); err != nil {
		return err
	}
	return s.raise(ctx, links)
}

func (m *migrate) Verify(ctx context.Context, env *operation.Env) error {
	var err error
	for end := time.Now().Add(patience); ; time.Sleep(pause) {
		var o *Overview
		if o, err = system(env).Look(ctx); err == nil {
			err = m.matches(o)
		}
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

func (m *migrate) matches(o *Overview) error {
	for _, old := range m.links {
		l := o.Link(old.Name)
		if l == nil {
			return fmt.Errorf("%s is missing", old.Name)
		}
		if old.Master != "" && l.Master != old.Master {
			return fmt.Errorf("%s no longer belongs to %s", l.Name, old.Master)
		}
		if l.UUID == "" && old.Carrier {
			return fmt.Errorf("NetworkManager does not control %s", l.Name)
		}
		if slices.Contains(append(l.Others, l.Manager), Networkd) {
			return fmt.Errorf("%s still controls %s", Networkd, l.Name)
		}
		if m.p.Step == ToProfiles && l.UUID != "" && l.Manager != NetworkManager {
			return fmt.Errorf("%s is still defined in Netplan", l.Name)
		}
		v4 := func(a Address) bool { return a.Prefix.Addr().Is4() }
		if old.Carrier && slices.ContainsFunc(old.Addresses, v4) && !slices.ContainsFunc(l.Addresses, v4) {
			return fmt.Errorf("%s has no address", l.Name)
		}
		for _, a := range old.Addresses {
			if !a.Dynamic && old.Carrier && !slices.ContainsFunc(l.Addresses, func(x Address) bool { return x.Prefix == a.Prefix }) {
				return fmt.Errorf("%s lost the address %s", l.Name, a.Prefix)
			}
		}
	}
	if m.gw != "" && o.Default() == nil {
		return errors.New("there is no default route any more")
	}
	return nil
}

func (m *migrate) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	y := system(env)
	if _, err := env.Backups.Restore(ref); err != nil {
		return err
	}
	if m.links == nil { // another process made the change
		o, err := y.Look(ctx)
		if err != nil {
			return err
		}
		for _, l := range o.Links {
			if l.Manager == Netplan {
				m.links = append(m.links, l)
			} else if l.Manager == NetworkManager {
				m.others = append(m.others, l)
			}
		}
	}
	if m.p.Step == ToProfiles {
		return y.toProfiles(ctx, m.names())
	}
	if _, err := y.run(ctx, nil, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	y.often(ctx)
	if _, err := y.run(ctx, nil, "systemctl", "start", "systemd-networkd.service"); err != nil {
		return err
	}
	if err := (netplanWriter{y}).after(ctx, []string{""}, false); err != nil {
		return err
	}
	y.often(ctx)
	if _, err := y.run(ctx, nil, "systemctl", "restart", "systemd-networkd.service"); err != nil {
		return err
	}
	if err := y.linkLocal(ctx, m.names()); err != nil {
		return err
	}
	if len(m.others) == 0 {
		return nil
	}
	m.links = nil
	return y.raise(ctx, m.names())
}

// linkLocal brings back the IPv6 addresses fe80:... that NetworkManager took
// away. The kernel makes them only when their mode changes or a link goes up,
// and networkd waits for them for ever.
func (s System) linkLocal(ctx context.Context, links []string) error {
	for _, l := range links {
		conf := "/proc/sys/net/ipv6/conf/" + l + "/"
		has := slices.ContainsFunc(strings.Split(s.FS.ReadString("/proc/net/if_inet6"), "\n"), func(x string) bool {
			f := strings.Fields(x)
			return len(f) == 6 && f[5] == l && strings.HasPrefix(f[0], "fe80")
		})
		if has || s.FS.ReadString(conf+"disable_ipv6") != "0" || s.FS.ReadString(conf+"addr_gen_mode") != "0" || s.FS.Exists("/sys/class/net/"+l+"/brport") {
			continue
		}
		for _, mode := range []string{"1", "0"} {
			if _, err := s.run(ctx, nil, "sysctl", "-q", "-w", "net/ipv6/conf/"+l+"/addr_gen_mode="+mode); err != nil {
				return err
			}
		}
	}
	return nil
}

// ready waits until NetworkManager answers. Netplan only asks it to start.
func (s System) ready(ctx context.Context) error {
	var err error
	for range 60 {
		var r [][]string
		if r, err = s.nmcli(ctx, "RUNNING,STARTUP", "general"); err == nil && len(r) == 1 && r[0][0] == "running" && r[0][1] == "started" {
			return nil
		}
		time.Sleep(pause / 2)
	}
	return errors.Join(errors.New("NetworkManager does not answer"), err)
}

func (m *migrate) VerifyUndo(ctx context.Context, env *operation.Env) error {
	var err error
	for end := time.Now().Add(patience); ; time.Sleep(pause) {
		var o *Overview
		if o, err = system(env).Look(ctx); err == nil {
			if !slices.ContainsFunc(o.Links, func(l Link) bool {
				return l.Manager == Netplan && (m.p.Step == ToProfiles || l.UUID == "" || len(l.Others) > 0)
			}) {
				err = errors.New("Netplan did not take over again")
			}
		}
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

// AtStart brings networkd back, which the start of the computer left out.
func (m *migrate) AtStart(ctx context.Context, env *operation.Env) error {
	y := system(env)
	if err := generate(ctx, y); err != nil {
		return err
	}
	if m.p.Step == ToProfiles {
		return nil
	}
	if _, err := y.run(ctx, nil, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	_, err := y.run(ctx, nil, "systemctl", "start", "--no-block", "systemd-networkd.service")
	return err
}

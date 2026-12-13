package network

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Operation IDs.
const (
	SettingsID = "network.settings"
	ChangeID   = "network.change"
)

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		SettingsID:    operation.Build(func(p SettingsParams) operation.Operation { return &settings{p: p} }),
		ChangeID:      operation.Build(func(p Params) operation.Operation { return &change{p: p} }),
		WifiScanID:    operation.Build(func(p WifiScanParams) operation.Operation { return &wifiScan{p: p} }),
		WifiConnectID: operation.Build(func(p WifiParams) operation.Operation { return &wifiConnect{p: p} }),
		WifiSetID:     operation.Build(func(p WifiSet) operation.Operation { return &wifiSet{p: p} }),
		MigrateID:     operation.Build(func(p MigrateParams) operation.Operation { return &migrate{p: p} }),
	}
}

func system(env *operation.Env) System { return System{env.FS, env.Run} }

// SettingsParams names a link.
type SettingsParams struct {
	Name string `json:"name"`
}

// Stored are the settings of a link as its program keeps them.
type Stored struct {
	Settings Settings `json:"settings"`
	Writer   string   `json:"writer"`
	// Extra is configured for the link, but DAST cannot keep it.
	Extra []string `json:"extra,omitempty"`
	// CloudInit is set if cloud-init writes the network configuration.
	CloudInit bool `json:"cloud_init,omitempty"`
}

// settings reads files that only root may see.
type settings struct {
	p   SettingsParams
	out Stored
}

func (*settings) ID() string             { return SettingsID }
func (*settings) Level() operation.Level { return operation.ReadOnly }
func (s *settings) Validate(context.Context, *operation.Env) error {
	return ValidName(s.p.Name)
}
func (s *settings) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read the settings of " + s.p.Name}, nil
}
func (s *settings) Apply(ctx context.Context, env *operation.Env) error {
	y := system(env)
	o, err := y.Look(ctx)
	if err != nil {
		return err
	}
	l := o.Link(s.p.Name)
	if l == nil {
		return fmt.Errorf("there is no link %q", s.p.Name)
	}
	w, err := y.writer(o, l)
	if err != nil {
		return err
	}
	s.out.Writer, s.out.CloudInit = w.name(), cloudInit(env.FS)
	s.out.Settings, s.out.Extra, err = w.read(ctx, o, l)
	return err
}
func (*settings) Verify(context.Context, *operation.Env) error           { return nil }
func (*settings) Rollback(context.Context, *operation.Env, string) error { return nil }
func (s *settings) Result() any                                          { return s.out }

const (
	cloudFile = "/etc/cloud/cloud.cfg.d/99-dast-network.cfg"
	cloudText = "# Written by DAST: the network is no longer configured by cloud-init.\nnetwork: {config: disabled}\n"
)

// cloudInit reports whether cloud-init may overwrite the network files.
func cloudInit(f fsx.FS) bool {
	if !f.Exists("/etc/cloud/cloud.cfg") || f.Exists("/etc/cloud/cloud-init.disabled") {
		return false
	}
	for _, p := range append(f.Glob("/etc/cloud/cloud.cfg.d/*.cfg"), "/etc/cloud/cloud.cfg") {
		if c := strings.ReplaceAll(f.ReadString(p), " ", ""); strings.Contains(c, "config:disabled") {
			return false
		}
	}
	return len(f.Glob("/etc/netplan/*cloud-init*")) > 0 || len(f.Glob("/etc/network/interfaces.d/*cloud-init*")) > 0
}

// CloudInit reports whether cloud-init may overwrite the network settings.
func (s System) CloudInit() bool { return cloudInit(s.FS) }

// Params describe the wanted state of one link.
type Params struct {
	Settings Settings `json:"settings"`
	// Remove deletes a VLAN, bridge or bond. Only the name counts then.
	Remove bool `json:"remove,omitempty"`
	// CloudInit stops cloud-init from writing the network configuration.
	CloudInit bool `json:"cloud_init,omitempty"`
	// Before holds old profiles with their passwords left out. DAST fills it
	// in, for files it makes no backup of.
	Before map[string]string `json:"before,omitempty"`
	// Links are all whose connection restarts, and Online those of them that
	// had an address. DAST fills them in for an undo by another process.
	Links  []string `json:"links,omitempty"`
	Online []string `json:"online,omitempty"`
	// Rest are all other links in use, with the bridge or bond they belong to.
	// Some programs restart them as well, so they have to be back in the end.
	Rest map[string]string `json:"rest,omitempty"`
}

type change struct {
	p     Params
	w     writer
	files files
	links []string // whose connection restarts
	old   []Address
	wired bool // the result can be checked
}

func (*change) ID() string             { return ChangeID }
func (*change) Level() operation.Level { return operation.Reversible }
func (c *change) ForTrial() any        { return c.p }
func (c *change) Validate(context.Context, *operation.Env) error {
	c.p.Before, c.p.Links, c.p.Online, c.p.Rest = nil, nil, nil, nil
	if c.p.Remove {
		return ValidName(c.p.Settings.Name)
	}
	return c.p.Settings.Validate()
}

func (c *change) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	s, y := c.p.Settings, system(env)
	p := operation.Plan{Summary: "Change the network link " + s.Name}
	o, err := y.Look(ctx)
	if err != nil {
		return p, err
	}
	l := o.Link(s.Name)
	if err := c.fits(o, l); err != nil {
		return p, err
	}
	c.links = []string{s.Name}
	members := s.Members
	if l != nil {
		c.old = l.Addresses
		for _, x := range o.Links {
			if x.Master == l.Name && !slices.Contains(members, x.Name) {
				members = append(slices.Clone(members), x.Name)
			}
		}
	}
	c.links = append(c.links, members...)
	c.p.Links, c.p.Online = c.links, nil
	for _, n := range c.links {
		if x := o.Link(n); x != nil && x.online() {
			c.p.Online = append(c.p.Online, n)
		}
	}
	c.p.Rest = map[string]string{}
	for _, x := range o.Links {
		if x.Manager != "" && x.Kind != "loopback" && (x.Master != "" || x.online()) && !slices.Contains(c.links, x.Name) {
			c.p.Rest[x.Name] = x.Master
		}
	}
	if c.w, err = y.writer(o, l); err != nil {
		return p, err
	}
	// A new link must go where the links below it are.
	if l == nil {
		for _, n := range append(slices.Clone(s.Members), s.Parent) {
			if b := o.Link(n); b != nil && b.Manager != "" {
				w, err := y.writer(o, b)
				if err != nil {
					return p, err
				}
				c.w = w
			}
		}
	}
	if c.p.Remove {
		p.Summary = fmt.Sprintf("Remove the %s %s", kindText(l.Kind), l.Name)
		p.Changes = append(p.Changes, operation.Change{Subject: l.Name, Action: "remove", Detail: "with its addresses"})
		c.files, err = c.w.remove(ctx, o, l)
		if len(members) > 0 {
			p.Warnings = append(p.Warnings, "the members stay without addresses until you set them: "+strings.Join(members, ", "))
		}
	} else {
		if l == nil {
			p.Summary = fmt.Sprintf("Create the %s %s", kindText(s.Kind), s.Name)
		} else if _, extra, err := c.w.read(ctx, o, l); err != nil {
			return p, err
		} else if len(extra) > 0 {
			return p, fmt.Errorf("%s has settings that DAST does not know and would lose: %s. Change it with the tools of %s", s.Name, strings.Join(extra, ", "), c.w.name())
		}
		for _, f := range s.Facts() {
			p.Changes = append(p.Changes, operation.Change{Subject: f[0], Action: "set", Detail: f[1]})
		}
		c.files, err = c.w.write(ctx, o, s)
	}
	if err != nil {
		return p, err
	}
	c.foreseen(env, o, l, &p)
	c.wired = l == nil || l.Carrier || l.Kind != "ethernet"
	if p.Nothing = len(c.files) == 0 && c.matches(o) == nil; p.Nothing {
		return p, nil
	}
	_, nm := c.w.(nmWriter)
	if _, np := c.w.(netplanWriter); (nm || np && y.rendererNM()) && len(c.files) > 0 && y.keepsEarly() {
		c.files[takeFile] = []byte(takeText)
	}
	state := []string{c.w.name()}
	for _, path := range sorted(c.files) {
		old, err := env.FS.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return p, err
		}
		action := "change"
		if os.IsNotExist(err) {
			action = "create"
		} else if c.files[path] == nil {
			action = "delete"
		}
		secret := false
		if strings.HasPrefix(path, profileDir) {
			var text string
			if text, secret = hide(string(old)); secret {
				if c.p.Before == nil {
					c.p.Before = map[string]string{}
				}
				c.p.Before[path] = text
				if c.files[path] == nil {
					return p, fmt.Errorf("%s holds a password, so DAST cannot remove it and bring it back", path)
				}
			}
		} else if err := copyable(path, old); err != nil {
			return p, err
		}
		p.Files = append(p.Files, operation.FileChange{Path: path, Action: action, Secret: secret})
		state = append(state, path, string(old), string(c.files[path]))
	}
	p.State = operation.Fingerprint(state...)
	p.Commands = c.commands()
	p.Undo = "the old files return, and " + c.w.name() + " uses them again"
	operation.ReturnByItself(env, &p)
	return p, nil
}

// copyable refuses files with passwords, which must not get into a backup.
func copyable(path string, old []byte) error {
	if secretLine.Match(old) {
		return fmt.Errorf("%s also holds a password, for example for Wi-Fi, and DAST does not copy passwords into its backups. Change this by hand, or move the password into a file of its own", path)
	}
	return nil
}

func kindText(k string) string {
	if k == VLAN {
		return "VLAN"
	}
	return k
}

func sorted(f files) (out []string) {
	for p := range f {
		out = append(out, p)
	}
	sort.Strings(out)
	return
}

// fits checks the request against the links that are there.
func (c *change) fits(o *Overview, l *Link) error {
	s := c.p.Settings
	if l != nil && l.Kind == "loopback" {
		return errors.New("the loopback link belongs to the system and is not changed")
	}
	if l != nil && l.Master != "" && !c.p.Remove {
		return fmt.Errorf("%s belongs to %s; change the addresses there", l.Name, l.Master)
	}
	if c.p.Remove {
		if l == nil {
			return fmt.Errorf("there is no link %q", s.Name)
		}
		if l.Kind != VLAN && l.Kind != Bridge && l.Kind != Bond {
			return fmt.Errorf("%s is not a VLAN, bridge or bond, so it cannot be removed", l.Name)
		}
		for _, x := range o.Links {
			if x.Parent == l.Name && x.Kind == VLAN {
				return fmt.Errorf("the VLAN %s is on %s; remove it first", x.Name, l.Name)
			}
		}
		return nil
	}
	virtual := l != nil && (l.Kind == VLAN || l.Kind == Bridge || l.Kind == Bond)
	switch {
	case l == nil && s.Kind == "":
		return fmt.Errorf("there is no link %q", s.Name)
	case l != nil && (virtual && l.Kind != s.Kind || !virtual && s.Kind != ""):
		return fmt.Errorf("there is already a link %s of another kind (%s)", l.Name, l.Kind)
	case l != nil && l.Kind == VLAN && (l.Parent != s.Parent || l.VLAN != s.ID):
		return errors.New("the number and the link of a VLAN cannot be changed; remove it and create it again")
	}
	if s.Parent != "" {
		p := o.Link(s.Parent)
		if p == nil || p.Kind == "loopback" || p.Kind == "wifi" {
			return fmt.Errorf("a VLAN cannot be on %q", s.Parent)
		}
		if p.Master != "" {
			return fmt.Errorf("%s belongs to %s; put the VLAN there", p.Name, p.Master)
		}
		for _, x := range o.Links {
			if x.Parent == s.Parent && x.VLAN == s.ID && x.Name != s.Name {
				return fmt.Errorf("%s already is VLAN %d on %s", x.Name, s.ID, s.Parent)
			}
		}
	}
	for _, m := range s.Members {
		x := o.Link(m)
		switch {
		case x == nil:
			return fmt.Errorf("there is no link %q", m)
		case x.Kind == "wifi":
			return fmt.Errorf("%s is a Wi-Fi link, which cannot be a member", m)
		case x.Kind != "ethernet" && !(s.Kind == Bridge && (x.Kind == Bond || x.Kind == VLAN)):
			return fmt.Errorf("%s (%s) cannot be a member", m, x.Kind)
		case x.Kind != "ethernet":
			return fmt.Errorf("%s: DAST only adds network cards to a bridge", m)
		case x.Master != "" && x.Master != s.Name:
			return fmt.Errorf("%s already belongs to %s", m, x.Master)
		}
		for _, y := range o.Links {
			if y.Parent == m && y.Kind == VLAN {
				return fmt.Errorf("the VLAN %s is on %s; remove it first", y.Name, m)
			}
		}
	}
	for _, x := range o.Links {
		if x.Name == s.Name || slices.Contains(s.Members, x.Name) {
			continue
		}
		for _, a := range x.Addresses {
			for _, n := range append(slices.Clone(s.IPv4.Addresses), s.IPv6.Addresses...) {
				if netip.MustParsePrefix(n).Addr() == a.Prefix.Addr() {
					return fmt.Errorf("%s already has the address %s", x.Name, a.Prefix.Addr())
				}
			}
		}
	}
	return nil
}

// foreseen adds the warnings.
func (c *change) foreseen(env *operation.Env, o *Overview, l *Link, p *operation.Plan) {
	warn := func(f string, a ...any) { p.Warnings = append(p.Warnings, fmt.Sprintf(f, a...)) }
	s := c.p.Settings
	var cut []string
	for _, n := range c.links {
		for _, x := range o.Sessions(n) {
			if !slices.Contains(cut, x) {
				cut = append(cut, x)
			}
		}
	}
	if len(cut) > 0 {
		text := "this can cut open SSH connections (" + strings.Join(cut, ", ") + ")"
		if len(s.IPv4.Addresses)+len(s.IPv6.Addresses) > 0 && !c.p.Remove {
			a, _, _ := strings.Cut(append(slices.Clone(s.IPv4.Addresses), s.IPv6.Addresses...)[0], "/")
			text += ". Then log in again at " + a + " and start DAST to confirm"
		} else {
			text += ". Then log in again and start DAST to confirm"
		}
		warn("%s", text)
	}
	if l != nil && len(l.Others) > 0 {
		warn("%s is controlled by several programs at once: %s and %s. They can undo each other's settings", l.Name, l.Manager, strings.Join(l.Others, ", "))
	}
	if !c.p.Remove {
		if d := o.Default(); d != nil && d.Device == s.Name && s.IPv4.Method != Auto && s.IPv4.Gateway == "" {
			warn("this link has the default route now and gets no gateway, so other networks may no longer be reachable")
		}
		for _, r := range o.Routes {
			if r.To == "default" && r.Device != s.Name && !slices.Contains(c.links, r.Device) && (s.IPv4.Gateway != "" && !strings.Contains(r.Via, ":")) {
				warn("%s already has a default route; with two gateways, one of them is not used", r.Device)
				break
			}
		}
		if l != nil && !l.Carrier && l.Kind == "ethernet" {
			warn("%s has no cable or the other side is off. The settings are stored, but whether they work cannot be checked", s.Name)
		}
		for _, m := range s.Members {
			if x := o.Link(m); x != nil && x.Master == "" {
				warn("%s has no addresses of its own any more; set the ones you need for %s", m, s.Name)
			}
		}
		if _, nm := c.w.(nmWriter); nm && len(s.DNS) > 0 && len(s.Search) == 0 && s.IPv4.Gateway == "" && s.IPv4.Method != Auto {
			warn("NetworkManager asks these DNS servers only if the link has a gateway or a search domain")
		}
		if s.Kind == Bond && s.Mode == "802.3ad" {
			warn("this mode needs matching settings on the switch")
		}
	}
	for path := range c.files {
		if strings.HasPrefix(path, netplanDir) && env.FS.Exists(path) && c.files[path] != nil && strings.Contains(env.FS.ReadString(path), "#") {
			warn("comments in %s get lost, because Netplan writes the file anew", path)
		}
	}
	if _, np := c.w.(nmWriter); cloudInit(env.FS) && !np {
		if c.p.CloudInit {
			c.files[cloudFile] = []byte(cloudText)
			p.Changes = append(p.Changes, operation.Change{Subject: "cloud-init", Action: "stop", Detail: "it no longer writes network settings"})
		} else {
			warn("cloud-init wrote the network settings of this computer and may write them again, for example after it was copied")
		}
	}
}

func (c *change) commands() []string {
	gone := c.p.Remove
	switch c.w.(type) {
	case netplanWriter:
		out := []string{"netplan apply"}
		if gone {
			out = append(out, "ip link delete "+c.links[0])
		}
		return out
	case nmWriter:
		out := []string{"nmcli connection reload"}
		if gone {
			return append(out, "nmcli device delete "+c.links[0])
		}
		return append(out, "nmcli connection up (for "+strings.Join(c.links, ", ")+")")
	}
	var out []string
	for _, l := range c.links {
		out = append(out, "ifdown "+l)
	}
	if !gone {
		for _, l := range c.links {
			out = append(out, "ifup "+l)
		}
	}
	return out
}

func (c *change) Apply(ctx context.Context, env *operation.Env) error {
	if err := c.w.before(ctx, c.links); err != nil {
		return err
	}
	if err := put(env, c.files); err != nil {
		return err
	}
	return c.w.after(ctx, c.links, c.p.Remove)
}

// put writes the files. Network files can hold passwords, so new ones are
// private, except where everybody has to read them.
func put(env *operation.Env, f files) error {
	for _, p := range sorted(f) {
		if f[p] == nil {
			if err := env.FS.Remove(p); err != nil {
				return err
			}
			continue
		}
		m, err := env.FS.MetaOf(p)
		if os.IsNotExist(err) {
			m, err = fsx.Meta{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid()}, nil
			if p == "/etc/resolv.conf" || p == cloudFile || strings.HasPrefix(p, "/etc/network/") {
				m.Mode = 0o644
			}
		}
		if err == nil {
			err = env.FS.WriteAtomic(p, f[p], m)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

var (
	patience = 40 * time.Second
	pause    = time.Second
)

// Verify waits until the link really is as wanted.
func (c *change) Verify(ctx context.Context, env *operation.Env) error {
	for p, b := range c.files {
		if got, err := env.FS.ReadFile(p); b == nil && !os.IsNotExist(err) || b != nil && (err != nil || string(got) != string(b)) {
			return fmt.Errorf("%s does not have the new content", p)
		}
	}
	var err error
	for end := time.Now().Add(patience); ; time.Sleep(pause) {
		var o *Overview
		if o, err = system(env).Look(ctx); err == nil {
			if err = c.matches(o); err == nil {
				err = c.p.rest(o)
			}
		}
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

// matches compares the running state with the wanted one.
func (c *change) matches(o *Overview) error {
	s := c.p.Settings
	l := o.Link(s.Name)
	if c.p.Remove {
		if l != nil {
			return fmt.Errorf("%s is still there", s.Name)
		}
		return nil
	}
	if l == nil {
		return fmt.Errorf("%s does not exist", s.Name)
	}
	if s.Kind == VLAN && (l.Kind != VLAN || l.VLAN != s.ID || l.Parent != s.Parent) {
		return fmt.Errorf("%s is not the wanted VLAN", s.Name)
	}
	for _, m := range s.Members {
		if x := o.Link(m); x == nil || x.Master != s.Name {
			return fmt.Errorf("%s is not a member of %s", m, s.Name)
		}
	}
	if !c.wired || !l.Carrier && l.Kind == Bridge && len(s.Members) == 0 {
		return nil // without a partner no program gives out addresses
	}
	dynamic := false
	for _, w := range append(slices.Clone(s.IPv4.Addresses), s.IPv6.Addresses...) {
		i := slices.IndexFunc(l.Addresses, func(a Address) bool { return a.Prefix == netip.MustParsePrefix(w) })
		switch {
		case i < 0:
			return fmt.Errorf("%s does not have the address %s", s.Name, w)
		case l.Addresses[i].Failed:
			return fmt.Errorf("another computer already uses the address %s", w)
		case l.Addresses[i].Tentative:
			return fmt.Errorf("the address %s is not ready", w)
		}
	}
	for _, a := range l.Addresses {
		v4 := a.Prefix.Addr().Is4()
		dynamic = dynamic || a.Dynamic && v4
		f := s.family(a.Prefix.Addr())
		if !slices.Contains(f.Addresses, a.Prefix.String()) && (f.Method == Off || f.Method == Manual || slices.Contains(c.old, a) && !a.Dynamic) {
			return fmt.Errorf("%s still has the address %s", s.Name, a.Prefix)
		}
	}
	// ifupdown's DHCP client may give addresses without a limit.
	if s.IPv4.Method == Auto && !dynamic && !slices.ContainsFunc(l.Addresses, func(a Address) bool { return a.Prefix.Addr().Is4() }) {
		return fmt.Errorf("%s got no address from a DHCP server", s.Name)
	}
	route := func(to, via string) bool {
		return slices.ContainsFunc(o.Routes, func(r Route) bool {
			return r.Device == s.Name && r.To == to && (via == "" || sameAddr(r.Via, via))
		})
	}
	for _, g := range []string{s.IPv4.Gateway, s.IPv6.Gateway} {
		if g != "" && !route("default", g) {
			return fmt.Errorf("the default route through %s is missing", g)
		}
	}
	for _, r := range s.Routes {
		to := r.To
		if p := netip.MustParsePrefix(to); p.IsSingleIP() {
			to = p.Addr().String()
		}
		if !route(to, r.Via) {
			return fmt.Errorf("the route to %s is missing", r.To)
		}
	}
	for _, d := range s.DNS {
		if !slices.ContainsFunc(slices.Concat(l.DNS, l.Idle, o.DNS), func(x string) bool { return sameAddr(x, d) }) {
			return fmt.Errorf("the DNS server %s is not set", d)
		}
	}
	return nil
}

func sameAddr(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	return err1 == nil && err2 == nil && x == y
}

// Rollback may run in another process, long after Apply. It finds out from
// the backup which program was used.
func (c *change) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var roots []string
	if ref != "" {
		m, err := env.Backups.Load(ref)
		if err != nil {
			return err
		}
		roots = m.Roots
	}
	for p := range c.p.Before {
		roots = append(roots, p)
	}
	y := system(env)
	w := y.writerOf(roots)
	if w == nil {
		return errors.New("the backup holds no network settings")
	}
	links := append([]string{c.p.Settings.Name}, c.p.Settings.Members...)
	if c.p.Links != nil {
		links = c.p.Links
	}
	before := w.before(ctx, links) // the files must return even so
	if ref != "" {
		if _, err := env.Backups.Restore(ref); err != nil {
			return errors.Join(before, err)
		}
	}
	if err := c.reveal(env); err != nil {
		return errors.Join(before, err)
	}
	return errors.Join(before, w.after(ctx, links, !c.p.Remove && c.created(env)))
}

// reveal brings back the profiles that hold a password.
func (c *change) reveal(env *operation.Env) error {
	for p, hidden := range c.p.Before {
		if !strings.HasPrefix(p, profileDir) || strings.Contains(p, "..") {
			return fmt.Errorf("%s is no profile of NetworkManager", p)
		}
		b, err := env.FS.ReadFile(p)
		if err != nil {
			return err
		}
		text, err := reveal(hidden, string(b))
		if err != nil {
			return err
		}
		m, err := env.FS.MetaOf(p)
		if err == nil {
			err = env.FS.WriteAtomic(p, []byte(text), m)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// created tells whether the change made a link that the restored files do not
// know.
func (c *change) created(env *operation.Env) bool {
	name := c.p.Settings.Name
	if c.p.Settings.Kind == "" {
		return false
	}
	if slices.ContainsFunc(readInterfaces(env.FS).stanzas, func(s stanza) bool { return s.kind == "iface" && s.name == name }) {
		return false
	}
	for _, p := range env.FS.Glob(profileDir + "*") {
		if parseINI(env.FS.ReadString(p)).get("connection", "interface-name") == name {
			return false
		}
	}
	c2 := scratch{want: files{}}
	for _, p := range env.FS.Glob(netplanDir + "/*.yaml") {
		c2.want[p] = []byte(env.FS.ReadString(p))
	}
	return len(c2.defines(name)) == 0
}

// VerifyUndo checks that the link is there, or gone, as before. The engine
// compares the files.
// back checks that a link works as before: in its bridge or bond, or else with
// an address. Without a cable there is nothing to wait for.
func (o *Overview) back(name, master string) error {
	l := o.Link(name)
	switch {
	case l == nil:
		return fmt.Errorf("%s is missing", name)
	case master != "" && l.Master != master:
		return fmt.Errorf("%s no longer belongs to %s", name, master)
	case master == "" && !l.online() && (l.Carrier || !l.Up):
		return fmt.Errorf("%s has no address again", name)
	}
	return nil
}

func (p Params) rest(o *Overview) error {
	for n, master := range p.Rest {
		if err := o.back(n, master); err != nil {
			return err
		}
	}
	return nil
}

// online tells whether a link has an address that others can reach.
func (l *Link) online() bool {
	return slices.ContainsFunc(l.Addresses, func(a Address) bool { return !a.Prefix.Addr().IsLinkLocalUnicast() })
}

func (c *change) VerifyUndo(ctx context.Context, env *operation.Env) error {
	created := c.created(env)
	var err error
	for end := time.Now().Add(patience); ; time.Sleep(pause) {
		var o *Overview
		if o, err = system(env).Look(ctx); err == nil {
			l := o.Link(c.p.Settings.Name)
			switch {
			case created && !c.p.Remove && l != nil:
				err = fmt.Errorf("%s is still there", l.Name)
			case !created && l == nil:
				err = fmt.Errorf("%s did not return", c.p.Settings.Name)
			}
			for _, n := range c.p.Online {
				if err == nil {
					err = o.back(n, "")
				}
			}
			if err == nil {
				err = c.p.rest(o)
			}
		}
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

// AtStart makes Netplan pass the old files on. The others read theirs when
// they start.
func (c *change) AtStart(ctx context.Context, env *operation.Env) error {
	if err := c.reveal(env); err != nil {
		return err
	}
	return atStart(ctx, env)
}

func atStart(ctx context.Context, env *operation.Env) error {
	if env.FS.Exists("/usr/lib/systemd/system/netplan-configure.service") {
		return nil // newer versions do this themselves, right after this step
	}
	return generate(ctx, system(env))
}

// generate makes Netplan write the files of the other programs anew.
func generate(ctx context.Context, y System) error {
	if !y.has("netplan") {
		return nil
	}
	out, err := y.run(ctx, nil, "netplan", "generate")
	if err == nil && strings.Contains(out, "Command failed:") {
		err = errors.New(strings.TrimSpace(out))
	}
	return err
}

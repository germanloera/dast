package network

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
)

// files are new contents by path; nil means that the file goes away.
type files map[string][]byte

// writer makes changes through one of the programs that control links.
type writer interface {
	name() string
	// read returns the stored settings of a link, and what is configured for
	// it that DAST does not know and a change would lose.
	read(ctx context.Context, o *Overview, l *Link) (Settings, []string, error)
	// write prepares the new files and has the program check them.
	write(ctx context.Context, o *Overview, s Settings) (files, error)
	// remove prepares the files without a link that exists only in software.
	remove(ctx context.Context, o *Overview, l *Link) (files, error)
	// before runs while the old files are still there.
	before(ctx context.Context, links []string) error
	// after makes the program read the files. gone is set if the link should
	// not exist afterwards.
	after(ctx context.Context, links []string, gone bool) error
}

func (s System) has(tool string) bool { _, err := s.Run.Look(tool); return err == nil }

// run starts a tool that changes something.
func (s System) run(ctx context.Context, in []byte, name string, args ...string) (string, error) {
	r, err := s.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Stdin: in, Timeout: 3 * time.Minute, Env: []string{"LC_ALL=C"}})
	return r.Stdout + r.Stderr, err
}

// writer finds the program in charge of a link, or of new ones for l == nil.
func (s System) writer(o *Overview, l *Link) (writer, error) {
	m := ""
	if l != nil {
		m = l.Manager
		if m == Networkd && strings.HasPrefix(l.Source, "/etc/") {
			return nil, fmt.Errorf("%s is set up by hand in %s. DAST does not change such files", l.Name, l.Source)
		}
		if l.Kind != "ethernet" && l.Kind != "wifi" && l.Kind != VLAN && l.Kind != Bridge && l.Kind != Bond {
			return nil, fmt.Errorf("%s is a link of the kind %q, which DAST does not change", l.Name, l.Kind)
		}
	}
	switch {
	case m == NetworkManager:
		return nmWriter{s}, nil
	case m == Netplan:
		return netplanWriter{s}, nil
	case m == Ifupdown:
		return ifWriter{s}, nil
	case len(s.FS.Glob("/etc/netplan/*.yaml")) > 0 && s.has("netplan"):
		return netplanWriter{s}, nil
	case o.NM:
		return nmWriter{s}, nil
	case s.has("ifup"):
		return ifWriter{s}, nil
	case s.has("netplan"):
		return netplanWriter{s}, nil
	}
	return nil, errors.New("no program is installed through which DAST could change the network (NetworkManager, Netplan or ifupdown)")
}

// writerOf finds the program from the files of a change, for its way back.
func (s System) writerOf(paths []string) writer {
	for _, p := range paths {
		switch {
		case strings.HasPrefix(p, "/etc/netplan/"):
			return netplanWriter{s}
		case strings.HasPrefix(p, profileDir):
			return nmWriter{s}
		case strings.HasPrefix(p, "/etc/network/"):
			return ifWriter{s}
		}
	}
	return nil
}

// ini is a file with sections, in order and with repeated keys.
type ini [][3]string // section, key, value

func parseINI(text string) (out ini) {
	section := ""
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = l[1 : len(l)-1]
			out = append(out, [3]string{section, "", ""})
		} else if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, ";") {
			out = append(out, [3]string{section, strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
	return
}

func (n ini) all(section, key string) (out []string) {
	for _, x := range n {
		if x[0] == section && x[1] == key && x[1] != "" {
			out = append(out, x[2])
		}
	}
	return
}

func (n ini) get(section, key string) string {
	if v := n.all(section, key); len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// base fills in what the kernel knows about a link.
func (s System) base(o *Overview, l *Link) Settings {
	c := Settings{Name: l.Name, IPv4: Family{Method: Off}, IPv6: Family{Method: Off}}
	switch l.Kind {
	case VLAN:
		c.Kind, c.Parent, c.ID = VLAN, l.Parent, l.VLAN
	case Bridge, Bond:
		c.Kind, c.Mode = l.Kind, l.BondMode
		for _, m := range o.Links {
			if m.Master == l.Name {
				c.Members = append(c.Members, m.Name)
			}
		}
		st := s.FS.ReadString("/sys/class/net/" + l.Name + "/bridge/stp_state")
		c.STP = st != "" && st != "0"
	}
	return c
}

func (c *Settings) add(address string) {
	f := &c.IPv4
	if strings.Contains(address, ":") {
		f = &c.IPv6
	}
	f.Addresses = append(f.Addresses, address)
	if f.Method == Off {
		f.Method = Manual
	}
}

func (c *Settings) route(to, via, metric string) {
	f := &c.IPv4
	if strings.Contains(via, ":") {
		f = &c.IPv6
	}
	if to == "" || to == "default" || to == "0.0.0.0/0" || to == "::/0" {
		f.Gateway = via
		return
	}
	n, _ := strconv.Atoi(metric) // "" is no metric
	c.Routes = append(c.Routes, StaticRoute{to, via, n})
}

// --- Netplan

const netplanDir = "/etc/netplan"

type netplanWriter struct{ System }

func (netplanWriter) name() string { return Netplan }

var sections = map[string]string{"ethernet": "ethernets", "wifi": "wifis", VLAN: "vlans", Bridge: "bridges", Bond: "bonds"}

// cleared are the keys that Settings replace.
var cleared = []string{"dhcp4", "dhcp6", "addresses", "gateway4", "gateway6", "routes", "nameservers", "accept-ra", "link-local"}

func (w netplanWriter) read(_ context.Context, o *Overview, l *Link) (Settings, []string, error) {
	c := w.base(o, l)
	if l.Manager != Netplan { // only a default applies to it
		c.IPv4.Method, c.IPv6.Method = Auto, Auto
		return c, nil, nil
	}
	if b, err := w.FS.ReadFile("/run/NetworkManager/system-connections/netplan-" + l.Profile + ".nmconnection"); err == nil {
		return keyfile(c, parseINI(string(b)))
	}
	b, err := w.FS.ReadFile("/run/systemd/network/10-netplan-" + l.Profile + ".network")
	if err != nil {
		return c, nil, err
	}
	return networkdSettings(c, parseINI(string(b)))
}

// networkdSettings reads the file that Netplan made for networkd.
func networkdSettings(c Settings, n ini) (Settings, []string, error) {
	var extra []string
	dhcp := n.get("Network", "DHCP")
	if dhcp == "yes" || dhcp == "ipv4" {
		c.IPv4.Method = Auto
	}
	ra := n.get("Network", "IPv6AcceptRA")
	ll := n.get("Network", "LinkLocalAddressing")
	if dhcp == "yes" || dhcp == "ipv6" || ra == "yes" || ra == "" && ll != "no" {
		c.IPv6.Method = Auto
	}
	for _, a := range append(n.all("Network", "Address"), n.all("Address", "Address")...) {
		c.add(a)
	}
	c.DNS = strings.Fields(strings.Join(n.all("Network", "DNS"), " "))
	c.Search = strings.Fields(strings.Join(n.all("Network", "Domains"), " "))
	for _, g := range n.all("Network", "Gateway") {
		c.route("", g, "")
	}
	var r map[string]string
	flush := func() {
		if r != nil {
			c.route(r["Destination"], r["Gateway"], r["Metric"])
		}
		r = nil
	}
	for _, x := range n {
		if x[1] == "" {
			flush()
			if x[0] == "Route" {
				r = map[string]string{}
			}
			if x[0] == "RoutingPolicyRule" {
				extra = append(extra, "routing rules")
			}
			continue
		}
		if x[0] == "Route" {
			r[x[1]] = x[2]
			if x[1] != "Destination" && x[1] != "Gateway" && (x[1] != "Metric" || r["Destination"] == "" || r["Destination"] == "0.0.0.0/0" || r["Destination"] == "::/0") {
				extra = append(extra, "a route with "+x[1]+"="+x[2])
			}
		}
	}
	flush()
	return c, extra, nil
}

func quoteKey(s string) string { return strings.ReplaceAll(s, ".", `\.`) }

// scratch is a private copy of the Netplan files.
type scratch struct {
	w    netplanWriter
	dir  string
	want files // as they were
}

func (w netplanWriter) scratch() (*scratch, func(), error) {
	dir, err := os.MkdirTemp("", "dast-netplan-")
	if err != nil {
		return nil, nil, err
	}
	end := func() { _ = os.RemoveAll(dir) } // only our own copy
	c := &scratch{w, dir, files{}}
	for _, d := range []string{"/usr/lib/netplan", "/lib/netplan", netplanDir, "/run/netplan"} {
		for _, p := range w.FS.Glob(d + "/*.yaml") {
			b, err := w.FS.ReadFile(p)
			if err == nil {
				err = os.MkdirAll(filepath.Join(dir, d), 0o700)
			}
			if err == nil {
				err = os.WriteFile(filepath.Join(dir, p), b, 0o600)
			}
			if err != nil {
				end()
				return nil, nil, err
			}
			if d == netplanDir {
				c.want[p] = b
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, netplanDir), 0o700); err != nil {
		end()
		return nil, nil, err
	}
	return c, end, nil
}

// netplan runs the tool on the copy. Older versions report success even for
// errors, so its words count as well.
func (c *scratch) netplan(ctx context.Context, args ...string) (string, error) {
	out, err := c.w.run(ctx, nil, "netplan", append([]string{args[0], "--root-dir", c.dir}, args[1:]...)...)
	if _, msg, ok := strings.Cut(out, "Command failed:"); ok {
		err = errors.New(strings.TrimSpace(strings.ReplaceAll(msg, c.dir, "")))
	}
	if err != nil {
		return "", fmt.Errorf("netplan refuses the settings: %w", err)
	}
	return out, nil
}

func (c *scratch) set(ctx context.Context, file, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.netplan(ctx, "set", "--origin-hint", strings.TrimSuffix(path.Base(file), ".yaml"), "network."+key+"="+string(b))
	return err
}

// defines lists the files with a definition called id.
func (c *scratch) defines(id string) (out []string) {
	re := regexp.MustCompile(`(?m)^\s+["']?` + regexp.QuoteMeta(id) + `["']?\s*:`)
	for p, b := range c.want {
		if re.Match(b) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return
}

const ownNetplan = netplanDir + "/90-dast.yaml"

// put replaces the addressing of one definition and keeps everything else.
func (c *scratch) put(ctx context.Context, section, id string, v map[string]any) error {
	home, null := ownNetplan, map[string]any{}
	for _, k := range cleared {
		null[k] = nil
	}
	for _, p := range c.defines(id) {
		if err := c.set(ctx, p, section+"."+quoteKey(id), null); err != nil {
			return err
		}
		home = p
	}
	return c.set(ctx, home, section+"."+quoteKey(id), v)
}

// result compares the copy with the real files.
func (c *scratch) result(ctx context.Context) (files, error) {
	if _, err := c.netplan(ctx, "generate"); err != nil {
		return nil, err
	}
	out := files{}
	l, err := filepath.Glob(filepath.Join(c.dir, netplanDir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	for _, h := range l {
		b, err := os.ReadFile(h)
		if err != nil {
			return nil, err
		}
		if p := netplanDir + "/" + filepath.Base(h); c.want[p] == nil || string(c.want[p]) != string(b) {
			out[p] = b
		}
	}
	for p := range c.want {
		if _, err := os.Stat(filepath.Join(c.dir, p)); errors.Is(err, fs.ErrNotExist) {
			out[p] = nil // netplan removes files that became empty
		}
	}
	return out, nil
}

func (s Settings) netplan() map[string]any {
	v := map[string]any{"dhcp4": s.IPv4.Method == Auto, "dhcp6": s.IPv6.Method == Auto}
	if a := append(slices.Clone(s.IPv4.Addresses), s.IPv6.Addresses...); len(a) > 0 {
		v["addresses"] = a
	}
	switch s.IPv6.Method {
	case Manual:
		v["accept-ra"] = false
	case Off:
		v["accept-ra"], v["link-local"] = false, []string{}
	}
	ns := map[string]any{}
	if len(s.DNS) > 0 {
		ns["addresses"] = s.DNS
	}
	if len(s.Search) > 0 {
		ns["search"] = s.Search
	}
	if len(ns) > 0 {
		v["nameservers"] = ns
	}
	var routes []map[string]any
	if s.IPv4.Gateway != "" {
		routes = append(routes, map[string]any{"to": "default", "via": s.IPv4.Gateway})
	}
	if s.IPv6.Gateway != "" {
		routes = append(routes, map[string]any{"to": "::/0", "via": s.IPv6.Gateway})
	}
	for _, r := range s.Routes {
		x := map[string]any{"to": r.To, "via": r.Via}
		if r.Metric > 0 {
			x["metric"] = r.Metric
		}
		routes = append(routes, x)
	}
	if routes != nil {
		v["routes"] = routes
	}
	switch s.Kind {
	case VLAN:
		v["id"], v["link"] = s.ID, s.Parent
	case Bridge:
		v["interfaces"], v["parameters"] = append([]string{}, s.Members...), map[string]any{"stp": s.STP}
	case Bond:
		v["interfaces"], v["parameters"] = s.Members, map[string]any{"mode": s.Mode, "mii-monitor-interval": 100}
	}
	return v
}

// ident is the section and name of a link in the files.
func (w netplanWriter) ident(o *Overview, name string) (section, id string) {
	l := o.Link(name)
	if l == nil {
		return "ethernets", name
	}
	if l.Manager == Netplan && l.Profile != "" {
		name = l.Profile
	}
	return sections[l.Kind], name
}

func (w netplanWriter) write(ctx context.Context, o *Overview, s Settings) (files, error) {
	c, end, err := w.scratch()
	if err != nil {
		return nil, err
	}
	defer end()
	section, id := w.ident(o, s.Name)
	if s.Kind != "" {
		section = sections[s.Kind]
	}
	for _, l := range o.Links {
		if l.Manager == Netplan && l.Profile == id && l.Name != s.Name {
			return nil, fmt.Errorf("one definition in Netplan serves %s and %s together; change the files by hand", s.Name, l.Name)
		}
	}
	v := s.netplan()
	if s.Parent != "" {
		ps, pid := w.ident(o, s.Parent)
		v["link"] = pid
		if len(c.defines(pid)) == 0 {
			p := o.Link(s.Parent)
			// What a default gave it must go on.
			auto := p != nil && slices.ContainsFunc(p.Addresses, func(a Address) bool { return a.Dynamic && a.Prefix.Addr().Is4() })
			if err := c.set(ctx, ownNetplan, ps+"."+quoteKey(pid), map[string]any{"dhcp4": auto}); err != nil {
				return nil, err
			}
		}
	}
	var members []string
	for _, m := range s.Members {
		ms, mid := w.ident(o, m)
		members = append(members, mid)
		if err := c.put(ctx, ms, mid, map[string]any{"dhcp4": false, "dhcp6": false}); err != nil {
			return nil, err
		}
	}
	if members != nil {
		v["interfaces"] = members
		// Lists of several steps add up, so start with an empty one.
		for _, p := range c.defines(id) {
			if err := c.set(ctx, p, section+"."+quoteKey(id)+".interfaces", nil); err != nil {
				return nil, err
			}
		}
	}
	if err := c.put(ctx, section, id, v); err != nil {
		return nil, err
	}
	// A file in /usr or /run may add something that DAST cannot change.
	got, err := c.netplan(ctx, "get", "network."+section+"."+quoteKey(id)+".addresses")
	if err != nil {
		return nil, err
	}
	if n, want := strings.Count("\n"+got, "\n- "), len(s.IPv4.Addresses)+len(s.IPv6.Addresses); n != want {
		return nil, fmt.Errorf("another Netplan file outside %s also sets addresses for %s", netplanDir, s.Name)
	}
	return c.result(ctx)
}

func (w netplanWriter) remove(ctx context.Context, o *Overview, l *Link) (files, error) {
	if l.Manager != Netplan {
		return nil, fmt.Errorf("%s is not defined in Netplan", l.Name)
	}
	c, end, err := w.scratch()
	if err != nil {
		return nil, err
	}
	defer end()
	section, id := w.ident(o, l.Name)
	for _, p := range c.defines(id) {
		if err := c.set(ctx, p, section+"."+quoteKey(id), nil); err != nil {
			return nil, err
		}
	}
	return c.result(ctx)
}

func (netplanWriter) before(context.Context, []string) error { return nil }

func (w netplanWriter) after(ctx context.Context, links []string, gone bool) error {
	// Netplan starts networkd even if it only names links for NetworkManager.
	// networkd would then take links over through a general rule.
	_, off := w.run(ctx, nil, "systemctl", "is-active", "--quiet", "systemd-networkd.service")
	w.often(ctx)
	out, err := w.run(ctx, nil, "netplan", "apply")
	if _, msg, ok := strings.Cut(out, "Command failed:"); ok && err == nil {
		err = errors.New(strings.TrimSpace(msg))
	}
	if err == nil && off != nil && w.rendererNM() {
		// While it ran, it may have taken away addresses that NetworkManager
		// had set. NetworkManager does not notice, but looks again at a start.
		if err = w.stopNetworkd(ctx); err == nil {
			w.often(ctx)
			_, err = w.run(ctx, nil, "systemctl", "restart", "NetworkManager.service")
		}
		if err == nil {
			err = w.raise(ctx, w.stored())
		}
	}
	if err != nil {
		return err
	}
	// Netplan leaves links behind that its files no longer mention.
	if gone && w.FS.Exists("/sys/class/net/"+links[0]) {
		_, err = w.run(ctx, nil, "ip", "link", "delete", links[0])
	}
	return err
}

// stored lists the links that Netplan defined for NetworkManager, members of
// bridges and bonds last. Wi-Fi and cards without a cable cannot be raised.
func (s System) stored() (out []string) {
	var members []string
	for _, p := range s.FS.Glob("/run/NetworkManager/system-connections/netplan-*.nmconnection") {
		c := parseINI(s.FS.ReadString(p))
		l := c.get("connection", "interface-name")
		dir := "/sys/class/net/" + l
		switch {
		case l == "", strings.Contains(l, "/"), c.get("connection", "type") == "wifi", s.FS.Exists(dir+"/device") && s.FS.ReadString(dir+"/carrier") != "1":
		case c.get("connection", "master") != "" || c.get("connection", "controller") != "":
			members = append(members, l)
		default:
			out = append(out, l)
		}
	}
	return append(out, members...)
}

// often lets services start again although they did so several times within
// seconds, as when a change is taken back at once. systemd would refuse.
func (s System) often(ctx context.Context) {
	for _, u := range []string{"systemd-networkd.service", "NetworkManager.service"} {
		_, _ = s.run(ctx, nil, "systemctl", "reset-failed", u) // fails if there is nothing to forget
	}
}

func (s System) rendererNM() bool {
	return len(s.FS.Glob("/run/NetworkManager/system-connections/netplan-*.nmconnection")) > 0 && len(s.FS.Glob("/run/systemd/network/10-netplan-*.network")) == 0
}

// stopNetworkd stops the sockets as well, which would start it again.
func (s System) stopNetworkd(ctx context.Context) error {
	_, err := s.run(ctx, nil, "systemctl", "stop", "systemd-networkd*.socket", "systemd-networkd.service")
	return err
}

// --- NetworkManager

const profileDir = "/etc/NetworkManager/system-connections/"

type nmWriter struct{ System }

func (nmWriter) name() string { return NetworkManager }

// ownUUID is the same every time, so that a plan can be repeated.
func ownUUID(name string) string {
	h := sha256.Sum256([]byte("dast network link " + name))
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80 // version 8: own scheme
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func ownProfile(name string) string { return profileDir + "dast-" + name + ".nmconnection" }

func (w nmWriter) read(_ context.Context, o *Overview, l *Link) (Settings, []string, error) {
	c := w.base(o, l)
	if l.Source == "" || l.Manager != NetworkManager {
		c.IPv4.Method, c.IPv6.Method = Auto, Auto
		return c, nil, nil
	}
	b, err := w.FS.ReadFile(l.Source)
	if err != nil {
		return c, nil, err
	}
	return keyfile(c, parseINI(string(b)))
}

// keyfile reads a profile of NetworkManager.
func keyfile(c Settings, n ini) (Settings, []string, error) {
	var extra []string
	list := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' })
	}
	for _, v := range []struct {
		section string
		f       *Family
	}{{"ipv4", &c.IPv4}, {"ipv6", &c.IPv6}} {
		switch m := n.get(v.section, "method"); m {
		case "auto", "dhcp", "":
			v.f.Method = Auto
		case "manual":
			v.f.Method = Manual
		case "disabled", "ignore":
			v.f.Method = Off
		default:
			extra = append(extra, v.section+" method "+m)
		}
		for _, x := range n {
			if x[0] != v.section {
				continue
			}
			f := strings.FieldsFunc(x[2], func(r rune) bool { return r == ',' })
			switch k := strings.TrimRight(x[1], "0123456789"); {
			case (k == "address" || k == "addresses") && len(f) > 0:
				c.add(f[0])
				if len(f) > 1 {
					v.f.Gateway = f[1]
				}
			case x[1] == "gateway":
				v.f.Gateway = x[2]
			case (k == "route" || k == "routes") && len(f) > 1:
				f = append(f, "")
				c.route(f[0], f[1], f[2])
			case k == "route" && len(f) == 1, strings.HasPrefix(x[1], "route") && strings.HasSuffix(x[1], "_options"), k == "routing-rule":
				extra = append(extra, "special routes")
			case x[1] == "dns":
				c.DNS = append(c.DNS, list(x[2])...)
			case x[1] == "dns-search":
				c.Search = append(c.Search, list(x[2])...)
			}
		}
	}
	for i, d := range c.DNS { // dns over TLS is written as address#name
		c.DNS[i], _, _ = strings.Cut(d, "#")
	}
	return c, extra, nil
}

func (s Settings) nm() []string {
	var out []string
	for _, x := range []struct {
		p  string
		f  Family
		v4 bool
	}{{"ipv4", s.IPv4, true}, {"ipv6", s.IPv6, false}} {
		var routes []string
		for _, r := range s.Routes {
			if strings.Contains(r.To, ":") == x.v4 {
				continue
			}
			v := r.To + " " + r.Via
			if r.Metric > 0 {
				v += " " + strconv.Itoa(r.Metric)
			}
			routes = append(routes, v)
		}
		search := ""
		if x.f.Method != Off && (x.v4 || s.IPv4.Method == Off) {
			search = strings.Join(s.Search, ",")
		}
		out = append(out, x.p+".method", map[string]string{Auto: "auto", Manual: "manual", Off: "disabled"}[x.f.Method],
			x.p+".gateway", "", // it cannot stay without addresses
			x.p+".addresses", strings.Join(x.f.Addresses, ","), x.p+".gateway", x.f.Gateway,
			x.p+".dns", strings.Join(of(s.DNS, x.v4), ","), x.p+".dns-search", search, x.p+".routes", strings.Join(routes, ","))
	}
	return out
}

// offline lets nmcli write a profile without touching the service.
func (w nmWriter) offline(ctx context.Context, old []byte, args ...string) ([]byte, error) {
	r, err := w.Run.Run(ctx, execx.Cmd{Name: "nmcli", Args: append([]string{"--offline", "connection"}, args...), Stdin: old, Timeout: 20 * time.Second, Env: []string{"LC_ALL=C"}})
	if err != nil {
		return nil, fmt.Errorf("NetworkManager refuses the settings: %w", err)
	}
	// Some versions print notices first, which would spoil the file.
	i := strings.Index(r.Stdout, "[connection]")
	if i < 0 {
		return nil, errors.New("NetworkManager gave no profile")
	}
	return []byte(r.Stdout[i:]), nil
}

func (w nmWriter) write(ctx context.Context, o *Overview, s Settings) (files, error) {
	out := files{}
	l := o.Link(s.Name)
	// DNS servers need a family that is switched on.
	if s.IPv4.Method == Off && len(of(s.DNS, true)) > 0 || s.IPv6.Method == Off && len(of(s.DNS, false)) > 0 {
		return nil, errors.New("NetworkManager only accepts DNS servers of a kind (IPv4 or IPv6) that is switched on")
	}
	kind := []string{"type", "ethernet"}
	switch s.Kind {
	case VLAN:
		kind = []string{"type", "vlan", "dev", s.Parent, "id", strconv.Itoa(s.ID)}
	case Bridge:
		kind = []string{"type", "bridge", "bridge.stp", map[bool]string{true: "yes", false: "no"}[s.STP]}
	case Bond:
		kind = []string{"type", "bond", "bond.options", "mode=" + s.Mode + ",miimon=100"}
	}
	var err error
	if l != nil && l.Manager == NetworkManager && strings.HasPrefix(l.Source, profileDir) {
		old, rerr := w.FS.ReadFile(l.Source)
		if rerr != nil {
			return nil, rerr
		}
		args := append([]string{"modify"}, s.nm()...)
		if s.Kind != "" && s.Kind != VLAN {
			args = append(args, kind[2:]...)
		}
		if out[l.Source], err = w.offline(ctx, old, args...); err == nil && same(string(old), string(out[l.Source])) {
			delete(out, l.Source)
		}
	} else {
		if l != nil && l.Kind == "wifi" {
			return nil, errors.New("connect to a Wi-Fi network first; its settings can be changed then")
		}
		args := append([]string{"add"}, kind...)
		args = append(args, "ifname", s.Name, "con-name", "DAST "+s.Name, "connection.uuid", ownUUID(s.Name), "connection.autoconnect-priority", "50")
		out[ownProfile(s.Name)], err = w.offline(ctx, nil, append(args, s.nm()...)...)
	}
	if err != nil {
		return nil, err
	}
	for _, m := range s.Members {
		if x := o.Link(m); x != nil && x.Master == s.Name {
			continue
		}
		if out[ownProfile(m)], err = w.offline(ctx, nil, "add", "type", "ethernet", "ifname", m, "con-name", "DAST "+m, "connection.uuid", ownUUID(m), "connection.autoconnect-priority", "50",
			"master", s.Name, "slave-type", s.Kind); err != nil {
			return nil, err
		}
	}
	for p := range w.ports(s.Name) { // former members
		if !slices.ContainsFunc(s.Members, func(m string) bool { return ownProfile(m) == p }) {
			out[p] = nil
		}
	}
	return out, nil
}

// same compares two profiles without regard to the order.
func same(a, b string) bool {
	less := func(x, y [3]string) int { return slices.Compare(x[:], y[:]) }
	x, y := parseINI(a), parseINI(b)
	x = slices.DeleteFunc(x, func(l [3]string) bool { return l[1] == "" })
	y = slices.DeleteFunc(y, func(l [3]string) bool { return l[1] == "" })
	slices.SortFunc(x, less)
	slices.SortFunc(y, less)
	return slices.Equal(x, y)
}

// ports lists DAST's profiles that make a link a member of name.
func (w nmWriter) ports(name string) map[string]string {
	out := map[string]string{}
	for _, p := range w.FS.Glob(profileDir + "dast-*.nmconnection") {
		n := parseINI(w.FS.ReadString(p))
		if slices.Contains([]string{n.get("connection", "master"), n.get("connection", "controller")}, name) {
			out[p] = n.get("connection", "interface-name")
		}
	}
	return out
}

func (w nmWriter) remove(_ context.Context, _ *Overview, l *Link) (files, error) {
	if l.Manager != NetworkManager || !strings.HasPrefix(l.Source, profileDir) {
		return nil, fmt.Errorf("%s has no stored profile in NetworkManager; another program made it", l.Name)
	}
	out := files{l.Source: nil}
	for p := range w.ports(l.Name) {
		out[p] = nil
	}
	return out, nil
}

func (nmWriter) before(context.Context, []string) error { return nil }

// profile finds the stored profile of a link, DAST's own first.
func (w nmWriter) profile(name string) string {
	best := ""
	for _, p := range w.FS.Glob(profileDir + "*") {
		b, err := w.FS.ReadFile(p)
		if err != nil {
			continue
		}
		if n := parseINI(string(b)); n.get("connection", "interface-name") == name && (best == "" || p == ownProfile(name)) {
			best = n.get("connection", "uuid")
		}
	}
	return best
}

func (w nmWriter) after(ctx context.Context, links []string, gone bool) error {
	if _, err := w.run(ctx, nil, "nmcli", "connection", "reload"); err != nil {
		return err
	}
	if gone {
		if !w.FS.Exists("/sys/class/net/" + links[0]) {
			return nil
		}
		_, err := w.run(ctx, nil, "nmcli", "--wait", "30", "device", "delete", links[0])
		if err != nil && !w.FS.Exists("/sys/class/net/"+links[0]) {
			return nil // it went by itself meanwhile
		}
		return err
	}
	for _, l := range links {
		id := w.profile(l)
		if id == "" {
			continue // NetworkManager connects it by itself if it should
		}
		// Without a cable this fails for DHCP, which is no mistake.
		if _, err := w.run(ctx, nil, "nmcli", "--wait", "45", "connection", "up", "uuid", id); err != nil && (w.FS.ReadString("/sys/class/net/"+l+"/carrier") == "1" || !w.FS.Exists("/sys/class/net/"+l)) {
			return err
		}
	}
	return nil
}

// --- ifupdown

type ifWriter struct{ System }

func (ifWriter) name() string { return Ifupdown }

// addressing are the options that Settings replace.
var addressing = []string{"address", "netmask", "broadcast", "network", "gateway", "dns-nameservers", "dns-nameserver", "dns-search", "dns-domain", "accept_ra", "autoconf", "metric", "pointopoint", "scope"}

var routeRE = regexp.MustCompile(`^ip (?:-[46] )?route add (\S+) via (\S+)(?: dev \S+)?(?: metric (\d+))?(?: \|\| true)?$`)

const offLine = "sysctl -q -w net/ipv6/conf/$IFACE/disable_ipv6=1"

func (w ifWriter) read(_ context.Context, o *Overview, l *Link) (Settings, []string, error) {
	c := w.base(o, l)
	var extra []string
	conf := readInterfaces(w.FS)
	found, v6 := false, false
	for _, s := range conf.stanzas {
		if s.kind != "iface" || s.name != l.Name {
			continue
		}
		found, v6 = true, v6 || s.family == "inet6"
		switch s.method {
		case "dhcp", "auto":
			f := &c.IPv4
			if s.family == "inet6" {
				f = &c.IPv6
			}
			f.Method = Auto
		case "static", "manual", "loopback":
		default:
			extra = append(extra, "method "+strings.Join(s.words[2:], " "))
		}
		for _, x := range s.options {
			switch x[0] {
			case "address":
				c.add(withLength(x[1], s.option("netmask")))
			case "gateway":
				c.route("", x[1], "")
			case "dns-nameservers", "dns-nameserver":
				c.DNS = append(c.DNS, strings.Fields(x[1])...)
			case "dns-search", "dns-domain":
				c.Search = append(c.Search, strings.Fields(x[1])...)
			case "up", "post-up":
				if m := routeRE.FindStringSubmatch(x[1]); m != nil {
					c.route(m[1], m[2], m[3])
				}
			}
		}
	}
	if !found {
		c.IPv4.Method = Auto
	}
	if !v6 {
		c.IPv6.Method = Auto // the kernel does it without being asked
	}
	return c, extra, nil
}

func withLength(a, mask string) string {
	if strings.Contains(a, "/") || mask == "" {
		return a
	}
	if _, err := strconv.Atoi(mask); err == nil {
		return a + "/" + mask
	}
	bits := 0
	for _, p := range strings.Split(mask, ".") {
		n, _ := strconv.Atoi(p)
		for ; n > 0; n &= n - 1 {
			bits++
		}
	}
	return a + "/" + strconv.Itoa(bits)
}

// block writes the stanzas of one link. keep are options of the old ones that
// DAST does not know.
func (s Settings) block(start string, keep []string) string {
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	common := func(v4 bool, f Family) {
		for _, r := range s.Routes {
			if strings.Contains(r.To, ":") == v4 {
				continue
			}
			v := "    up ip route add " + r.To + " via " + r.Via + " dev $IFACE"
			if r.Metric > 0 {
				v += " metric " + strconv.Itoa(r.Metric)
			}
			line("%s", v)
		}
		if v4 || s.IPv4.Method == Off {
			if len(s.DNS) > 0 {
				line("    dns-nameservers %s", strings.Join(s.DNS, " "))
			}
			if len(s.Search) > 0 {
				line("    dns-search %s", strings.Join(s.Search, " "))
			}
		}
	}
	line("%s %s", start, s.Name)
	methods := map[bool]map[string]string{true: {Auto: "dhcp", Manual: "static", Off: "manual"}, false: {Auto: "auto", Manual: "static"}}
	line("iface %s inet %s", s.Name, methods[true][s.IPv4.Method])
	if s.IPv4.Method == Manual {
		line("    address %s", s.IPv4.Addresses[0])
		if s.IPv4.Gateway != "" {
			line("    gateway %s", s.IPv4.Gateway)
		}
	}
	switch s.Kind {
	case VLAN:
		// Works without the package "vlan", which names outside of ethX.N need.
		line("    pre-up ip link set dev %s up", s.Parent)
		line("    pre-up ip link show dev $IFACE >/dev/null 2>&1 || ip link add link %s name $IFACE type vlan id %d", s.Parent, s.ID)
		line("    post-down ip link delete $IFACE")
	case Bridge:
		line("    bridge_ports %s", orNone(strings.Join(s.Members, " ")))
		line("    bridge_stp %s", map[bool]string{true: "on", false: "off"}[s.STP])
	case Bond:
		line("    bond-slaves %s", strings.Join(s.Members, " "))
		line("    bond-mode %s", s.Mode)
		line("    bond-miimon 100")
	}
	for _, k := range keep {
		line("    %s", k)
	}
	if s.IPv4.Method != Off {
		common(true, s.IPv4)
	}
	more := func(family string, l []string) {
		for _, a := range l {
			line("iface %s %s static\n    address %s", s.Name, family, a)
		}
	}
	if len(s.IPv4.Addresses) > 1 {
		more("inet", s.IPv4.Addresses[1:])
	}
	switch s.IPv6.Method {
	case Auto:
		line("iface %s inet6 auto", s.Name)
		common(false, s.IPv6)
		more("inet6", s.IPv6.Addresses)
	case Manual:
		line("iface %s inet6 static\n    address %s\n    accept_ra 0\n    autoconf 0", s.Name, s.IPv6.Addresses[0])
		if s.IPv6.Gateway != "" {
			line("    gateway %s", s.IPv6.Gateway)
		}
		common(false, s.IPv6)
		more("inet6", s.IPv6.Addresses[1:])
	case Off:
		line("iface %s inet6 manual\n    up %s\n    down sysctl -q -w net/ipv6/conf/$IFACE/disable_ipv6=0", s.Name, offLine)
	}
	return b.String()
}

// kept returns how a link is started, where it is defined, and its options
// that must not get lost.
func (n interfaces) kept(name string) (start, file string, keep []string) {
	start, file = "auto", InterfacesFile
	for _, s := range n.stanzas {
		if (s.kind == "auto" || s.kind == "allow-hotplug") && slices.Contains(s.words[1:], name) {
			start = s.kind
		}
		if s.kind != "iface" || s.name != name {
			continue
		}
		file = s.file
		for _, o := range s.options {
			known := slices.Contains(addressing, o[0]) || strings.HasPrefix(o[0], "vlan") || strings.HasPrefix(o[0], "bridge") || strings.HasPrefix(o[0], "bond") ||
				routeRE.MatchString(o[1]) || slices.ContainsFunc([]string{"ip link set dev ", "ip link show dev $IFACE", "ip link delete $IFACE"}, func(x string) bool { return strings.HasPrefix(o[1], x) }) || strings.HasPrefix(o[1], "sysctl -q -w net/ipv6/conf/$IFACE/disable_ipv6=")
			if v := o[0] + " " + o[1]; !known && !slices.Contains(keep, v) {
				keep = append(keep, v)
			}
		}
	}
	return
}

func (w ifWriter) write(ctx context.Context, o *Overview, s Settings) (files, error) {
	for _, x := range []struct{ kind, file, pkg string }{{Bridge, "/etc/network/if-pre-up.d/bridge", "bridge-utils"}, {Bond, "/etc/network/if-pre-up.d/ifenslave", "ifenslave"}} {
		if s.Kind == x.kind && !w.FS.Exists(x.file) {
			return nil, fmt.Errorf("ifupdown needs the package %s for this. Install it first", x.pkg)
		}
	}
	out := files{}
	conf := readInterfaces(w.FS)
	replace := func(name, text, file string) {
		for p, t := range conf.with(name, file, text) {
			if t != conf.files[p] {
				conf.files[p], out[p] = t, []byte(t)
			}
		}
		conf.stanzas = nil
		for _, p := range conf.order {
			conf.stanzas = append(conf.stanzas, parseInterfaces(p, conf.files[p])...)
		}
	}
	if _, ok := conf.files[InterfacesFile]; !ok {
		return nil, fmt.Errorf("%s is missing", InterfacesFile)
	}
	for _, m := range s.Members {
		start, file, keep := conf.kept(m)
		t := start + " " + m + "\niface " + m + " inet manual\n"
		for _, k := range keep {
			t += "    " + k + "\n"
		}
		replace(m, t, file)
	}
	start, file, keep := conf.kept(s.Name)
	if s.Kind != "" {
		start = "auto"
	}
	block := s.block(start, keep)
	if err := w.check(ctx, s.Name, block); err != nil {
		return nil, err
	}
	replace(s.Name, block, file)
	if !w.managedDNS() && (len(s.DNS) > 0 || len(s.Search) > 0) {
		if s.IPv4.Method == Auto || s.IPv6.Method == Auto {
			return nil, errors.New("the DHCP client writes the DNS servers here, and your own ones would be lost. Install systemd-resolved or resolvconf for that, or use fixed addresses")
		}
		if d := o.Default(); s.IPv4.Gateway != "" || s.IPv6.Gateway != "" || d != nil && d.Device == s.Name {
			out["/etc/resolv.conf"] = []byte(resolvConf(s))
		}
	}
	return out, nil
}

// managedDNS reports whether a program collects the DNS servers of all links.
func (w ifWriter) managedDNS() bool {
	return w.FS.Exists("/etc/network/if-up.d/resolved") || w.has("resolvconf")
}

func resolvConf(s Settings) string {
	t := "# Written by DAST for " + s.Name + "\n"
	for _, d := range s.DNS {
		t += "nameserver " + d + "\n"
	}
	if len(s.Search) > 0 {
		t += "search " + strings.Join(s.Search, " ") + "\n"
	}
	return t
}

// check lets ifup read the new block without doing anything.
func (w ifWriter) check(ctx context.Context, name, block string) error {
	f, err := os.CreateTemp("", "dast-interfaces-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(block)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if _, err := w.run(ctx, nil, "ifup", "--no-act", "--interfaces", f.Name(), name); err != nil {
		return fmt.Errorf("ifupdown refuses the settings: %w", err)
	}
	return nil
}

func (w ifWriter) remove(_ context.Context, _ *Overview, l *Link) (files, error) {
	if l.Manager != Ifupdown {
		return nil, fmt.Errorf("%s is not defined for ifupdown", l.Name)
	}
	out := files{}
	for p, t := range readInterfaces(w.FS).without(l.Name) {
		out[p] = []byte(t)
	}
	return out, nil
}

func (w ifWriter) started(name string) bool {
	return slices.ContainsFunc(strings.Split(w.FS.ReadString("/run/network/ifstate"), "\n"), func(l string) bool { return strings.HasPrefix(l, name+"=") })
}

func (w ifWriter) before(ctx context.Context, links []string) error {
	for _, l := range links {
		if w.started(l) {
			if _, err := w.run(ctx, nil, "ifdown", l); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w ifWriter) after(ctx context.Context, links []string, gone bool) error {
	if gone {
		if w.FS.Exists("/sys/class/net/" + links[0]) {
			if _, err := w.run(ctx, nil, "ip", "link", "delete", links[0]); err != nil {
				return err
			}
		}
		links = links[1:] // its members work on their own again
	}
	conf := readInterfaces(w.FS)
	for i := len(links) - 1; i >= 0; i-- { // members before what they belong to
		l := links[i]
		if !slices.ContainsFunc(conf.stanzas, func(s stanza) bool { return s.kind == "iface" && s.name == l }) {
			continue
		}
		// Addresses another program or the kernel left would be in the way.
		if w.FS.Exists("/sys/class/net/" + l) {
			if _, err := w.run(ctx, nil, "ip", "address", "flush", "dev", l, "scope", "global"); err != nil {
				return err
			}
		}
		if _, err := w.run(ctx, nil, "ifup", l); err != nil {
			return err
		}
	}
	return nil
}

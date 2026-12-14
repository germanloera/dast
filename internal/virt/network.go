package virt

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/docker"
	hostnet "github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/validation"
)

// Kinds of networks.
const (
	NAT      = "nat"
	Isolated = "isolated"
	Routed   = "route"
	Bridged  = "bridge"
)

// Network is a virtual network.
type Network struct {
	UUID      string   `json:"uuid"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Bridge    string   `json:"bridge,omitempty"` // link in this computer
	Subnets   []string `json:"subnets,omitempty"`
	Gateways  []string `json:"gateways,omitempty"`
	DHCP      []Span   `json:"dhcp,omitempty"`
	Hosts     []Fixed  `json:"hosts,omitempty"`
	Names     []DNS    `json:"names,omitempty"`
	Domain    string   `json:"domain,omitempty"`
	VLAN      string   `json:"vlan,omitempty"`
	Active    bool     `json:"active,omitempty"`
	Autostart bool     `json:"autostart,omitempty"`
	// Persistent networks stay after they are switched off.
	Persistent bool    `json:"persistent,omitempty"`
	Leases     []Lease `json:"leases,omitempty"`

	def *node
}

// Span is a range of addresses that are given out.
type Span struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Fixed is an address kept for one machine.
type Fixed struct {
	MAC  string `json:"mac,omitempty"`
	Name string `json:"name,omitempty"`
	IP   string `json:"ip"`
}

// DNS is a name that the network knows.
type DNS struct {
	IP    string   `json:"ip"`
	Names []string `json:"names"`
}

// Lease is an address that was given out.
type Lease struct {
	MAC     string `json:"mac"`
	Address string `json:"address"`
	Name    string `json:"name,omitempty"`
}

func network(n *node) (x Network) {
	x.def = n
	x.UUID, x.Name, x.Bridge, x.Domain = n.value("uuid"), n.value("name"), n.at("bridge").get("name"), clean(n.at("domain").get("name"))
	switch f := n.at("forward"); {
	case f == nil || f.get("mode") == "none":
		x.Kind = Isolated
	case f.get("mode") == "":
		x.Kind = NAT
	default:
		x.Kind = clean(f.get("mode"))
	}
	for _, t := range n.all("vlan/tag") {
		x.VLAN = strings.TrimPrefix(x.VLAN+","+clean(t.get("id")), ",")
	}
	for _, i := range n.all("ip") {
		a, err := netip.ParseAddr(i.get("address"))
		if err != nil {
			continue
		}
		l := atoi(i.get("prefix"))
		if m := i.get("netmask"); m != "" {
			l = bits(m)
		}
		if l <= 0 {
			l = map[bool]int{true: 24, false: 64}[a.Is4()]
		}
		x.Gateways = append(x.Gateways, a.String())
		x.Subnets = append(x.Subnets, netip.PrefixFrom(a, l).Masked().String())
		for _, r := range i.all("dhcp/range") {
			x.DHCP = append(x.DHCP, Span{clean(r.get("start")), clean(r.get("end"))})
		}
		for _, h := range i.all("dhcp/host") {
			x.Hosts = append(x.Hosts, Fixed{strings.ToLower(clean(h.get("mac"))), clean(h.get("name")), clean(h.get("ip"))})
		}
	}
	for _, h := range n.all("dns/host") {
		d := DNS{IP: clean(h.get("ip"))}
		for _, k := range h.all("hostname") {
			d.Names = append(d.Names, clean(k.value("")))
		}
		x.Names = append(x.Names, d)
	}
	return x
}

func (c client) networks(ctx context.Context) (out []Network, err error) {
	all, err := c.set(ctx, "net-list", "--all", "--uuid")
	if err != nil {
		return nil, err
	}
	flags := map[string]map[string]bool{}
	for k, a := range map[string][]string{"on": {"net-list", "--uuid"}, "auto": {"net-list", "--all", "--uuid", "--autostart"}, "stays": {"net-list", "--all", "--uuid", "--persistent"}} {
		if flags[k], err = c.set(ctx, a...); err != nil {
			return nil, err
		}
	}
	for id := range all {
		args := []string{"net-dumpxml", "--network", id}
		if flags["stays"][id] {
			args = append(args, "--inactive")
		}
		n, err := c.xml(ctx, args...)
		if missing(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		x := network(n)
		x.Active, x.Autostart, x.Persistent = flags["on"][id], flags["auto"][id], flags["stays"][id]
		if x.Active {
			x.Leases = c.leases(x)
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Network) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// leases reads the list that libvirt keeps of the addresses it gave out. virsh
// prints it only as a table for people.
func (c client) leases(n Network) (out []Lease) {
	if n.Bridge == "" || strings.Contains(n.Bridge, "/") {
		return nil
	}
	b, err := c.env.FS.ReadFile(path.Join(leaseDir, n.Bridge+".status"))
	if err != nil {
		return nil
	}
	var l []struct {
		MAC    string `json:"mac-address"`
		IP     string `json:"ip-address"`
		Name   string `json:"hostname"`
		Expiry int64  `json:"expiry-time"`
	}
	if json.Unmarshal(b, &l) != nil {
		return nil
	}
	for _, x := range l {
		if x.Expiry == 0 || x.Expiry > c.env.Now().Unix() {
			out = append(out, Lease{clean(x.MAC), clean(x.IP), clean(x.Name)})
		}
	}
	return
}

// find returns a network by its UUID.
func (v View) Network(uuid string) (Network, bool) {
	i := slices.IndexFunc(v.Networks, func(n Network) bool { return n.UUID == uuid })
	if i < 0 {
		return Network{}, false
	}
	return v.Networks[i], true
}

// users lists the machines with a card in the network.
func (n Network) users(l []Machine, running bool) (out []string) {
	for _, m := range l {
		for _, x := range []*Config{&m.Next, m.Now} {
			if x == nil || running && x != m.Now {
				continue
			}
			if slices.ContainsFunc(x.NICs, func(i NIC) bool { return i.Type == "network" && i.Source == n.Name }) {
				out = addOnce(out, m.Name)
			}
		}
	}
	return
}

// --- changes

// Actions for networks and pools.
const (
	Create = "create"
	Remove = "remove"
	Start  = "start"
	Stop   = "stop"
	Auto   = "autostart"
	Manual = "manual"
)

// NetworkParams describes a change of a virtual network.
type NetworkParams struct {
	Action string `json:"action"`
	UUID   string `json:"uuid,omitempty"`
	// The others count only for Create.
	Name   string `json:"name,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Subnet string `json:"subnet,omitempty"`
	// From and To are the addresses that are given out; empty for none.
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Domain string `json:"domain,omitempty"`
	// Bridge is an existing bridge of this computer, VLAN a tag on it.
	Bridge string `json:"bridge,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
}

// parseSubnet checks a range for a network.
func parseSubnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return p, fmt.Errorf("%q is not a range of addresses such as 192.168.150.0/24", cut(clean(s), 60))
	case !p.Addr().Is4():
		return p, errors.New("DAST makes only IPv4 networks")
	case p != p.Masked():
		return p, fmt.Errorf("%s is not a range; did you mean %s?", s, p.Masked())
	case p.Bits() < 16 || p.Bits() > 29:
		return p, errors.New("the size must be from /16 to /29")
	case !p.Addr().IsPrivate():
		return p, errors.New("use private addresses: 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. Others belong to somebody on the internet")
	}
	return p, nil
}

// ValidSubnet checks a range for a network of machines.
func ValidSubnet(s string) error { _, err := parseSubnet(s); return err }

func end(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= 1<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// busy finds what already uses a range, except the network itself.
func busy(used []docker.Range, p netip.Prefix, self string) error {
	// Docker lists its networks in any order, and the text can become part of a plan.
	used = slices.SortedFunc(slices.Values(used), func(a, b docker.Range) int {
		return cmp.Or(strings.Compare(a.What, b.What), strings.Compare(a.Prefix.String(), b.Prefix.String()))
	})
	for _, u := range used {
		if u.Prefix.Overlaps(p) && (self == "" || u.What != "the libvirt network "+self) {
			return fmt.Errorf("the addresses %s are already used by %s (%s)", p, u.What, u.Prefix)
		}
	}
	return nil
}

// Suggestion is a range for a new network.
type Suggestion struct {
	Subnet string `json:"subnet"`
	// Bridges are those of this computer that machines could join.
	Bridges []Bridge `json:"bridges,omitempty"`
}

// Bridge is a bridge of this computer.
type Bridge struct {
	Name string `json:"name"`
	// Tags is set if it keeps VLANs apart.
	Tags    bool     `json:"tags,omitempty"`
	Members []string `json:"members,omitempty"`
}

// bridges lists the bridges that neither libvirt nor Docker made.
func bridges(ctx context.Context, env *operation.Env, nets []Network) (out []Bridge, err error) {
	o, err := hostnet.System{FS: env.FS, Run: env.Run}.Look(ctx)
	if err != nil {
		return nil, err
	}
	for _, l := range o.Links {
		if l.Kind != hostnet.Bridge || l.Name == "docker0" || strings.HasPrefix(l.Name, "br-") && len(l.Name) == 15 || strings.HasPrefix(l.Name, "virbr") ||
			slices.ContainsFunc(nets, func(n Network) bool { return n.Bridge == l.Name && n.Kind != Bridged }) {
			continue
		}
		b := Bridge{Name: l.Name, Tags: env.FS.ReadString("/sys/class/net/"+l.Name+"/bridge/vlan_filtering") == "1"}
		for _, x := range o.Links {
			if x.Master == l.Name {
				b.Members = append(b.Members, x.Name)
			}
		}
		out = append(out, b)
	}
	return out, nil
}

func suggest(ctx context.Context, env *operation.Env, _ struct{}) (any, error) {
	used, err := docker.Used(ctx, env)
	if err != nil {
		return nil, err
	}
	var s Suggestion
	for i := 150; i < 255 && s.Subnet == ""; i++ {
		if p := netip.MustParsePrefix(fmt.Sprintf("192.168.%d.0/24", i)); busy(used, p, "") == nil {
			s.Subnet = p.String()
		}
	}
	for i := 100; i < 255 && s.Subnet == ""; i++ {
		if p := netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/24", i)); busy(used, p, "") == nil {
			s.Subnet = p.String()
		}
	}
	c, err := connect(ctx, env)
	if err != nil {
		return nil, err
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return nil, err
	}
	s.Bridges, err = bridges(ctx, env, nets)
	return s, err
}

// checkBridge makes sure that a bridge can be joined with a tag.
func checkBridge(ctx context.Context, env *operation.Env, c client, nets []Network, name string, vlan int) error {
	l, err := bridges(ctx, env, nets)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(l, func(b Bridge) bool { return b.Name == name })
	switch {
	case i < 0:
		return fmt.Errorf("there is no bridge %q of this computer. Make one under Network Management first; there it returns by itself if it cuts off your connection", cut(clean(name), 20))
	case vlan < 0 || vlan > 4094:
		return errors.New("a VLAN has a number from 1 to 4094")
	case vlan == 0:
		return nil
	case !l[i].Tags:
		return fmt.Errorf("the bridge %s does not keep VLANs apart (vlan_filtering is off), so the number would have no effect. Make a VLAN and a bridge on it under Network Management, and use that bridge without a number", name)
	}
	if v, err := c.version(ctx); err != nil || v < 11000 {
		return errors.Join(err, errors.New("only libvirt 11 and later can use VLANs on such a bridge. Make a VLAN and a bridge on it under Network Management instead"))
	}
	return nil
}

func changeNetwork(ctx context.Context, env *operation.Env, t *task, p NetworkParams) error {
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return err
	}
	if p.Action == Create {
		return makeNetwork(ctx, env, t, c, nets, p)
	}
	n, ok := View{Networks: nets}.Network(p.UUID)
	if !ok {
		return errors.New("this network does not exist any more")
	}
	ms, err := c.machines(ctx)
	if err != nil {
		return err
	}
	subject := "network " + n.Name
	t.state(n.def.canon(), fmt.Sprint(n.Active, n.Autostart))
	read := func(ctx context.Context) (Network, bool, error) {
		l, err := c.networks(ctx)
		x, ok := View{Networks: l}.Network(n.UUID)
		return x, ok, err
	}
	t.same = func(ctx context.Context) error {
		x, ok, err := read(ctx)
		if err == nil && (!ok || x.Active != n.Active || x.Autostart != n.Autostart || x.def.canon() != n.def.canon()) {
			err = errors.New("the network is not as it was before")
		}
		return err
	}
	want := func(f func(Network) bool) {
		t.verify = func(ctx context.Context) error {
			x, ok, err := read(ctx)
			if err == nil && (!ok || !f(x)) {
				err = errors.New("the network does not have the wanted state")
			}
			return err
		}
	}
	on := func(ctx context.Context) error { return c.do(ctx, "net-start", "--network", n.UUID) }
	off := func(ctx context.Context) error { return c.do(ctx, "net-destroy", "--network", n.UUID) }
	auto := func(b bool) func(context.Context) error {
		return func(ctx context.Context) error {
			a := []string{"net-autostart", "--network", n.UUID}
			if !b {
				a = append(a, "--disable")
			}
			return c.do(ctx, a...)
		}
	}
	t.plan.Undo = "the network returns to its old state"
	switch p.Action {
	case Start:
		if t.plan.Nothing = n.Active; n.Active {
			return nil
		}
		if err := free(ctx, env, n); err != nil {
			return err
		}
		t.plan.Summary = "Start the network " + n.Name
		t.change(subject, "start", "%s", n.words())
		t.step("start the network", on, func(ctx context.Context) error {
			if x, _, err := read(ctx); err != nil || !x.Active {
				return err
			}
			return off(ctx)
		})
		want(func(x Network) bool { return x.Active })
	case Stop:
		if t.plan.Nothing = !n.Active; !n.Active {
			return nil
		}
		if !n.Persistent {
			return errors.New("this network exists only while it runs. DAST did not make it and does not end it")
		}
		if l := n.users(ms, true); len(l) > 0 {
			return fmt.Errorf("these running machines use the network: %s. They would lose their connection until their next start, so switch them off first", strings.Join(l, ", "))
		}
		t.plan.Summary = "Switch off the network " + n.Name
		t.change(subject, "stop", "machines that use it cannot start until it runs again")
		if n.Autostart {
			t.warn("it starts again with the computer")
		}
		t.step("stop the network", off, func(ctx context.Context) error {
			if x, _, err := read(ctx); err != nil || x.Active {
				return err
			}
			return on(ctx)
		})
		want(func(x Network) bool { return !x.Active })
	case Auto, Manual:
		b := p.Action == Auto
		if t.plan.Nothing = n.Autostart == b; t.plan.Nothing {
			return nil
		}
		t.plan.Summary = map[bool]string{true: "Start the network " + n.Name + " with the computer", false: "Do not start the network " + n.Name + " with the computer"}[b]
		t.change(subject, map[bool]string{true: "starts with the computer", false: "only by hand"}[b], "")
		t.step("set the start", auto(b), auto(!b))
		want(func(x Network) bool { return x.Autostart == b })
	case Remove:
		if !n.Persistent {
			return errors.New("this network exists only while it runs. DAST did not make it and does not remove it")
		}
		if l := n.users(ms, false); len(l) > 0 {
			return fmt.Errorf("these machines use the network: %s. Give them another one first", strings.Join(l, ", "))
		}
		l, unknown := snapshotUsers(ctx, c, ms, func(x Config) bool {
			return slices.ContainsFunc(x.NICs, func(i NIC) bool { return i.Type == "network" && i.Source == n.Name })
		})
		if len(l) > 0 {
			t.warn("snapshots of these machines need the network and cannot be returned to without it: %s", strings.Join(l, ", "))
		}
		if len(unknown) > 0 {
			t.warn("DAST cannot tell whether snapshots of these machines need the network: %s", strings.Join(unknown, ", "))
		}
		t.plan.Summary = "Remove the network " + n.Name
		t.change(subject, "remove", "%s", n.words())
		if len(n.Hosts)+len(n.Names) > 0 {
			t.warn("%s and %s go with it", plural(len(n.Hosts), "fixed address", "fixed addresses"), plural(len(n.Names), "name", "names"))
		}
		t.plan.Files = append(t.plan.Files, operation.FileChange{Path: path.Join(networkDir, n.Name+".xml"), Action: "delete"})
		t.plan.Undo = "the network is made again as it was"
		text := n.def.String()
		if n.Active {
			t.step("stop the network", off, func(ctx context.Context) error {
				if x, _, err := read(ctx); err != nil || x.Active {
					return err
				}
				return on(ctx)
			})
		}
		t.step("remove the definition", func(ctx context.Context) error { return c.do(ctx, "net-undefine", "--network", n.UUID) }, func(ctx context.Context) error {
			if _, ok, err := read(ctx); err != nil || ok {
				return err
			}
			err := c.feed(ctx, text, "net-define", "--file", input)
			if err == nil && n.Autostart {
				err = auto(true)(ctx)
			}
			return err
		})
		t.verify = func(ctx context.Context) error {
			if _, ok, err := read(ctx); err != nil || ok {
				return errors.Join(err, errors.New("the network is still there"))
			}
			return nil
		}
	default:
		return fmt.Errorf("unknown action %q", clean(p.Action))
	}
	return nil
}

// words describe a network in one line.
func (n Network) words() string {
	s := KindWords(n.Kind)
	if n.Kind == Bridged {
		s += " " + n.Bridge
	}
	if n.VLAN != "" {
		s += ", VLAN " + n.VLAN
	}
	if len(n.Subnets) > 0 {
		s += ", addresses " + strings.Join(n.Subnets, ", ")
	}
	return s
}

// KindWords explains a kind of network.
func KindWords(k string) string {
	switch k {
	case NAT:
		return "machines reach the outside through this computer (NAT)"
	case Isolated:
		return "machines reach only each other and this computer"
	case Routed:
		return "routed without changing addresses"
	case Bridged:
		return "machines are in the same network as this computer, over the bridge"
	}
	return "kind " + k
}

// free makes sure that nothing else uses the addresses of a network.
func free(ctx context.Context, env *operation.Env, n Network) error {
	if len(n.Subnets) == 0 {
		return nil
	}
	used, err := docker.Used(ctx, env)
	if err != nil {
		return fmt.Errorf("DAST cannot tell whether the addresses are free: %w", err)
	}
	for _, s := range n.Subnets {
		p, err := netip.ParsePrefix(s)
		if err == nil {
			err = busy(used, p, n.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func makeNetwork(ctx context.Context, env *operation.Env, t *task, c client, nets []Network, p NetworkParams) error {
	if err := ValidName(p.Name); err != nil {
		return fmt.Errorf("name: %w", err)
	}
	if slices.ContainsFunc(nets, func(n Network) bool { return n.Name == p.Name }) {
		return fmt.Errorf("there is already a network %s", p.Name)
	}
	if p.UUID != "" {
		return errors.New("a new network gets its UUID from DAST")
	}
	id := newUUID()
	n := elem("network").with(elem("name").put(p.Name), elem("uuid").put(id))
	var starts, stops string
	switch p.Kind {
	case Bridged:
		if p.Subnet != "" || p.From != "" || p.To != "" || p.Domain != "" {
			return errors.New("in such a network the addresses come from outside, so none can be chosen")
		}
		if err := checkBridge(ctx, env, c, nets, p.Bridge, p.VLAN); err != nil {
			return err
		}
		n.with(elem("forward", "mode", "bridge"), elem("bridge", "name", p.Bridge))
		if p.VLAN > 0 {
			n.with(elem("vlan").with(elem("tag", "id", strconv.Itoa(p.VLAN))))
		}
	case NAT, Isolated:
		if p.Bridge != "" || p.VLAN != 0 {
			return errors.New("only a network over a bridge can have a bridge or a VLAN")
		}
		s, err := parseSubnet(p.Subnet)
		if err != nil {
			return err
		}
		if err := free(ctx, env, Network{Subnets: []string{s.String()}}); err != nil {
			return err
		}
		if p.Domain != "" {
			if err := validation.Hostname(p.Domain); err != nil {
				return err
			}
			n.with(elem("domain", "name", p.Domain, "localOnly", "yes"))
		}
		if p.Kind == NAT {
			n.with(elem("forward", "mode", "nat"))
		}
		gate := s.Addr().Next()
		mask := end(netip.PrefixFrom(netip.AddrFrom4([4]byte{}), s.Bits()))
		ip := elem("ip", "address", gate.String(), "netmask", invert(mask))
		if p.From != "" || p.To != "" {
			if err := validSpan(s, gate, p.From, p.To); err != nil {
				return err
			}
			ip.with(elem("dhcp").with(elem("range", "start", p.From, "end", p.To)))
			starts, stops = p.From, p.To
		}
		n.with(elem("bridge", "stp", "on", "delay", "0"), ip)
	default:
		return fmt.Errorf("unknown kind %q", clean(p.Kind))
	}
	x := network(n)
	t.state(p.Name)
	t.plan.Summary = "Make the network " + p.Name
	t.change("network "+p.Name, "create", "%s", x.words())
	if starts != "" {
		t.change("network "+p.Name, "gives out", "the addresses %s to %s", starts, stops)
	} else if p.Kind != Bridged {
		t.warn("it gives out no addresses, so each machine needs a fixed one")
	}
	t.change("network "+p.Name, "start", "now and with the computer")
	if p.Kind == Isolated {
		t.warn("machines in it still reach the services of this computer itself")
	}
	if p.Kind == NAT {
		t.warn("libvirt adds rules to the firewall so that the machines reach the outside")
	}
	t.plan.Artifacts = []string{path.Join(networkDir, p.Name+".xml")}
	t.plan.Undo = "the network is removed again"
	there := func(ctx context.Context) (Network, bool, error) {
		l, err := c.networks(ctx)
		x, ok := View{Networks: l}.Network(id)
		return x, ok, err
	}
	t.step("define the network", func(ctx context.Context) error { return c.feed(ctx, n.String(), "net-define", "--file", input) }, func(ctx context.Context) error {
		x, ok, err := there(ctx)
		if err != nil || !ok {
			return err
		}
		if x.Active {
			err = c.do(ctx, "net-destroy", "--network", id)
		}
		return errors.Join(err, c.do(ctx, "net-undefine", "--network", id))
	})
	t.step("start the network", func(ctx context.Context) error { return c.do(ctx, "net-start", "--network", id) }, nil)
	t.step("start it with the computer", func(ctx context.Context) error { return c.do(ctx, "net-autostart", "--network", id) }, nil)
	t.verify = func(ctx context.Context) error {
		x, ok, err := there(ctx)
		if err != nil {
			return err
		}
		if !ok || !x.Active || !x.Autostart {
			return errors.New("the network does not run")
		}
		if s := lacks(n, x.def); s != "" {
			return fmt.Errorf("libvirt did not take over: %s", s)
		}
		return nil
	}
	t.same = func(ctx context.Context) error {
		if _, ok, err := there(ctx); err != nil || ok {
			return errors.Join(err, errors.New("the network is still there"))
		}
		return nil
	}
	return nil
}

func invert(a netip.Addr) string {
	b := a.As4()
	for i := range b {
		b[i] = ^b[i]
	}
	return netip.AddrFrom4(b).String()
}

func validSpan(s netip.Prefix, gate netip.Addr, from, to string) error {
	a, err1 := netip.ParseAddr(from)
	b, err2 := netip.ParseAddr(to)
	last := end(s)
	switch {
	case err1 != nil || err2 != nil:
		return errors.New("enter the first and the last address to give out")
	case !s.Contains(a) || !s.Contains(b) || b.Less(a) || a == s.Addr() || b == last:
		return fmt.Errorf("the addresses to give out must be in %s, between its first and last one", s)
	case !gate.Less(a) && !b.Less(gate):
		return fmt.Errorf("%s is the address of this computer in the network and cannot be given out", gate)
	}
	return nil
}

// HostParams adds or removes a fixed address or a name in a network.
type HostParams struct {
	UUID   string `json:"uuid"`
	Remove bool   `json:"remove,omitempty"`
	// MAC is set for a fixed address, and empty for a name only.
	MAC  string `json:"mac,omitempty"`
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
}

func changeHost(ctx context.Context, env *operation.Env, t *task, p HostParams) error {
	c, err := connect(ctx, env)
	if err != nil {
		return err
	}
	nets, err := c.networks(ctx)
	if err != nil {
		return err
	}
	n, ok := View{Networks: nets}.Network(p.UUID)
	if !ok || !n.Persistent {
		return errors.New("this network does not exist any more")
	}
	a, err := netip.ParseAddr(p.IP)
	if err != nil || !a.Is4() {
		return errors.New("enter an IPv4 address of the network")
	}
	p.MAC = strings.ToLower(p.MAC)
	if !p.Remove {
		i := slices.IndexFunc(n.Subnets, func(s string) bool { q, err := netip.ParsePrefix(s); return err == nil && q.Contains(a) })
		if i < 0 {
			return fmt.Errorf("%s is not an address of the network %s", a, n.Name)
		}
		s := netip.MustParsePrefix(n.Subnets[i])
		if a == s.Addr() || a == end(s) || slices.Contains(n.Gateways, a.String()) {
			return fmt.Errorf("%s belongs to the network itself", a)
		}
		if p.Name != "" {
			if err := validation.Hostname(p.Name); err != nil {
				return err
			}
		}
	}
	kind, entry := "ip-dhcp-host", elem("host", "mac", p.MAC)
	if p.Name != "" {
		entry.set("name", p.Name)
	}
	entry.set("ip", a.String())
	subject, action, undo := "fixed address "+a.String(), "add", "delete"
	if p.MAC == "" {
		kind, entry = "dns-host", elem("host", "ip", a.String()).with(elem("hostname").put(p.Name))
		subject = "name " + p.Name
	}
	if p.Remove {
		action, undo = undo, action
	}
	switch {
	case p.MAC != "" && p.Remove:
		i := slices.IndexFunc(n.Hosts, func(h Fixed) bool { return h.MAC == p.MAC && h.IP == a.String() && h.Name == p.Name })
		if i < 0 {
			return errors.New("there is no such fixed address any more")
		}
		t.plan.Summary = fmt.Sprintf("Give %s no fixed address any more", p.MAC)
		t.change(subject, "remove", "of %s", p.MAC)
	case p.MAC != "":
		if err := ValidMAC(p.MAC); err != nil {
			return err
		}
		if len(n.DHCP) == 0 {
			return errors.New("this network gives out no addresses, so it cannot keep one for a machine")
		}
		for _, h := range n.Hosts {
			if h.MAC == p.MAC || h.IP == a.String() || p.Name != "" && h.Name == p.Name {
				return fmt.Errorf("there is already a fixed address for %s: %s", orElse(h.MAC, h.Name), h.IP)
			}
		}
		for _, l := range n.Leases {
			if l.Address == a.String() && !strings.EqualFold(l.MAC, p.MAC) {
				return fmt.Errorf("%s is in use by %s at the moment", a, orElse(l.Name, l.MAC))
			}
		}
		t.plan.Summary = fmt.Sprintf("Always give %s the address %s", p.MAC, a)
		t.change(subject, "add", "for %s", strings.TrimSpace(p.MAC+" "+p.Name))
		t.warn("a machine that runs takes it when it asks for an address again, at the latest after its next start")
	case p.Name == "":
		return errors.New("enter a name")
	case p.Remove:
		i := slices.IndexFunc(n.Names, func(d DNS) bool { return d.IP == a.String() && slices.Equal(d.Names, []string{p.Name}) })
		if i < 0 {
			return errors.New("there is no such name any more, or it belongs to an entry with several names")
		}
		t.plan.Summary = "Remove the name " + p.Name
		t.change(subject, "remove", "which means %s", a)
	default:
		for _, d := range n.Names {
			if d.IP == a.String() || slices.Contains(d.Names, p.Name) {
				return fmt.Errorf("there is already an entry %s: %s", d.IP, strings.Join(d.Names, ", "))
			}
		}
		t.plan.Summary = fmt.Sprintf("Let the name %s mean %s", p.Name, a)
		t.change(subject, "add", "for machines in the network %s", n.Name)
	}
	t.state(n.def.canon(), fmt.Sprint(n.Active))
	t.plan.Files = []operation.FileChange{{Path: path.Join(networkDir, n.Name+".xml"), Action: "change"}}
	t.plan.Undo = "the entry is taken back"
	update := func(action string) func(context.Context) error {
		return func(ctx context.Context) error {
			a := []string{"net-update", "--network", n.UUID, "--command", action, "--section", kind, "--xml", entry.String(), "--config"}
			if n.Active {
				a = append(a, "--live")
			}
			return c.do(ctx, a...)
		}
	}
	read := func(ctx context.Context) (string, Network, error) {
		l, err := c.networks(ctx)
		x, ok := View{Networks: l}.Network(n.UUID)
		if err == nil && !ok {
			err = errors.New("the network is gone")
		}
		if err != nil {
			return "", x, err
		}
		return x.def.canon(), x, nil
	}
	t.step("change the network", update(action), func(ctx context.Context) error {
		if now, _, err := read(ctx); err != nil || now == n.def.canon() {
			return err
		}
		return update(undo)(ctx)
	})
	t.verify = func(ctx context.Context) error {
		_, x, err := read(ctx)
		if err != nil {
			return err
		}
		have := slices.ContainsFunc(x.Hosts, func(h Fixed) bool { return p.MAC != "" && h.MAC == p.MAC && h.IP == a.String() }) ||
			slices.ContainsFunc(x.Names, func(d DNS) bool { return p.MAC == "" && d.IP == a.String() && slices.Contains(d.Names, p.Name) })
		if have == p.Remove {
			return errors.New("libvirt did not take over the change")
		}
		return nil
	}
	t.same = func(ctx context.Context) error {
		now, _, err := read(ctx)
		if err == nil && now != n.def.canon() {
			err = errors.New("the network is not as it was before")
		}
		return err
	}
	return nil
}

func orElse(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

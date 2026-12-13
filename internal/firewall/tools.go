package firewall

import (
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/execx"
)

// Edit is a change of the rules.
type Edit struct {
	Rule   Rule `json:"rule"`
	Remove bool `json:"remove,omitempty"`
}

func run(ctx context.Context, s System, args []string) error {
	_, err := s.out(ctx, args[0], args[1:]...)
	return err
}

// --- UFW

type ufw struct{ System }

func (ufw) name() string { return UFW }

// value reads KEY=value or KEY="value".
func (s System) value(file, key string) string {
	for _, l := range strings.Split(s.FS.ReadString(file), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == key {
			return strings.ToLower(strings.Trim(v, `"' `))
		}
	}
	return ""
}

func (u ufw) active(context.Context) bool { return u.value("/etc/ufw/ufw.conf", "ENABLED") == "yes" }

func (ufw) files() []string {
	return []string{"/etc/ufw/ufw.conf", "/etc/ufw/user.rules", "/etc/ufw/user6.rules"}
}

func (u ufw) read(_ context.Context, v *View) error {
	v.Incoming = map[string]string{"accept": Allow, "drop": Deny, "reject": Deny}[u.value("/etc/default/ufw", "DEFAULT_INPUT_POLICY")]
	if l := u.value("/etc/ufw/ufw.conf", "LOGLEVEL"); l != "" && l != "off" {
		v.Logs = true
	}
	var all [2][]Rule
	for i, f := range []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules"} {
		b, err := u.FS.ReadFile(f)
		if err != nil {
			return err
		}
		all[i] = parseUFW(string(b))
	}
	// A rule for everybody stands in both files. It is shown once, and one
	// that is only there for IPv6 keeps its own place.
	v.Rules = all[0]
	for _, r := range all[1] {
		if !slices.ContainsFunc(all[0], func(x Rule) bool { return x.same(r) && x.Action == r.Action && x.Special == r.Special }) {
			if r.From == "" {
				r.Family = "ipv6"
			}
			v.Rules = append(v.Rules, r)
		}
	}
	for i, r := range v.Rules[:len(all[0])] {
		if r.From == "" && !slices.ContainsFunc(all[1], func(x Rule) bool { return x.same(r) && x.Action == r.Action }) && u.value("/etc/default/ufw", "IPV6") == "yes" {
			v.Rules[i].Family = "ipv4"
		}
	}
	return nil
}

// parseUFW reads the lines that UFW writes for itself:
// ### tuple ### ACTION PROTO DPORT DST SPORT SRC [DAPP SAPP] DIRECTION [comment=HEX]
func parseUFW(text string) (out []Rule) {
	for _, l := range strings.Split(text, "\n") {
		rest, ok := strings.CutPrefix(l, "### tuple ### ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		r := Rule{}
		if len(f) > 0 && strings.HasPrefix(f[len(f)-1], "comment=") {
			b, _ := hex.DecodeString(strings.TrimPrefix(f[len(f)-1], "comment=")) // a broken one is left out
			r.Comment, f = string(b), f[:len(f)-1]
		}
		if len(f) < 7 {
			out = append(out, Rule{Special: "not understood: " + rest})
			continue
		}
		everybody := func(s string) bool { return s == "0.0.0.0/0" || s == "::/0" || s == "any" }
		action, _, _ := strings.Cut(f[0], "_") // allow_log
		r.Action = map[string]string{"allow": Allow, "limit": Limit, "deny": Deny, "reject": Deny}[action]
		if f[1] != "any" {
			r.Proto = f[1]
		}
		if f[2] != "any" {
			r.Ports = strings.Split(f[2], ",")
		}
		if !everybody(f[5]) {
			r.From = f[5]
		}
		dir := f[len(f)-1]
		switch {
		case r.Action == "":
			r.Special = "for connections through this computer: " + rest
		case dir != "in":
			r.Special = "only for the link " + strings.TrimPrefix(dir, "in_")
		case !everybody(f[3]):
			r.Special = "only to the address " + f[3]
		case f[4] != "any":
			r.Special = "only from port " + f[4]
		case len(f) > 7:
			r.Service = strings.ReplaceAll(strings.ReplaceAll(f[6], "%20", " "), "-", "")
			r.Special = "made from an application profile"
		case f[0] != action || action == "reject":
			r.Special = "a special form (" + f[0] + ")"
		case r.Proto != "" && r.Proto != "tcp" && r.Proto != "udp":
			r.Special = "for the protocol " + r.Proto
		}
		out = append(out, r)
	}
	return
}

func (ufw) spec(r Rule) []string {
	var a []string
	if r.Proto != "" {
		a = append(a, "proto", r.Proto)
	}
	from := r.From
	if from == "" {
		from = "any"
	}
	a = append(a, "from", from, "to", "any")
	if len(r.Ports) > 0 {
		a = append(a, "port", strings.Join(r.Ports, ","))
	}
	return a
}

func (u ufw) commands(c []Edit, _ bool) (out [][]string) {
	for _, e := range c {
		a := []string{"ufw"}
		switch {
		case e.Remove:
			a = append(a, "--force", "delete")
		case e.Rule.Action == Deny:
			a = append(a, "prepend") // the first rule that fits decides
		}
		a = append(append(a, e.Rule.Action), u.spec(e.Rule)...)
		if e.Rule.Comment != "" && !e.Remove {
			a = append(a, "comment", e.Rule.Comment)
		}
		out = append(out, a)
	}
	return
}

func (u ufw) reload(ctx context.Context, active bool) error {
	if !active {
		// The file says so already; this only empties the kernel.
		return run(ctx, u.System, []string{"ufw", "--force", "disable"})
	}
	// "enable" does nothing if the file already says that it is active.
	return run(ctx, u.System, []string{"ufw", "reload"})
}

func (u ufw) power(ctx context.Context, on bool) error {
	if on && u.FS.Exists("/run/systemd/system") {
		if err := run(ctx, u.System, []string{"systemctl", "enable", "ufw.service"}); err != nil {
			return err
		}
	}
	if !on {
		return u.reload(ctx, false)
	}
	return run(ctx, u.System, []string{"ufw", "--force", "enable"})
}

// --- firewalld

type firewalld struct{ System }

func (firewalld) name() string { return Firewalld }

func (f firewalld) active(ctx context.Context) bool {
	out, err := f.out(ctx, "firewall-cmd", "--state")
	return err == nil && strings.TrimSpace(out) == "running"
}

const (
	zoneDir    = "/etc/firewalld/zones/"
	zoneSystem = "/usr/lib/firewalld/zones/"
)

type xmlPort struct {
	Port     string `xml:"port,attr"`
	Protocol string `xml:"protocol,attr"`
}

type xmlZone struct {
	Target   string `xml:"target,attr"`
	Services []struct {
		Name string `xml:"name,attr"`
	} `xml:"service"`
	Ports     []xmlPort  `xml:"port"`
	Protocols []struct{} `xml:"protocol"`
	Rules     []struct {
		Family string `xml:"family,attr"`
		Source *struct {
			Address string `xml:"address,attr"`
			Invert  string `xml:"invert,attr"`
			MAC     string `xml:"mac,attr"`
			IPSet   string `xml:"ipset,attr"`
		} `xml:"source"`
		Dest    *struct{} `xml:"destination"`
		Port    *xmlPort  `xml:"port"`
		Service *struct {
			Name string `xml:"name,attr"`
		} `xml:"service"`
		Accept *struct {
			Limit *struct{} `xml:"limit"`
		} `xml:"accept"`
		Reject   *struct{} `xml:"reject"`
		Drop     *struct{} `xml:"drop"`
		Priority string    `xml:"priority,attr"`
	} `xml:"rule"`
}

// zones lists those in use. The default one serves every link that has no
// other, so it comes first.
func (f firewalld) zones(ctx context.Context, active bool) ([]string, error) {
	out := []string{}
	for _, l := range strings.Split(f.FS.ReadString("/etc/firewalld/firewalld.conf"), "\n") {
		if v, ok := strings.CutPrefix(l, "DefaultZone="); ok {
			out = append(out, strings.TrimSpace(v))
		}
	}
	if len(out) == 0 {
		out = append(out, "public")
	}
	if !active {
		return out, nil
	}
	t, err := f.out(ctx, "firewall-cmd", "--get-active-zones")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(t, "\n") {
		if w := strings.Fields(l); len(w) > 0 && !strings.HasPrefix(l, " ") && !slices.Contains(out, w[0]) {
			out = append(out, w[0])
		}
	}
	return out, nil
}

func (f firewalld) service(name string) ([]xmlPort, bool) {
	for _, d := range []string{"/etc/firewalld/services/", "/usr/lib/firewalld/services/"} {
		var s struct {
			Ports []xmlPort `xml:"port"`
		}
		if b, err := f.FS.ReadFile(d + path.Base(name) + ".xml"); err == nil && xml.Unmarshal(b, &s) == nil {
			return s.Ports, true
		}
	}
	return nil, false
}

func (f firewalld) read(ctx context.Context, v *View) error {
	zones, err := f.zones(ctx, v.Active)
	if err != nil {
		return err
	}
	v.Zones, v.Incoming, v.Logs = zones, Deny, !slices.Contains([]string{"", "off"}, f.value("/etc/firewalld/firewalld.conf", "LogDenied"))
	for i, z := range zones {
		b, err := f.FS.ReadFile(zoneDir + path.Base(z) + ".xml")
		if err != nil {
			b, err = f.FS.ReadFile(zoneSystem + path.Base(z) + ".xml")
		}
		if err != nil {
			return err
		}
		rules, target, err := f.zone(z, b)
		if err != nil {
			return err
		}
		if i == 0 && target == "ACCEPT" {
			v.Incoming = Allow
		}
		v.Rules = append(v.Rules, rules...)
	}
	return nil
}

func (f firewalld) zone(name string, b []byte) (out []Rule, target string, err error) {
	var z xmlZone
	if err := xml.Unmarshal(b, &z); err != nil {
		return nil, "", fmt.Errorf("the zone %s cannot be read: %w", name, err)
	}
	port := func(p xmlPort) Rule {
		return Rule{Action: Allow, Proto: p.Protocol, Ports: []string{strings.ReplaceAll(p.Port, "-", ":")}, Zone: name}
	}
	service := func(n string) (Rule, bool) {
		l, ok := f.service(n)
		r := Rule{Action: Allow, Service: n, Zone: name}
		for i, p := range l {
			if i > 0 && p.Protocol != r.Proto {
				r.Proto = "" // both
			} else {
				r.Proto = p.Protocol
			}
			if q := strings.ReplaceAll(p.Port, "-", ":"); q != "" && !slices.Contains(r.Ports, q) {
				r.Ports = append(r.Ports, q)
			}
		}
		return r, ok && len(r.Ports) > 0
	}
	for _, s := range z.Services {
		r, ok := service(s.Name)
		if !ok {
			r.Special = "a service without known ports"
		}
		out = append(out, r)
	}
	for _, p := range z.Ports {
		out = append(out, port(p))
	}
	for _, x := range z.Rules {
		r, known := Rule{Zone: name}, true
		switch {
		case x.Port != nil:
			r = port(*x.Port)
		case x.Service != nil:
			r, known = service(x.Service.Name)
		case x.Source == nil:
			known = false
		}
		r.Action = Deny
		if x.Accept != nil {
			if r.Action = Allow; x.Accept.Limit != nil {
				r.Action = Limit
			}
		} else if x.Drop == nil && x.Reject == nil {
			known = false
		}
		if x.Source != nil {
			r.From = x.Source.Address
			known = known && x.Source.Invert == "" && x.Source.MAC == "" && x.Source.IPSet == ""
		}
		if !known || x.Dest != nil || x.Priority != "" && x.Priority != "0" || x.Reject != nil || r.Action == Limit || x.Source == nil || x.Service != nil {
			r.Special = "a special rule of firewalld"
		}
		out = append(out, r)
	}
	return out, z.Target, nil
}

func (f firewalld) files() []string {
	out := []string{"/etc/firewalld/firewalld.conf"}
	for _, p := range append(f.FS.Glob(zoneDir+"*.xml"), f.FS.Glob(zoneDir+"*.xml.old")...) {
		out = append(out, p)
	}
	return out
}

func rich(r Rule) string {
	var b strings.Builder
	b.WriteString("rule")
	if r.From != "" {
		family := "ipv4"
		if strings.Contains(r.From, ":") {
			family = "ipv6"
		}
		fmt.Fprintf(&b, ` family="%s" source address="%s"`, family, r.From)
	}
	if len(r.Ports) > 0 {
		fmt.Fprintf(&b, ` port port="%s" protocol="%s"`, strings.ReplaceAll(r.Ports[0], ":", "-"), r.Proto)
	}
	if r.Action == Deny {
		b.WriteString(" drop")
	} else {
		b.WriteString(" accept")
	}
	return b.String()
}

// single splits a rule into those that firewalld knows: one port and one
// protocol each.
func single(r Rule) (out []Rule) {
	protos, list := []string{r.Proto}, r.Ports
	if r.Proto == "" && len(r.Ports) > 0 {
		protos = []string{"tcp", "udp"}
	}
	if len(list) == 0 {
		return []Rule{r}
	}
	for _, p := range list {
		for _, x := range protos {
			s := r
			s.Ports, s.Proto = []string{p}, x
			out = append(out, s)
		}
	}
	return
}

func (f firewalld) commands(c []Edit, active bool) (out [][]string) {
	for _, e := range c {
		verb := "--add-"
		if e.Remove {
			verb = "--remove-"
		}
		add := func(what string) {
			a := []string{"firewall-offline-cmd"}
			if active {
				a = []string{"firewall-cmd", "--permanent"}
			} else if e.Remove && strings.HasPrefix(what, "service=") {
				what = strings.Replace(what, "service=", "service-from-zone=", 1)
			}
			out = append(out, append(a, "--zone="+e.Rule.Zone, verb+what))
		}
		if e.Rule.Service != "" {
			add("service=" + e.Rule.Service)
			continue
		}
		for _, r := range single(e.Rule) {
			if r.From == "" && r.Action == Allow {
				add("port=" + strings.ReplaceAll(r.Ports[0], ":", "-") + "/" + r.Proto)
			} else {
				add("rich-rule=" + rich(r))
			}
		}
	}
	if active {
		out = append(out, []string{"firewall-cmd", "--reload"})
	}
	return
}

func (f firewalld) reload(ctx context.Context, active bool) error {
	if !active {
		return f.power(ctx, false)
	}
	if !f.active(ctx) {
		return f.power(ctx, true)
	}
	return run(ctx, f.System, []string{"firewall-cmd", "--reload"})
}

func (f firewalld) power(ctx context.Context, on bool) error {
	verb := "disable"
	if on {
		verb = "enable"
		// Some systems mask it while UFW is in use.
		if r, err := f.Run.Run(ctx, execx.Cmd{Name: "systemctl", Args: []string{"is-enabled", "firewalld.service"}}); err != nil && strings.Contains(r.Stdout, "masked") {
			return errors.New("the service firewalld is masked; allow it under Services first")
		}
	}
	return run(ctx, f.System, []string{"systemctl", verb, "--now", "firewalld.service"})
}

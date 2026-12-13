package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Owners says whose rules for incoming connections the kernel has.
type Owners struct {
	// Names are known programs, such as ufw or "DAST protection".
	Names []string
	// Foreign are rules that none of them made, in the words of the kernel.
	Foreign []string
	Docker  bool
	chains  []string // that hold the foreign rules
}

// ownTables are tables that belong to one program as a whole.
var ownTables = map[string]string{
	"dast_guard": "DAST protection", "firewalld": Firewalld, "f2b-table": "fail2ban", "crowdsec": "CrowdSec", "crowdsec6": "CrowdSec",
	"libvirt_network": "libvirt", "docker-bridges": "Docker",
}

// ownChains are the beginnings of names of chains made by iptables users.
var ownChains = []struct{ prefix, name string }{
	{"ufw", UFW}, {"DOCKER", "Docker"}, {"LIBVIRT_", "libvirt"}, {"f2b-", "fail2ban"}, {"sshguard", "SSHGuard"}, {"KUBE-", "Kubernetes"}, {"CNI-", "containers"}, {"NETAVARK", "Podman"}, {"ts-", "Tailscale"},
}

// Owners reads the kernel. Programs that use iptables are visible to nft as
// well, so counting the tools would find every rule twice.
func (s System) Owners(ctx context.Context) (Owners, error) {
	if s.has("nft") {
		out, err := s.out(ctx, "nft", "-j", "list", "ruleset")
		if err != nil {
			return Owners{}, err
		}
		return parseRuleset(out)
	}
	var o Owners
	for _, t := range []string{"iptables-save", "ip6tables-save"} {
		if !s.has(t) {
			continue
		}
		out, err := s.out(ctx, t)
		if err != nil {
			return o, err
		}
		o.saved(out)
	}
	return o, nil
}

func (o *Owners) add(name string) {
	if name == "Docker" {
		o.Docker = true
	}
	if !slices.Contains(o.Names, name) {
		o.Names = append(o.Names, name)
	}
}

func (o *Owners) foreign(chain, text string) {
	o.Foreign = append(o.Foreign, text)
	if !slices.Contains(o.chains, chain) {
		o.chains = append(o.chains, chain)
	}
}

func chainOwner(chain string) string {
	for _, c := range ownChains {
		if strings.HasPrefix(chain, c.prefix) {
			return c.name
		}
	}
	return ""
}

// target finds where a rule jumps to.
func target(expr []map[string]json.RawMessage) string {
	for _, e := range expr {
		for _, k := range []string{"jump", "goto"} {
			var t struct{ Target string }
			if raw, ok := e[k]; ok && json.Unmarshal(raw, &t) == nil {
				return t.Target
			}
		}
	}
	return ""
}

// parseRuleset looks at the places where incoming connections are decided.
// Chains of others are reached from there.
func parseRuleset(out string) (Owners, error) {
	var o Owners
	var doc struct {
		Nftables []struct {
			Chain *struct{ Family, Table, Name, Type, Hook, Policy string }
			Rule  *struct {
				Family, Table, Chain, Comment string
				Expr                          []map[string]json.RawMessage
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return o, fmt.Errorf("unexpected answer from nft: %w", err)
	}
	entry := map[string]bool{}
	rules, closed := map[string]int{}, map[string]string{}
	for _, x := range doc.Nftables {
		if c := x.Chain; c != nil {
			if n := ownTables[c.Table]; n != "" {
				o.add(n)
				continue
			}
			if n := chainOwner(c.Name); n == "Docker" {
				o.add(n)
			}
			if c.Type == "filter" && c.Hook == "input" {
				id := c.Family + " " + c.Table + " " + c.Name
				if entry[id] = true; c.Policy == "drop" {
					closed[id] = id + ": everything without a rule is dropped"
				}
			}
		}
		if r := x.Rule; r != nil && ownTables[r.Table] == "" {
			id := r.Family + " " + r.Table + " " + r.Chain
			if !entry[id] {
				continue
			}
			if n := chainOwner(target(r.Expr)); n != "" {
				rules[id]++
				o.add(n)
				continue
			}
			b, _ := json.Marshal(r.Expr) // it came as JSON
			o.foreign(id, id+": "+string(b))
		}
	}
	for id, text := range closed {
		if rules[id] == 0 {
			o.foreign(id, text)
		}
	}
	// UFW leaves its empty chains behind when it is switched off; whether it
	// is active says its own configuration.
	slices.Sort(o.Names)
	slices.Sort(o.Foreign)
	slices.Sort(o.chains)
	return o, nil
}

// saved reads the output of iptables-save, for systems without nft.
func (o *Owners) saved(out string) {
	table := ""
	own, closed := 0, false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if t, ok := strings.CutPrefix(l, "*"); ok {
			table = t
		}
		if len(f) == 0 {
			continue
		}
		if c, ok := strings.CutPrefix(f[0], ":"); ok && chainOwner(c) == "Docker" {
			o.add("Docker")
		}
		if table != "filter" {
			continue
		}
		if f[0] == ":INPUT" && len(f) > 1 && f[1] == "DROP" {
			closed = true
		}
		if len(f) > 2 && f[0] == "-A" && f[1] == "INPUT" {
			to := ""
			if i := slices.IndexFunc(f, func(s string) bool { return s == "-j" || s == "-g" }); i > 0 && i+1 < len(f) {
				to = f[i+1]
			}
			if n := chainOwner(to); n != "" {
				own++
				o.add(n)
			} else {
				o.Foreign = append(o.Foreign, l)
			}
		}
	}
	if closed && own == 0 {
		o.Foreign = append(o.Foreign, "INPUT: everything without a rule is dropped")
	}
	slices.Sort(o.Names)
}

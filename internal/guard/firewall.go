package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Table is the only part of the firewall that the guard ever touches.
const Table = "inet dast_guard"

// firewall is how the engine's decisions take effect.
type firewall interface {
	// load replaces the whole table in one step.
	load(ctx context.Context, ports []int, bans []Ban, now time.Time) error
	// add blocks one more address.
	add(ctx context.Context, b Ban, now time.Time) error
	// loaded returns what is really blocked, or false if the table is gone.
	loaded(ctx context.Context) (map[netip.Prefix]bool, bool, error)
	remove(ctx context.Context) error
}

type nft struct{ run execx.Runner }

func (n nft) apply(ctx context.Context, script string) error {
	_, err := n.run.Run(ctx, execx.Cmd{Name: "nft", Args: []string{"-f", "-"}, Stdin: []byte(script), Timeout: time.Minute})
	return err
}

// element writes a ban for a set. The kernel ends it by itself, never later
// than the engine does.
func element(b Ban, now time.Time) string {
	s := b.Net.Addr().String()
	if !b.Until.IsZero() {
		s += " timeout " + strconv.Itoa(max(1, int(b.Left(now)/time.Second))) + "s"
	}
	return s
}

func setOf(b Ban) string {
	if b.Net.Addr().Is4() {
		return "ban4"
	}
	return "ban6"
}

// script describes the table. A ban applies to the protected ports only, so a
// blocked person can still use other services of this computer. The chain has
// its own place before the usual filters; "accept" there ends only this chain,
// so all other rules still decide about everything else.
func script(ports []int, bans []Ban, now time.Time) string {
	elems := map[string][]string{}
	for _, b := range bans {
		elems[setOf(b)] = append(elems[setOf(b)], element(b, now))
	}
	var l []string
	for _, p := range ports {
		l = append(l, strconv.Itoa(p))
	}
	dport := "tcp dport { " + strings.Join(l, ", ") + " }"
	var s strings.Builder
	// Creating it first makes the deletion work whether it exists or not.
	fmt.Fprintf(&s, "table %s {}\ndelete table %s\ntable %s {\n", Table, Table, Table)
	for _, x := range [][2]string{{"ban4", "ipv4_addr"}, {"ban6", "ipv6_addr"}} {
		fmt.Fprintf(&s, "\tset %s {\n\t\ttype %s\n\t\tflags timeout\n", x[0], x[1])
		if e := elems[x[0]]; len(e) > 0 {
			fmt.Fprintf(&s, "\t\telements = { %s }\n", strings.Join(e, ", "))
		}
		s.WriteString("\t}\n")
	}
	fmt.Fprintf(&s, "\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n\t\tip saddr @ban4 %s counter drop\n\t\tip6 saddr & ffff:ffff:ffff:ffff:: @ban6 %s counter drop\n\t}\n}\n", dport, dport)
	return s.String()
}

func (n nft) load(ctx context.Context, ports []int, bans []Ban, now time.Time) error {
	return n.apply(ctx, script(ports, bans, now))
}

func (n nft) add(ctx context.Context, b Ban, now time.Time) error {
	return n.apply(ctx, fmt.Sprintf("add element %s %s { %s }\n", Table, setOf(b), element(b, now)))
}

func (n nft) remove(ctx context.Context) error {
	return n.apply(ctx, fmt.Sprintf("table %s {}\ndelete table %s\n", Table, Table))
}

func (n nft) loaded(ctx context.Context) (map[netip.Prefix]bool, bool, error) {
	r, err := n.run.Run(ctx, execx.Cmd{Name: "nft", Args: append([]string{"-j", "list", "table"}, strings.Fields(Table)...), Timeout: time.Minute})
	var ee *execx.ExitError
	if errors.As(err, &ee) && strings.Contains(ee.Stderr, "No such file") {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return parseTable(r.Stdout)
}

// parseTable reads the answer of nft. The table counts as present only with
// both rules.
func parseTable(out string) (map[netip.Prefix]bool, bool, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Name string
				Elem []json.RawMessage
			}
			Rule *struct{ Chain string }
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, false, fmt.Errorf("unexpected answer from nft: %w", err)
	}
	have, rules := map[netip.Prefix]bool{}, 0
	for _, x := range doc.Nftables {
		if x.Rule != nil && x.Rule.Chain == "input" {
			rules++
		}
		if x.Set == nil {
			continue
		}
		for _, raw := range x.Set.Elem {
			var e struct{ Elem struct{ Val json.RawMessage } }
			if json.Unmarshal(raw, &e) == nil && e.Elem.Val != nil {
				raw = e.Elem.Val
			}
			var text string
			if json.Unmarshal(raw, &text) != nil {
				continue
			}
			if a, err := netip.ParseAddr(text); err == nil {
				have[subject(a)] = true
			}
		}
	}
	return have, rules == 2, nil
}

// sshPorts finds the ports of the SSH server in its configuration, which
// everyone may read. Without any, it is the usual one.
func sshPorts(f fsx.FS) []int {
	var ports []int
	add := func(s string) {
		if n, err := strconv.ParseUint(s, 10, 16); err == nil && n > 0 && !slices.Contains(ports, int(n)) {
			ports = append(ports, int(n))
		}
	}
	var read func(p string, depth int)
	read = func(p string, depth int) {
		for _, l := range strings.Split(f.ReadString(p), "\n") {
			x := strings.Fields(strings.Replace(strings.ReplaceAll(l, `"`, ""), "=", " ", 1))
			if len(x) < 2 {
				continue
			}
			switch strings.ToLower(x[0]) {
			case "port":
				add(x[1])
			case "listenaddress":
				if a, err := netip.ParseAddrPort(x[1]); err == nil {
					add(strconv.Itoa(int(a.Port())))
				} else if i := strings.LastIndex(x[1], ":"); i > 0 && strings.Count(x[1], ":") == 1 {
					add(x[1][i+1:])
				}
			case "include":
				for _, g := range x[1:] {
					if !path.IsAbs(g) {
						g = "/etc/ssh/" + g
					}
					for _, q := range f.Glob(g) {
						if depth < 8 {
							read(q, depth+1)
						}
					}
				}
			}
		}
	}
	read("/etc/ssh/sshd_config", 0)
	// systemd can listen for the server; its units may name other ports.
	if f.Exists("/run/systemd/system/sockets.target.wants/ssh.socket") || f.Exists("/etc/systemd/system/sockets.target.wants/ssh.socket") {
		for _, p := range append([]string{"/run/systemd/generator/ssh.socket.d/addresses.conf"}, f.Glob("/etc/systemd/system/ssh.socket.d/*.conf")...) {
			for _, l := range strings.Split(f.ReadString(p), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ListenStream="); ok {
					add(v[strings.LastIndex(v, ":")+1:])
				}
			}
		}
	}
	if len(ports) == 0 {
		return []int{22}
	}
	slices.Sort(ports)
	return ports
}

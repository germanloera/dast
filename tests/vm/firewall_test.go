//go:build vmtest && hardware

package vm

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/operation"
)

// rules are the files of both firewalls and what starts with the computer.
func (m *machine) rules() string {
	m.t.Helper()
	return m.sh("root", `cd /etc; find ufw/ufw.conf ufw/user.rules ufw/user6.rules firewalld systemd/system/*.wants systemd/system/dbus-org.fedoraproject.* \( -type f -o -type l \) 2>/dev/null | grep -v apt-listchanges.timer | sort | while read -r f; do stat -c '%n %a %u %N' "$f"; [ -L "$f" ] || sha256sum < "$f"; done`)
}

// opens tries a connection from one of the computers outside.
func (m *machine) opens(n int, host string, port int) bool {
	m.t.Helper()
	_, err := m.try("root", fmt.Sprintf(`ip netns exec n%d python3 -c 'import socket
socket.create_connection(("%s",%d),3)'`, n, host, port))
	return err == nil
}

func (m *machine) wall() (v firewall.View) {
	m.t.Helper()
	if err := json.Unmarshal(m.want(firewall.ViewID, struct{}{}, operation.Done).Data, &v); err != nil {
		m.t.Fatal(err)
	}
	return
}

// reach compares who gets through with what is expected, over IPv4 and IPv6.
func (m *machine) reach(when string, port int, want map[int]bool) {
	m.t.Helper()
	for n, w := range want {
		for _, h := range []string{fmt.Sprintf("10.99.%d.1", n), fmt.Sprintf("fd99:%d::1", n)} {
			if got := m.opens(n, h, port); got != w {
				m.t.Errorf("%s: computer %d reaches %s port %d: %v", when, n, h, port, got)
			}
		}
	}
}

// wallTest uses a firewall over SSH. The test itself comes in on port 2222,
// which DAST does not know; a rule made before lets it in and has to stay.
func wallTest(tool string) func(*machine) {
	return func(m *machine) {
		t := m.t
		zone := ""
		if tool == firewall.UFW {
			m.install("ufw nftables")
			m.sh("root", "ufw allow 2222/tcp")
		} else {
			zone = "public"
			// It would start at once and cut the test off.
			m.sh("root", "systemctl mask firewalld")
			m.install("firewalld nftables")
			m.sh("root", "systemctl unmask firewalld; systemctl disable firewalld; firewall-offline-cmd --zone=public --add-port=2222/tcp")
		}
		m.networks()
		m.sh("root", `systemd-run -q --unit web python3 -m http.server --bind :: 8080; systemd-run -q --unit web2 python3 -m http.server --bind :: 8090
for i in $(seq 60); do [ "$(ss -Hltn "sport = :8080 or sport = :8090" | wc -l)" = 2 ] && break; sleep 1; done`)
		// The table of DAST's own protection has to stay as it is.
		m.sh("root", `echo 'table inet dast_guard { chain input { type filter hook input priority -10; policy accept; ip saddr 203.0.113.5 drop; }; }' | nft -f -`)
		guarded := m.sh("root", "nft -s list table inet dast_guard")
		// Ubuntu comes with UFW, switched off.
		if v := m.wall(); v.Active || !slices.Contains(v.Installed, tool) || len(v.Foreign) != 0 {
			t.Fatalf("%+v", v)
		}
		m.reach("without a firewall", 8080, map[int]bool{1: true, 2: true})
		off := m.rules()

		on := firewall.Power{Tool: tool, On: true}
		_, r := m.plan(firewall.PowerID, on)
		if r.Plan == nil || !strings.Contains(strings.Join(r.Plan.Warnings, "\n"), "8080/tcp") {
			t.Errorf("no word about the service that can no longer be reached: %+v", r.Plan)
		}
		m.want(firewall.PowerID, on, operation.Done)
		m.reach("switched on", 22, map[int]bool{1: true})
		m.reach("switched on", 8080, map[int]bool{1: false})
		m.undo()
		m.reach("switched off again", 8080, map[int]bool{1: true})
		if a := m.rules(); a != off {
			t.Errorf("not taken back completely:\n%s\nbefore:\n%s", a, off)
		}

		// Without an answer a restart switches it off again.
		m.want(firewall.PowerID, on, operation.Done)
		m.crash()
		if v := m.wall(); v.Active {
			t.Error("still active after the restart")
		}
		if a := m.rules(); a != off {
			t.Errorf("not taken back completely by the restart:\n%s\nbefore:\n%s", a, off)
		}

		m.want(firewall.PowerID, on, operation.Done)
		m.keep()
		m.networks()
		m.sh("root", `systemd-run -q --unit web python3 -m http.server --bind :: 8080; systemd-run -q --unit web2 python3 -m http.server --bind :: 8090
for i in $(seq 60); do [ "$(ss -Hltn "sport = :8080 or sport = :8090" | wc -l)" = 2 ] && break; sleep 1; done
echo 'table inet dast_guard { chain input { type filter hook input priority -10; policy accept; ip saddr 203.0.113.5 drop; }; }' | nft -f -`)
		kept := m.rules()
		edit := func(remove bool, r ...firewall.Rule) firewall.Params {
			var p firewall.Params
			for _, x := range r {
				x.Zone = zone
				p.Edits = append(p.Edits, firewall.Edit{Rule: x, Remove: remove})
			}
			return p
		}
		all := firewall.Rule{Action: firewall.Allow, Proto: "tcp", Ports: []string{"8080"}}
		some4 := firewall.Rule{Action: firewall.Allow, Proto: "tcp", Ports: []string{"8090"}, From: "10.99.1.0/24"}
		some6 := firewall.Rule{Action: firewall.Allow, Proto: "tcp", Ports: []string{"8090"}, From: "fd99:1::/64"}
		block4, block6 := firewall.Rule{Action: firewall.Deny, From: "10.99.2.2"}, firewall.Rule{Action: firewall.Deny, From: "fd99:2::2"}
		m.want(firewall.ChangeID, edit(false, all, some4, some6, block4, block6), operation.Done)
		m.reach("rules", 8080, map[int]bool{1: true, 2: false, 3: true})
		m.reach("rules", 8090, map[int]bool{1: true, 3: false})
		m.reach("rules", 22, map[int]bool{1: true, 2: false})
		if who := m.wall().Public(8090, "tcp"); who != "10.99.1.0/24, fd99:1::/64" {
			t.Errorf("DAST says that port 8090 is open to: %s", who)
		}
		m.undo()
		if a := m.rules(); a != kept {
			t.Errorf("not taken back completely:\n%s\nbefore:\n%s", a, kept)
		}
		m.reach("rules taken back", 8080, map[int]bool{1: false, 3: false})
		m.want(firewall.ChangeID, edit(false, all), operation.Done)
		m.keep()
		m.refused(firewall.ChangeID, edit(false, all), "already there")
		m.want(firewall.ChangeID, edit(true, all), operation.Done)
		m.keep()
		m.reach("rule removed", 8080, map[int]bool{1: false})

		// A change that fails in the middle leaves nothing behind.
		bin := map[string]string{firewall.UFW: "/usr/sbin/ufw", firewall.Firewalld: "/usr/bin/firewall-cmd"}[tool]
		m.sh("root", fmt.Sprintf(`mv %[1]s %[1]s.real; printf '#!/bin/sh\ncase "$*" in *10.99.2.2*) echo broken >&2; exit 1;; esac\nexec %[1]s.real "$@"\n' > %[1]s; chmod 755 %[1]s`, bin))
		kept = m.rules()
		m.want(firewall.ChangeID, edit(false, all, block4), operation.RolledBack)
		if a := m.rules(); a != kept {
			t.Errorf("a failure left something behind:\n%s\nbefore:\n%s", a, kept)
		}
		m.reach("after a failure", 8080, map[int]bool{1: false})
		m.sh("root", fmt.Sprintf("mv %[1]s.real %[1]s", bin))

		if a := m.sh("root", "nft -s list table inet dast_guard"); a != guarded {
			t.Errorf("DAST's own protection changed:\n%s", a)
		}
		m.sh("root", "nft list table ip filter >/dev/null 2>&1 || nft list table inet firewalld >/dev/null")
		// Rules written by hand are shown, and nothing is switched on next to them.
		m.want(firewall.PowerID, firewall.Power{Tool: tool}, operation.Done)
		m.reach("switched off", 8080, map[int]bool{1: true})
		m.undo()
		m.reach("switched on again by undo", 8080, map[int]bool{1: false})
		m.reach("switched on again by undo", 22, map[int]bool{1: true})
		m.want(firewall.PowerID, firewall.Power{Tool: tool}, operation.Done)
		m.keep()
		m.sh("root", `echo 'table inet mine { chain input { type filter hook input priority 5; policy accept; tcp dport 7777 drop; }; }' | nft -f -`)
		if v := m.wall(); len(v.Foreign) == 0 || !strings.Contains(strings.Join(v.Foreign, "\n"), "tcp dport 7777 drop") {
			t.Errorf("rules written by hand: %q", v.Foreign)
		}
		m.refused(firewall.PowerID, on, "by hand")
	}
}

// crash restarts the computer without warning, after the result of the last
// change is on the disk.
func (m *machine) crash() {
	m.t.Helper()
	m.sh("root", "sync")
	m.monitor("system_reset", map[string]any{})
	time.Sleep(5 * time.Second)
	m.reachable()
	m.sh("root", "systemctl is-system-running --wait >/dev/null || true; sleep 3")
}

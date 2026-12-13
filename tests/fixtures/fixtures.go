// Package fixtures builds small system trees for tests. They reproduce the
// identifying files of each distribution by hand; they are not complete
// captures of running systems.
package fixtures

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// Tree maps paths to content. "-> x" makes a link, "exec" an executable and a
// trailing slash a directory.
type Tree map[string]string

// Build writes the trees, later ones winning, and returns their root.
func Build(t testing.TB, trees ...Tree) string {
	t.Helper()
	root := t.TempDir()
	all := Tree{}
	for _, tr := range trees {
		for k, v := range tr {
			all[k] = v
		}
	}
	for p, s := range all {
		h := filepath.Join(root, p)
		dir, mode := filepath.Dir(h), os.FileMode(0o644)
		if strings.HasSuffix(p, "/") {
			dir = h
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(p, "/") {
			continue
		}
		var err error
		if l, ok := strings.CutPrefix(s, "-> "); ok {
			err = os.Symlink(l, h)
		} else {
			if s == "exec" {
				mode = 0o755
			}
			err = os.WriteFile(h, []byte(s), mode)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// Host returns a detection host for a tree with canned command output.
func Host(root string, out map[string]string) *detection.Host {
	return &detection.Host{FS: fsx.New(root), Run: &execx.Fake{Out: out},
		Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		Uname: func() (string, string, string, string, error) {
			return "6.12.0-test", "#1 SMP", "x86_64", "fixture", nil
		},
		Interfaces: func() ([]detection.Interface, error) {
			return []detection.Interface{{Name: "lo", Addresses: []string{"127.0.0.1/8"}}, {Name: "eth0", Addresses: []string{"10.0.2.15/24"}}}, nil
		},
		Statfs: func(string) (detection.Usage, error) {
			return detection.Usage{Total: 100 << 30, Free: 60 << 30, Avail: 50 << 30}, nil
		}}
}

// Base is shared by all distributions.
var Base = Tree{
	"/proc/uptime":  "90061.5 1.0\n",
	"/proc/loadavg": "0.10 0.20 0.30 1/100 999\n",
	"/proc/1/comm":  "systemd\n",
	"/proc/cpuinfo": "processor\t: 0\nmodel name\t: Test CPU\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu svm\n\nprocessor\t: 1\nmodel name\t: Test CPU\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu svm\n",
	"/proc/meminfo": "MemTotal:        2048 kB\nMemAvailable:    1024 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
	"/proc/self/mountinfo": `31 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
32 31 0:5 / /proc rw - proc proc rw
33 31 8:2 / /srv/my\040data ro - ext4 /dev/sda2 rw
34 31 0:40 / /mnt/nas rw - nfs4 nas:/vol rw
35 31 7:1 / /snap/core/1 ro - squashfs /dev/loop1 ro
`,
	"/proc/swaps":          "Filename Type Size Used Priority\n",
	"/proc/net/route":      "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
	"/proc/net/ipv6_route": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000400 00000001 00000000 00000003     eth0\n00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n",
	"/proc/net/tcp":        "  sl  local_address rem_address   st\n   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1\n   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12 1\n   2: 0F02000A:0016 0202000A:D431 01 00000000:00000000 00:00000000 00000000     0        0 13 1\n",
	"/proc/net/tcp6":       "  sl  local_address rem_address   st\n   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 14 1\n",
	"/proc/net/udp":        "  sl  local_address rem_address   st\n",
	"/proc/700/comm":       "sshd\n",
	"/proc/700/fd/3":       "-> socket:[12]",
	"/etc/resolv.conf":     "nameserver 10.0.2.3\nsearch lan\n",
	"/etc/passwd":          "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\nbob:x:1001:27::/home/bob:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
	"/etc/group":           "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n",
	"/var/lib/dpkg/status": "Package: dpkg\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.22\n\nPackage: apt\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.3\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: bad\nStatus: install ok half-configured\nVersion: 1\n",
	"/usr/bin/sudo":        "exec",
}

// Systemd marks systemd as the running init system.
var Systemd = Tree{"/run/systemd/system/": ""}

// Distributions by short name.
var Distributions = map[string]Tree{
	"debian-stable": {
		"/etc/os-release":       "-> ../usr/lib/os-release",
		"/usr/lib/os-release":   "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nID=debian\n",
		"/etc/debian_version":   "13.8\n",
		"/etc/apt/sources.list": "deb [signed-by=/x.gpg arch=amd64] http://deb.debian.org/debian trixie main # c\n# deb http://old jessie main\n",
	},
	"debian-testing": {
		"/etc/os-release":                        "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nNAME=\"Debian GNU/Linux\"\nVERSION_CODENAME=forky\nID=debian\n",
		"/etc/debian_version":                    "forky/sid\n",
		"/etc/apt/sources.list.d/debian.sources": "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: testing testing-updates\nComponents: main\n\nTypes: deb\nEnabled: no\nURIs: http://deb.debian.org/debian\nSuites: sid\nComponents: main\n",
	},
	"debian-unstable": {
		"/etc/os-release":       "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nNAME=\"Debian GNU/Linux\"\nVERSION_CODENAME=forky\nID=debian\n",
		"/etc/debian_version":   "forky/sid\n",
		"/etc/apt/sources.list": "deb http://deb.debian.org/debian sid main\n",
	},
	"ubuntu-lts": {
		"/etc/os-release":                  "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\nUBUNTU_CODENAME=noble\n",
		"/etc/debian_version":              "trixie/sid\n",
		"/etc/netplan/50-cloud-init.yaml":  "network: {version: 2}\n",
		"/etc/resolv.conf":                 "nameserver 127.0.0.53\n",
		"/run/systemd/resolve/resolv.conf": "nameserver 9.9.9.9\n",
		"/usr/sbin/ufw":                    "exec",
		"/etc/ufw/ufw.conf":                "# ufw\nENABLED=yes\nLOGLEVEL=low\n",
	},
	"mint": {
		"/etc/os-release":                               "NAME=\"Linux Mint\"\nPRETTY_NAME=\"Linux Mint 22.1\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.1\"\nVERSION_CODENAME=xia\nUBUNTU_CODENAME=noble\n",
		"/etc/debian_version":                           "trixie/sid\n",
		"/usr/sbin/lightdm":                             "exec",
		"/etc/X11/default-display-manager":              "/usr/sbin/lightdm\n",
		"/etc/lightdm/lightdm.conf.d/70-linuxmint.conf": "[SeatDefaults]\nuser-session=cinnamon\n",
		"/usr/share/xsessions/cinnamon.desktop":         "[Desktop Entry]\nName=Cinnamon\nExec=cinnamon-session-cinnamon\nTryExec=/usr/bin/cinnamon\nDesktopNames=X-Cinnamon\n[Desktop Action x]\nExec=wrong\n",
		"/usr/share/xsessions/stale.desktop":            "[Desktop Entry]\nName=Removed\nExec=env A=b /usr/bin/startgone --now\n",
		"/usr/bin/cinnamon":                             "exec",
		"/usr/bin/Xorg":                                 "exec",
		"/usr/bin/cinnamon-session-cinnamon":            "exec",
	},
	"lmde": {
		"/etc/os-release":     "NAME=\"LMDE\"\nPRETTY_NAME=\"LMDE 7 (gigi)\"\nID=linuxmint\nID_LIKE=debian\nVERSION_ID=\"7\"\nVERSION_CODENAME=gigi\nDEBIAN_CODENAME=trixie\n",
		"/etc/debian_version": "13.0\n",
	},
	"mx-sysvinit": {
		"/etc/os-release":               "PRETTY_NAME=\"MX 25 (Infinity)\"\nNAME=\"MX\"\nVERSION_ID=\"25\"\nVERSION_CODENAME=trixie\nID=mx\nID_LIKE=debian\n",
		"/etc/debian_version":           "13.0\n",
		"/proc/1/comm":                  "init\n",
		"/etc/inittab":                  "# comment\nid:5:initdefault:\n",
		"/etc/init.d/ssh":               "exec",
		"/etc/init.d/README":            "text",
		"/usr/sbin/sshd":                "exec",
		"/etc/network/interfaces":       "auto lo\niface lo inet loopback\niface eth0 inet dhcp\n",
		"/usr/sbin/ifup":                "exec",
		"/etc/ssh/sshd_config":          "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPort 2222\nMatch User x\n  PasswordAuthentication no\n",
		"/etc/ssh/sshd_config.d/a.conf": "PermitRootLogin no\n",
	},
}

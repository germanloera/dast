//go:build vmtest

package vm

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/desktop"
	"github.com/germanloera/dast/internal/operation"
)

// packagesNow lists what is installed.
func (m *machine) packagesNow() string {
	m.t.Helper()
	return m.sh("root", `dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | sed -n 's/^ii  *//p' | sort -u`)
}

func difference(a, b string) string {
	x, y := strings.Fields(a), strings.Fields(b)
	var out []string
	for _, n := range x {
		if !slices.Contains(y, n) {
			out = append(out, "- "+n)
		}
	}
	for _, n := range y {
		if !slices.Contains(x, n) {
			out = append(out, "+ "+n)
		}
	}
	return strings.Join(out, "\n")
}

// sameAs compares the installed packages with an earlier list. What belongs to
// the base of the system may stay, such as dbus-broker, which a newer dbus of
// Ubuntu brings.
func (m *machine) sameAs(before string) {
	m.t.Helper()
	d := difference(before, m.packagesNow())
	if d == "" {
		return
	}
	base := strings.Fields(m.sh("root", `dpkg-query -W -f '${Priority} ${Package}\n' | sed -nE 's/^(required|important|standard) //p'; echo dbus-broker`))
	var odd []string
	for _, l := range strings.Split(d, "\n") {
		if n, added := strings.CutPrefix(l, "+ "); !added || !slices.Contains(base, n) {
			odd = append(odd, l)
		}
	}
	if len(odd) > 0 {
		m.t.Errorf("packages differ:\n%s", strings.Join(odd, "\n"))
	} else {
		m.t.Logf("stays as a part of the base system: %s", d)
	}
}

// quick checks that a login does not have to wait. It does if the message bus
// or the service for logins lost each other.
func (m *machine) quick() {
	m.t.Helper()
	m.sh("root", "systemctl daemon-reload")
	start := time.Now()
	m.sh("root", "su - alice -c true")
	if d := time.Since(start); d > 10*time.Second {
		m.t.Errorf("a login takes %v:\n%s", d, m.sh("root", "systemctl status dbus.service dbus.socket systemd-logind --no-pager 2>&1 | head -40 || true"))
	}
}

// desktopPackages checks the whole catalog against the real repositories and
// installs one desktop without starting it. "make test-desktops" starts them.
func desktopPackages(t *testing.T, m *machine) {
	m.sh("root", makeRepo) // for current package lists
	var names []string
	for _, d := range desktop.Catalog() {
		for _, c := range d.Components {
			names = append(names, c.Any...)
			names = append(names, strings.Fields(c.With+" "+c.Without)...)
		}
	}
	slices.Sort(names)
	offered := map[string]bool{}
	name := ""
	for _, l := range strings.Split(m.sh("root", "LC_ALL=C apt-cache policy -- "+strings.Join(slices.Compact(names), " ")), "\n") {
		if !strings.HasPrefix(l, " ") {
			name = strings.TrimSuffix(l, ":")
		} else if v, ok := strings.CutPrefix(l, "  Candidate: "); ok {
			offered[name] = v != "(none)"
		}
	}
	for _, d := range desktop.Catalog() {
		p := desktop.InstallParams{ID: d.ID, Start: desktop.Text}
		for _, c := range d.Components {
			if c.With != "" && !offered[c.With] || c.Without != "" && offered[c.Without] {
				continue
			}
			i := slices.IndexFunc(c.Any, func(n string) bool { return offered[n] })
			if i < 0 {
				t.Logf("%s: %s part %v is not offered", d.ID, c.Level, c.Any)
			} else if c.Level != desktop.Required {
				p.Components = append(p.Components, c.Any[i])
			}
		}
		if d.ID == "pantheon" {
			m.refused(desktop.InstallID, p, "not available")
			continue
		}
		// With everything at once, so that parts that exclude each other show.
		if _, r := m.plan(desktop.InstallID, p); r.Plan == nil {
			t.Errorf("%s: %s", d.ID, r.Error)
		} else {
			t.Logf("%s: %s", d.ID, r.Plan.Summary)
		}
	}

	before := m.packagesNow()
	m.want(desktop.InstallID, desktop.InstallParams{ID: "xfce", Components: []string{"xfce4-terminal"}, Start: desktop.Text}, operation.Done)
	if out := m.sh("root", "systemctl get-default; ls /usr/share/xsessions; dpkg-query -W -f '${Package}\n' lightdm sddm gdm3 2>/dev/null || true"); !strings.Contains(out, "multi-user.target") || !strings.Contains(out, "xfce.desktop") || strings.Contains(out, "dm") {
		t.Errorf("after the installation: %s", out)
	}
	m.want(desktop.RemoveID, desktop.RemoveParams{ID: "xfce", Purge: true}, operation.Done)
	m.sameAs(before)
	m.quick()
	m.sh("root", "systemctl set-default graphical.target 2>/dev/null") // as the image has it
}

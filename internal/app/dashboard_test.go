package app

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/detection"
)

func labels(t []tile) string {
	var out []string
	for _, x := range t {
		out = append(out, strings.TrimSpace(x.label+" "+x.detail))
	}
	return strings.Join(out, "\n")
}

func TestAlerts(t *testing.T) {
	now := time.Now()
	r := &detection.Report{}
	if a := alerts(r, updateInfo{lists: now}, now); len(a) != 0 {
		t.Errorf("alerts for nothing: %s", labels(a))
	}
	// Exactly 90 percent, and full but read-only, are no reason for an alert.
	r.Storage.Mounts = []detection.Mount{{Target: "/", Measured: true, Total: 100, Used: 90, Avail: 10}, {Target: "/snap/x", Measured: true, ReadOnly: true, Total: 1, Used: 1}}
	r.Firewall.Backends = []detection.Backend{{Name: "ufw", Status: "active"}, {Name: "nftables", Status: "unknown"}}
	if a := alerts(r, updateInfo{err: errors.New("x")}, now); len(a) != 0 {
		t.Errorf("alerts for nothing: %s", labels(a))
	}

	r.Services.Units = []detection.Service{{Name: "a.service", Active: "failed"}, {Name: "b.service", Active: "active"}}
	r.Storage.Mounts[0].Used, r.Storage.Mounts[0].Avail = 91, 9
	r.Packages.Broken = []string{"p", "q", "r"}
	r.Security.RebootRequired = true
	r.Firewall.Backends[0].Status = "unknown"
	got := labels(alerts(r, updateInfo{security: 3, lists: now.Add(-20 * 24 * time.Hour)}, now))
	want := "! 1 service failed: a\n! / is 91% full, 9 B left\n! 3 packages not completely installed: p, q ... (use Repair)\n! 3 security updates waiting\n" +
		"! a restart is needed to finish updates\n! it is not known whether the firewall is active (ufw, nftables)\n! the package lists are 20 days old; updates may be missing"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// Every line must lead somewhere, and unknown values must not look like facts.
func TestFacts(t *testing.T) {
	ids := map[string]bool{}
	for _, s := range sections {
		ids[s.id] = true
	}
	for _, id := range []string{"os", "hardware", "storage", "network", "firewall", "containers", "virtualization", "cockpit", "desktop", "security"} {
		if !ids[id] {
			t.Errorf("no section %s", id)
		}
	}
	r := &detection.Report{Checks: map[string]detection.Check{"services": {Status: detection.Unknown}, "firewall": {Status: detection.NeedsPrivilege}}}
	s := labels(facts(r, updateInfo{err: errors.New("x")}))
	for _, w := range []string{"Services unknown", "Firewall needs administrator rights", "Updates not available"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in\n%s", w, s)
		}
	}
}

func TestProtectionAlerts(t *testing.T) {
	now := time.Now()
	for _, c := range []struct{ server, passwords, service, want string }{
		{"running", "yes (default)", "not installed", "nothing limits"},
		{"starts on demand", "yes", "fail2ban installed, not running", "nothing limits"},
		{"running", "no", "not installed", ""},
		{"running", "", "not installed", ""}, // not readable
		{"stopped", "yes", "not installed", ""},
		{"running", "yes", "fail2ban running", ""},
		{"running", "yes", "DAST protection running, fail2ban running", ""},
		{"running", "yes", "DAST protection installed, not running", "DAST protection installed, not running"},
		{"running", "no", "DAST protection not working", "DAST protection not working"},
	} {
		r := &detection.Report{Security: detection.Security{SSHServer: c.server, SSHSettings: map[string]string{"passwordauthentication": c.passwords}, BruteForceService: c.service}}
		got := labels(alerts(r, updateInfo{lists: now}, now))
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

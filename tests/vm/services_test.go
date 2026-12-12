//go:build vmtest

package vm

import (
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

func serviceControl(t *testing.T, m *machine) {
	m.sh("root", `cat > /etc/systemd/system/dast-a.service <<'EOF'
[Unit]
Description=Made for a test
[Service]
ExecStart=/bin/sh -c 'echo hello from dast-a; exec sleep 100000'
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/dast-b.service <<'EOF'
[Unit]
Requires=dast-a.service
After=dast-a.service
[Service]
ExecStart=/bin/sleep 100000
EOF
cat > /etc/systemd/system/dast-fixed.service <<'EOF'
[Unit]
RefuseManualStop=yes
[Service]
ExecStart=/bin/sleep 100000
EOF
cat > /etc/systemd/system/dast-bad.service <<'EOF'
[Service]
ExecStart=/bin/sh -c 'sleep 1; exit 3'
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload`)
	state := func(n string) string {
		out, _ := m.try("root", "systemctl is-active "+n+"; systemctl is-enabled "+n)
		return strings.Join(strings.Fields(out), " ")
	}
	do := func(n, action string, now bool, s operation.Status, want string) operation.Outcome {
		t.Helper()
		o := m.want(services.ChangeID, services.Params{Name: n, Action: action, Now: now}, s)
		if got := state(n); got != want {
			t.Errorf("%s %s: state %q, want %q", action, n, got, want)
		}
		return o
	}
	do("dast-a", services.Start, false, operation.Done, "active disabled")
	do("dast-a", services.Start, false, operation.Nothing, "active disabled")
	do("dast-a", services.Enable, false, operation.Done, "active enabled")
	do("dast-a", services.Restart, false, operation.Done, "active enabled")
	m.sh("root", "systemctl start dast-b")
	if _, r := m.plan(services.ChangeID, services.Params{Name: "dast-a", Action: services.Stop}); r.Plan == nil || len(r.Plan.Changes) != 2 || r.Plan.Changes[1].Subject != "dast-b" {
		t.Errorf("the dependent service is not shown: %+v", r)
	}
	do("dast-a", services.Disable, true, operation.Done, "inactive disabled")
	do("dast-a", services.Enable, true, operation.Done, "active enabled")

	// Fails one second after the start; that must be noticed and undone.
	if o := do("dast-bad", services.Enable, true, operation.RolledBack, "failed disabled"); !strings.Contains(o.Error, "did not stay active") {
		t.Errorf("%+v", o)
	}
	m.sh("root", "echo 'NoSuchOption yes' > /etc/ssh/sshd_config.d/bad.conf")
	m.want(services.ChangeID, services.Params{Name: "ssh", Action: services.Restart}, operation.PartlyDone)
	m.sh("root", "rm /etc/ssh/sshd_config.d/bad.conf; systemctl is-active ssh")
	if _, r := m.plan(services.ChangeID, services.Params{Name: "ssh", Action: services.Stop}); r.Plan == nil || r.Plan.Phrase != "STOP ssh" || !strings.Contains(strings.Join(r.Plan.Warnings, " "), "remote logins") {
		t.Errorf("no strong warning for SSH: %+v", r)
	}
	m.want(services.ChangeID, services.Params{Name: "ssh", Action: services.Restart}, operation.Done)
	m.sh("root", "systemctl start dast-fixed")
	m.refused(services.ChangeID, services.Params{Name: "dast-fixed", Action: services.Stop}, "by hand")

	// The dashboard shows the failure and leads to it, on one screen.
	d := m.interactive("alice", "xterm", "dast")
	d.see("Dashboard")
	d.send(menu("Dashboard"))
	d.see("Refresh")
	if s := d.screen(); !strings.Contains(s, "service failed: dast-bad") || !strings.Contains(s, "System ") || !strings.Contains(s, "Desktop") {
		t.Errorf("the dashboard does not fit or is incomplete:\n%s", s)
	}
	d.send("\r")
	d.see("FAILED")
	d.stop()

	// The failed service comes first, and alice can read its log with sudo.
	x := m.interactive("alice", "dumb", "dast")
	x.answer("Choice: ", menu("Services"))
	x.expect("1. dast-bad")
	x.expect("FAILED")
	x.answer("Choice: ", "/dast-a")
	x.expect("Filter \"dast-a\"")
	x.answer("Choice: ", lastItem(x, "dast-a"))
	x.answer("Choice: ", "2")
	x.answer("assword", password)
	x.expect("hello from dast-a")
	x.stop()
	m.sh("root", "systemctl disable --now dast-a dast-b 2>/dev/null; rm /etc/systemd/system/dast-*; systemctl daemon-reload; systemctl reset-failed")
}

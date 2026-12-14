//go:build vmtest

package vm

import (
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/services"
)

// sysvinit replaces systemd on a Debian machine and restarts it.
func (m *machine) sysvinit() {
	m.t.Helper()
	m.sh("root", `export DEBIAN_FRONTEND=noninteractive
apt-get -q update; apt-get -qy --allow-remove-essential --no-install-recommends install sysvinit-core sysv-rc sysvinit-utils orphan-sysvinit-scripts systemd-sysv- libpam-systemd- dbus-user-session- ifupdown isc-dhcp-client rsyslog nftables cron
for n in eth0 ens3 enp0s3; do printf 'allow-hotplug %s\niface %s inet dhcp\n' $n $n; done > /etc/network/interfaces.d/all
cat > /etc/init.d/harness <<'EOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          harness
# Required-Start:    $remote_fs $network
# Required-Stop:
# Default-Start:     2 3 4 5
# Default-Stop:
### END INIT INFO
[ "$1" = start ] || exit 0
mkdir -p /run/sshd
/usr/sbin/sshd -f /root/harness.conf
EOF
chmod 755 /etc/init.d/harness; update-rc.d harness defaults`)
	m.reboot()
	if out := m.sh("root", "cat /proc/1/comm; [ ! -e /run/systemd/system ] && echo no-systemd; pgrep -l rsyslogd; ls -l /var/log/auth.log"); !strings.Contains(out, "init\nno-systemd") {
		m.t.Fatalf("still systemd: %s", out)
	}
}

// TestWithoutSystemd turns a Debian machine into one that starts with
// sysvinit, and tries what depends on it.
func TestWithoutSystemd(t *testing.T) {
	t.Parallel()
	m := boot(t, images[0])
	if !strings.Contains(images[0].name, "debian") {
		t.Fatal("the first image is not Debian")
	}
	m.copy("../../build/dast-linux-amd64", "/usr/local/bin/dast", "755")
	m.sysvinit()

	t.Run("services", func(t *testing.T) {
		c := *m
		c.t = t
		for _, p := range []services.Params{{Name: "cron", Action: services.Stop}, {Name: "cron", Action: services.Start}, {Name: "cron", Action: services.Restart},
			{Name: "cron", Action: services.Disable}, {Name: "cron", Action: services.Enable}} {
			c.want(services.ChangeID, p, operation.Done)
		}
		c.sh("root", "service cron status; ls /etc/rc2.d/S*cron")
	})
	t.Run("protection", func(t *testing.T) {
		c := *m
		c.t = t
		c.allowPasswordsWithoutSystemd()
		c.networks()
		policy := guard.Default()
		policy.Ban = 1
		c.want(guard.SetID, guard.SetParams{Policy: policy}, operation.Done)
		v := c.guardView()
		if v.Status == nil || !v.Status.Active || !v.Status.WeakLog {
			t.Fatalf("%+v", v)
		}
		if p := c.sh("root", "p=$(pgrep -f '[d]ast __guard'); stat -c 'runs as %U' /proc/$p; grep -E 'CapEff|CapBnd|NoNewPrivs' /proc/$p/status"); !strings.Contains(p, "runs as dast-guard") || strings.Count(p, "0000000000001000") != 2 || !strings.Contains(p, "NoNewPrivs:\t1") {
			t.Errorf("the service has other rights than it should: %s", p)
		}
		c.attack(1, "10.99.1.1", "alice")
		if b := c.blocked(); b != "10.99.1.2/32" || c.reaches(1, "10.99.1.1", 22) || !c.reaches(2, "10.99.2.1", 22) {
			t.Errorf("blocked: %q\n%s", b, c.sh("root", "tail -20 /var/log/auth.log"))
		}
		time.Sleep(62 * time.Second)
		if !c.reaches(1, "10.99.1.1", 22) {
			t.Error("still blocked")
		}
		c.want(guard.BlockID, guard.BlockParams{Addr: "10.99.4.2", Minutes: 60}, operation.Done)
		c.sh("root", "service dast-guard status; service dast-guard restart; sleep 3")
		if c.blocked() != "10.99.4.2/32" {
			t.Error("the block did not survive a restart of the service")
		}
		c.reboot()
		c.networks()
		if c.blocked() != "10.99.4.2/32" || c.reaches(4, "10.99.4.1", 22) {
			t.Error("the block did not survive a restart of the computer")
		}
		c.want(guard.RemoveID, struct{}{}, operation.Done)
		if out := c.sh("root", `ls -d /usr/local/lib/dast /var/lib/dast-guard /run/dast-guard* /etc/dast/guard.json /etc/init.d/dast-guard /etc/rc?.d/*dast-guard 2>/dev/null || true
getent passwd dast-guard || true; nft list tables | grep dast || true; pgrep -f '[d]ast __guard' || true`); strings.TrimSpace(out) != "" {
			t.Errorf("left behind: %s", out)
		}
	})
}

func (m *machine) allowPasswordsWithoutSystemd() {
	m.t.Helper()
	m.sh("root", `grep -rl ^PasswordAuthentication /etc/ssh | xargs -r sed -i 's/^PasswordAuthentication .*/PasswordAuthentication yes/'
echo 'PerSourcePenalties no' > /etc/ssh/sshd_config.d/01-test.conf; service ssh restart; sleep 1`)
}

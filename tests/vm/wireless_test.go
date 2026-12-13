//go:build vmtest && hardware

package vm

import (
	"strings"
	"time"

	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
)

// The password has characters that a file format could stumble over.
const wifiPassword = `s3cret \ w;rd`

// accessPoints makes three simulated radios: wlan0 for the computer, the
// others for two access points with DHCP servers.
func (m *machine) accessPoints() {
	m.t.Helper()
	m.install("network-manager wpasupplicant hostapd dnsmasq-base iw")
	m.sh("root", `systemctl mask --now hostapd >/dev/null 2>&1 || true
mkdir -p /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=interface-name:wlan1;interface-name:wlan2\n' > /etc/NetworkManager/conf.d/50-ap.conf
modprobe mac80211_hwsim radios=3; sleep 2
systemctl restart NetworkManager; sleep 2
printf '%s\n' interface=wlan1 driver=nl80211 'ssid=Dast Test; net' hw_mode=g channel=1 wpa=2 wpa_key_mgmt=WPA-PSK rsn_pairwise=CCMP 'wpa_passphrase=`+wifiPassword+`' > /root/ap1.conf
printf '%s\n' interface=wlan2 driver=nl80211 ssid=open-net hw_mode=g channel=6 > /root/ap2.conf
for i in 1 2; do
 ip address add 10.7.$i.1/24 dev wlan$i
 systemd-run -q --unit ap$i hostapd /root/ap$i.conf; sleep 2
 systemd-run -q --unit dh$i dnsmasq -k -p 0 --conf-file=/dev/null --interface=wlan$i --bind-interfaces --dhcp-range=10.7.$i.50,10.7.$i.90,1h --dhcp-leasefile=/run/dh$i.leases
done; sleep 2; systemctl is-active ap1 ap2 dh1 dh2`)
}

func wireless(m *machine) {
	t := m.t
	m.accessPoints()
	o := m.want(network.WifiScanID, network.WifiScanParams{Device: "wlan0"}, operation.Done)
	has(t, string(o.Data), "Dast Test; net", "open-net")

	before := m.config()
	home := network.WifiParams{Device: "wlan0", SSID: "Dast Test; net", Security: network.WPA}
	wrong := home
	wrong.Password = "wrong-password"
	if o := m.do(network.WifiConnectID, wrong); o.Status != operation.RolledBack {
		t.Errorf("a wrong password gave %+v", o)
	}
	if c := m.config(); c != before {
		t.Errorf("a wrong password left something behind:\n%s\nbefore:\n%s", c, before)
	}
	home.Password = wifiPassword
	m.want(network.WifiConnectID, home, operation.Done)
	m.settled("wlan0", "10.7.1.")
	if s := strings.TrimSpace(m.sh("root", "stat -c '%a %U' /etc/NetworkManager/system-connections/dast-wifi-*")); s != "600 root" {
		t.Errorf("rights of the stored password: %s", s)
	}

	// The radio and the connection can be switched off and on.
	set := func(action, uuid string) {
		m.want(network.WifiSetID, network.WifiSet{Action: action, Device: "wlan0", UUID: uuid}, operation.Done)
	}
	set("off", "")
	has(t, m.sh("root", "nmcli radio wifi"), "disabled")
	set("on", "")
	m.settled("wlan0", "10.7.1.")
	set("disconnect", "")
	if strings.Contains(m.ip("wlan0"), "10.7.1.") {
		t.Error("still connected")
	}
	uuid := strings.TrimSpace(m.sh("root", `nmcli -t -f UUID,TYPE connection | sed -n 's/:802-11-wireless$//p'`))
	m.want(network.WifiConnectID, network.WifiParams{Device: "wlan0", UUID: uuid}, operation.Done)
	m.settled("wlan0", "10.7.1.")
	m.want(network.WifiConnectID, network.WifiParams{Device: "wlan0", SSID: "open-net", Security: network.Open}, operation.Done)
	m.settled("wlan0", "10.7.2.")
	set("forget", uuid)
	m.noSecret()
}

// noSecret looks for the passwords everywhere but in the test's own files.
func (m *machine) noSecret() {
	m.t.Helper()
	time.Sleep(time.Second)
	if s := m.sh("root", `grep -rlE 's3cret|wrong-password' /var/lib /var/log /run /etc /home /tmp /root --exclude=ap1.conf 2>/dev/null || true
journalctl --no-pager -q | grep -E 's3cret|wrong-password' | grep -v hostapd || true`); s != "" {
		m.t.Errorf("the password is still somewhere:\n%s", s)
	}
}

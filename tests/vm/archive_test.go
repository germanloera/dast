//go:build vmtest && maintenance

package vm

import (
	"encoding/json"
	"strings"

	"github.com/germanloera/dast/internal/archive"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
)

const planted = "planted-Secret-5"

func allAreas() (out []string) {
	for _, a := range archive.All() {
		out = append(out, a.ID)
	}
	return
}

func (m *machine) saveAreas(p archive.CreateParams) string {
	m.t.Helper()
	var n archive.NameParams
	if err := json.Unmarshal(m.want(archive.CreateID, p, operation.Done).Data, &n); err != nil {
		m.t.Fatal(err)
	}
	return n.ID
}

func areaFile(id string) string { return "/var/lib/dast/backups/areas-" + id + ".tar.gz" }

// plantSecrets puts a word into every place that should be left out. It comes
// over the input, so that no command line or log has it.
func (m *machine) plantSecrets() {
	m.sh("root", `umask 077; w='`+planted+`'
mkdir -p /etc/systemd/network /etc/apt/auth.conf.d /etc/NetworkManager/system-connections /etc/docker/certs.d/r /etc/cockpit/ws-certs.d /etc/netplan /etc/wpa_supplicant /etc/security /etc/sudoers.d
echo "machine example.com login a password $w" > /etc/apt/auth.conf.d/x.conf
printf '[connection]\nid=w\n[wifi-security]\npsk=%s\n' $w > /etc/NetworkManager/system-connections/w.nmconnection
printf 'network:\n  version: 2\n  wifis:\n    wlan9:\n      optional: true\n      access-points:\n        x:\n          password: "%s"\n' $w > /etc/netplan/90-w.yaml
printf 'network={\n ssid="x"\n psk="%s"\n}\n' $w > /etc/wpa_supplicant/w.conf
printf '[NetDev]\nName=wg9\nKind=wireguard\n[WireGuardPeer]\nPresharedKey=%s\n' $w > /etc/systemd/network/99-wg9.netdev
printf 'network:\n  version: 2\n  tunnels:\n    wg9:\n      mode: wireguard\n      key: %s\n' $w > /etc/netplan/91-wg.yaml
printf '{"auths":{"r":{"auth":"%s"}}}' $w > /etc/docker/config.json; echo "password_hash = $w" > /etc/security/x.conf
echo "$w" > /etc/docker/certs.d/r/client.key; echo "$w" > /etc/cockpit/ws-certs.d/9.key; echo "$w" > /etc/security/opasswd
echo "# a key: $w" >> /etc/ssh/ssh_host_ed25519_key.tmp; mv /etc/ssh/ssh_host_ed25519_key.tmp /etc/ssh/ssh_host_test_key
printf '%s\n' "bob:$w" | chpasswd`)
}

// upkeepAreas makes backups and looks into them.
func upkeepAreas(m *machine) {
	// Searching too eagerly would leave out what a person needs.
	_, p := m.planText(archive.CreateID, archive.CreateParams{Areas: allAreas()})
	for _, w := range p.Warnings {
		_, files, ok := strings.Cut(w, "left out, because they hold secrets: ")
		for _, f := range strings.Split(files, ", ") {
			if ok && f != "/etc/security/opasswd" && !strings.HasPrefix(f, "/etc/ssh/ssh_host_") {
				m.t.Errorf("%s is left out on a fresh computer", f)
			}
		}
	}
	m.plantSecrets()
	m.sh("root", "mkdir -p /home/alice/.config; printf '[x]\\n' > /home/alice/.config/kwinrc; ln -s /etc/shadow /home/alice/.config/kdeglobals; chown -R -h alice:alice /home/alice/.config")
	text, _ := m.planText(archive.CreateID, archive.CreateParams{Areas: allAreas()})
	m.contains(text, "/etc/systemd/network/99-wg9.netdev", "/etc/netplan/91-wg.yaml", "/etc/docker/config.json", "/etc/security/x.conf")
	m.contains(text, "left out, because they hold secrets", "/etc/netplan/90-w.yaml", "/etc/ssh/ssh_host_test_key", "/etc/apt/auth.conf.d/x.conf", "kdeglobals is a link", "Docker is not installed", "libvirt is not installed")
	if strings.Contains(text, planted) {
		m.t.Error("the plan shows a secret")
	}
	id := m.saveAreas(archive.CreateParams{Areas: allAreas(), Reason: "all"})
	f := areaFile(id)
	m.gives("stat -c '%a %U %G' "+f+" /var/lib/dast/backups", "600 root root\n700 root root")
	// The word is compared on the other side, never in a command line there.
	if out := m.sh("root", "set -o pipefail; zcat "+f+" | tr -d '\\000'"); strings.Contains(out, planted) || strings.Contains(out, "$y$") || strings.Contains(out, "$6$") || strings.Contains(out, "PRIVATE KEY") || !strings.Contains(out, "sshd_config") {
		m.t.Error("the backup holds secrets")
	}
	// tar alone can unpack it.
	m.gives("mkdir /root/x; tar -xzf "+f+" -C /root/x; diff -r /root/x/files/etc/ssh/sshd_config /etc/ssh/sshd_config && diff /root/x/files/etc/fstab /etc/fstab && diff /root/x/files/home/alice/.config/kwinrc /home/alice/.config/kwinrc && echo same", "same")

	full := m.saveAreas(archive.CreateParams{Areas: allAreas(), Secrets: true})
	out := m.sh("root", "set -o pipefail; zcat "+areaFile(full)+" | tr -d '\\000'")
	for _, w := range []string{planted, "PRIVATE KEY", `"hash": "$`} {
		if !strings.Contains(out, w) {
			m.t.Errorf("with secrets there is no %q", w[:5])
		}
	}
	x := ask[archive.Manifest](m, archive.CheckID, archive.NameParams{ID: full})
	if !x.Secrets || len(x.Parts) != len(allAreas()) || x.Host == "" {
		m.t.Errorf("%+v", x.Parts)
	}
	if out := m.sh("root", "journalctl --no-pager -o cat; cat /var/log/dast/dast.log"); strings.Contains(out, "$w") || strings.Count(out, planted) > 0 {
		m.t.Error("a log holds a secret")
	}

	// A damaged and a cut backup are named, and the others still listed.
	m.sh("root", "cd /var/lib/dast/backups; cp "+f+" areas-20260101T000000Z-00000001.tar.gz; head -c 2000 "+f+" > areas-20260101T000000Z-00000002.tar.gz")
	l := ask[[]archive.Info](m, archive.ListID, struct{}{})
	if len(l) != 4 || l[0].Damaged != "" || l[1].Damaged != "" || l[2].Damaged == "" || l[3].Damaged == "" {
		m.t.Errorf("%+v", l)
	}
	m.sh("root", "rm /var/lib/dast/backups/areas-20260101T*")

	// A full disk leaves nothing behind.
	m.sh("root", "mkdir -p /root/keep; mv /var/lib/dast/backups /root/keep/; mkdir -m 700 /var/lib/dast/backups; mount -t tmpfs -o size=64m,mode=700 x /var/lib/dast/backups; head -c 40000000 /dev/urandom > /var/lib/dast/backups/filler; mkdir -p /etc/dconf/big; for i in 1 2 3; do head -c 9000000 /dev/urandom > /etc/dconf/big/$i; done")
	m.refused(archive.CreateID, archive.CreateParams{Areas: []string{"desktop"}}, "not enough room")
	m.sh("root", "umount /var/lib/dast/backups; rmdir /var/lib/dast/backups; mv /root/keep/backups /var/lib/dast/")

	// Killed halfway: the next run cleans up.
	b, _ := json.Marshal(archive.CreateParams{Areas: []string{"desktop"}})
	r := permissions.Request{Version: strings.Fields(m.sh("root", "dast --version"))[1], Action: permissions.ActionPlan, Operation: archive.CreateID, Params: b}
	r.Confirm = operation.Confirmation{Digest: m.call(r).Plan.Digest()}
	r.Action = permissions.ActionExecute
	j, _ := json.Marshal(r)
	m.sh("root", "echo '"+string(j)+"' > /root/req; for i in $(seq 9); do (dast __helper < /root/req >/dev/null 2>&1 &) ; for k in $(seq 2000); do ls /var/lib/dast/backups/.partial-areas-* >/dev/null 2>&1 && break; sleep 0.01; done; pkill -9 -f '[_]_helper detached'; sleep 0.5; ls /var/lib/dast/backups/.partial-areas-* >/dev/null 2>&1 && exit 0; done; echo 'never caught in the middle'; exit 1")
	if l := ask[[]archive.Info](m, archive.ListID, struct{}{}); l[0].Damaged != "" {
		m.t.Errorf("%+v", l)
	}
	m.saveAreas(archive.CreateParams{Areas: []string{"desktop"}})
	m.gives("ls -A /var/lib/dast/backups | grep -c partial || true", "0")

	_, p = m.planText(archive.DeleteID, archive.DeleteParams{Keep: 1})
	if len(p.Changes) < 2 || p.Phrase == "" {
		m.t.Errorf("%+v", p)
	}
	m.want(archive.DeleteID, archive.DeleteParams{Keep: 1}, operation.Done)
	if l := ask[[]archive.Info](m, archive.ListID, struct{}{}); len(l) != 1 {
		m.t.Errorf("%+v", l)
	}
}

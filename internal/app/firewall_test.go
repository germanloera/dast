package app_test

import (
	"strings"
	"testing"
)

func TestFirewallScreens(t *testing.T) {
	run := answers{
		"ufw": "", "nft -j list ruleset": `{"nftables":[]}`,
		"ss --no-header --listening --tcp --udp --numeric": "tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 1 0.0.0.0:8080 0.0.0.0:*\n",
		"ip -j*": "[]",
	}
	files := map[string]string{
		"/etc/ufw/ufw.conf": "ENABLED=no\nLOGLEVEL=low\n", "/etc/default/ufw": "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n",
		"/etc/ufw/user.rules":  "### tuple ### allow tcp 80 0.0.0.0/0 any 192.0.2.0/24 in\n### tuple ### allow tcp 99 0.0.0.0/0 any 0.0.0.0/0 in_eth0\n",
		"/etc/ufw/user6.rules": "",
	}
	m := menu("Firewall")
	out := answering(t, run, files, m, "2", "2", "", "6", "no", "0", "0")
	expect(t, out, "ufw is installed, but switched off", "port 80/tcp from 192.0.2.0/24", "only for the link eth0", "Not possible",
		"Switch the firewall on (ufw)", "other computers can no longer reach: 8080/tcp", "return by themselves after 5 minutes", "port 22/tcp from everybody")

	files["/etc/ufw/ufw.conf"] = "ENABLED=yes\nLOGLEVEL=low\n"
	out = answering(t, run, files, m, "3", "70000", "8000-8010", "UDP", "192.0.2.9/24", "", "no", "4", "192.0.2.7", "no", "0", "0")
	expect(t, out, "ufw is active. What no rule allows is refused.", "Not accepted", "Not accepted", "did you mean 192.0.2.0/24", "port 8000-8010/udp from everybody", "ufw allow proto udp from any to any port 8000:8010",
		"all ports from 192.0.2.7", "ufw prepend deny from 192.0.2.7 to any")

	delete(run, "ufw")
	run["nft -j list ruleset"] = `{"nftables":[{"chain":{"family":"inet","table":"mine","name":"in","type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"mine","chain":"in","expr":[{"drop":null}]}}]}`
	run["nft list chain inet mine in"] = "table inet mine {\n\tchain in {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport 7777 drop\n\t}\n}\n"
	out = answering(t, run, nil, m, "2", "", "0", "0")
	expect(t, out, "The firewall consists of rules written by hand", "tcp dport 7777 drop")
	if strings.Contains(out, "Install UFW") {
		t.Error("UFW must not be offered next to rules written by hand")
	}
}

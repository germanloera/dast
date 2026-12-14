//go:build vmtest

package vm

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/packages/sources"
	"github.com/germanloera/dast/internal/permissions"
)

// call sends one request to the privileged helper.
func (m *machine) call(r permissions.Request) permissions.Response {
	m.t.Helper()
	r.Version = strings.Fields(m.sh("root", "dast --version"))[1]
	b, err := json.Marshal(r)
	if err != nil {
		m.t.Fatal(err)
	}
	out := m.sh("root", "dast __helper 2>/root/helper.err <<'EOF'\n"+string(b)+"\nEOF")
	var resp permissions.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		m.t.Fatalf("%v: %s", err, out)
	}
	return resp
}

// plan asks for a plan; do also confirms and executes it.
func (m *machine) plan(id string, params any) (permissions.Request, permissions.Response) {
	m.t.Helper()
	b, err := json.Marshal(params)
	if err != nil {
		m.t.Fatal(err)
	}
	r := permissions.Request{Action: permissions.ActionPlan, Operation: id, Params: b}
	return r, m.call(r)
}

func (m *machine) do(id string, params any) operation.Outcome {
	m.t.Helper()
	r, resp := m.plan(id, params)
	if resp.Error != "" {
		m.t.Fatalf("%s %+v: no plan: %s", id, params, resp.Error)
	}
	r.Action = permissions.ActionExecute
	r.Confirm = operation.Confirmation{Digest: resp.Plan.Digest(), Typed: resp.Plan.Phrase}
	resp = m.call(r)
	if resp.Outcome == nil {
		m.t.Fatalf("%s: %s", id, resp.Error)
	}
	return *resp.Outcome
}

func (m *machine) want(id string, params any, s operation.Status) operation.Outcome {
	m.t.Helper()
	o := m.do(id, params)
	if o.Status != s {
		m.t.Fatalf("%s %+v: %+v, want %s\n%s", id, params, o, s, m.sh("root", "tail -40 /root/helper.err"))
	}
	return o
}

// refused checks that no plan is made.
func (m *machine) refused(id string, params any, why string) {
	m.t.Helper()
	if _, r := m.plan(id, params); !strings.Contains(r.Error, why) {
		m.t.Errorf("%s %+v: %+v, want a refusal with %q", id, params, r, why)
	}
}

// gives compares the output of a command, without the spaces around it.
func (m *machine) gives(script, want string) {
	m.t.Helper()
	if got := strings.TrimSpace(m.sh("root", script)); got != want {
		m.t.Errorf("%s\ngives %q, want %q", script, got, want)
	}
}

// planText is everything a person sees of a plan.
func (m *machine) planText(id string, params any) (string, *operation.Plan) {
	m.t.Helper()
	_, r := m.plan(id, params)
	if r.Plan == nil {
		m.t.Fatalf("%s %+v: %s", id, params, r.Error)
	}
	b, _ := json.Marshal(r.Plan)
	return string(b), r.Plan
}

func (m *machine) contains(s string, want ...string) {
	m.t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			m.t.Errorf("missing %q in:\n%s", w, s)
		}
	}
}

// makeRepo builds small packages and a signed repository inside the machine.
// Nothing here is used outside the test.
const makeRepo = `
[ -e /srv/repo/InRelease ] && exit 0
exec 2>&1
systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null || true
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null
apt-get -qq -y -o DPkg::Lock::Timeout=120 install gnupg apt-utils >/dev/null
mkdir -p /srv/repo /root/b
pkg() { # name version depends; postinst on standard input
	d=/root/b/$1-$2; mkdir -p $d/DEBIAN $d/etc $d/usr/share/$1
	printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: made for a test\n' $1 $2 > $d/DEBIAN/control
	[ -z "$3" ] || echo "Depends: $3" >> $d/DEBIAN/control
	echo "version $2" > $d/etc/$1.conf; echo /etc/$1.conf > $d/DEBIAN/conffiles
	{ echo '#!/bin/sh'; cat; } > $d/DEBIAN/postinst; chmod 755 $d/DEBIAN/postinst
	dpkg-deb --root-owner-group -b $d /srv/repo >/dev/null
}
pkg dast-dep 1.0 '' </dev/null
pkg dast-ok 1.0 dast-dep <<'EOS'
umask > /var/lib/dast-ok.state
# No child process: dash blocks signals for a moment while it starts one.
while read -r k v; do case $k in SigBlk:|SigIgn:) echo "$k $v";; esac; done < /proc/$$/status >> /var/lib/dast-ok.state
EOS
pkg dast-badlib 1.0 '' </dev/null
pkg dast-bad 1.0 dast-badlib <<'EOS'
[ -e /run/dast-bad-works ] || exit 1
EOS
# Like docker.io and database servers, deletes its data when purged.
mkdir -p /root/b/dast-bad-1.0/DEBIAN
printf '#!/bin/sh\n[ "$1" != purge ] || rm -rf /var/lib/dast-data\n' > /root/b/dast-bad-1.0/DEBIAN/postrm; chmod 755 /root/b/dast-bad-1.0/DEBIAN/postrm
dpkg-deb --root-owner-group -b /root/b/dast-bad-1.0 /srv/repo >/dev/null
pkg dast-slow 1.0 '' <<'EOS'
echo slow-script-started
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 1; echo "slow line $i"; done
echo finished > /var/lib/dast-slow.state
EOS
export GNUPGHOME=/root/gpg; mkdir -m 700 $GNUPGHOME
for k in good other; do
	gpg -q --batch --passphrase '' --quick-generate-key "$k key <$k@example.invalid>" rsa3072 sign never
	gpg --armor --export $k@example.invalid > /root/$k.asc
done
cat > /root/publish <<'EOS'
set -e
export GNUPGHOME=/root/gpg
cd /srv/repo
apt-ftparchive packages . > Packages
rm -f InRelease Release; apt-ftparchive release . > /root/Release
gpg -q --batch --local-user good@example.invalid --clearsign -o InRelease /root/Release
EOS
sh /root/publish
pkg dast-ok 2.0 dast-dep </dev/null
mv /srv/repo/dast-ok_2.0_all.deb /root/
systemd-run -q --unit dast-repo python3 -m http.server -d /srv/repo --bind 127.0.0.1 8000
sleep 2
`

const repoURL = "http://127.0.0.1:8000"

func repoEntry(url string) sources.Entry {
	return sources.Entry{Types: []string{"deb"}, URIs: []string{url}, Suites: []string{"./"}}
}

func (m *machine) pubKey(name string) string {
	return base64.StdEncoding.EncodeToString([]byte(m.sh("root", "cat /root/"+name+".asc")))
}

// withRepo makes sure the test repository exists and is configured.
func withRepo(m *machine) {
	m.t.Helper()
	m.sh("root", makeRepo)
	if _, err := m.try("root", "test -e /etc/apt/sources.list.d/dasttest.sources"); err != nil {
		m.want(packages.RepositoryID, packages.RepositoryParams{Action: packages.Add, Name: "dasttest", Entry: repoEntry(repoURL), Key: m.pubKey("good")}, operation.Done)
	}
}

func (m *machine) state(pkg string) string {
	m.t.Helper()
	return strings.TrimSpace(m.sh("root", "dpkg-query -W -f '${db:Status-Abbrev}${Version}' "+pkg+" 2>/dev/null || echo none"))
}

func packageLife(t *testing.T, m *machine) {
	withRepo(m)
	change := func(a string, n ...string) packages.ChangeParams { return packages.ChangeParams{Action: a, Names: n} }

	// Through the interface, as an ordinary administrator.
	x := m.interactive("alice", "dumb", "dast")
	x.answer("Choice: ", menu("Software & Packages"))
	x.answer("Choice: ", "2")
	x.answer("Packages", "dast-ok")
	x.answer("Recommended packages", "")
	x.answer("assword", password)
	x.expect("dast-dep")
	x.expect("the newly installed packages are removed again")
	x.answer("[no]: ", "yes")
	x.expect("Setting up dast-ok") // live output
	x.expect("The change was made and checked")
	x.stop()
	if s := m.state("dast-ok"); s != "ii 1.0" {
		t.Fatal(s)
	}
	// Package scripts must see ordinary conditions, not those of the helper.
	s := m.sh("root", "cat /var/lib/dast-ok.state")
	m.sh("root", "dpkg --purge dast-ok; DEBIAN_FRONTEND=noninteractive apt-get -y install dast-ok")
	if plain := m.sh("root", "cat /var/lib/dast-ok.state"); s != plain || !strings.Contains(s, "0022\nSigBlk: 0000000000000000\n") {
		t.Errorf("package scripts ran with\n%s\nbut plain apt-get gives\n%s", s, plain)
	}

	// A changed configuration file survives an upgrade.
	m.sh("root", "echo mine > /etc/dast-ok.conf; cp /root/dast-ok_2.0_all.deb /srv/repo/; sh /root/publish")
	m.want(packages.RefreshID, struct{}{}, operation.Done)
	m.want(packages.ChangeID, change(packages.UpgradeOnly, "dast-ok"), operation.Done)
	if s := m.state("dast-ok") + m.sh("root", "cat /etc/dast-ok.conf"); s != "ii 2.0mine\n" {
		t.Error(s)
	}
	m.want(packages.ChangeID, change(packages.Install, "dast-ok"), operation.Nothing)

	m.want(packages.ChangeID, change(packages.Remove, "dast-ok"), operation.Done)
	if s := m.state("dast-ok"); s != "rc 2.0" {
		t.Error(s)
	}
	m.want(packages.ChangeID, change(packages.Purge, "dast-ok"), operation.Done)
	if s := m.state("dast-ok"); s != "none" && !strings.HasPrefix(s, "un") {
		t.Error(s)
	}
	// dast-dep was installed automatically.
	m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Autoremove}, operation.Done)
	if s := m.state("dast-dep"); strings.HasPrefix(s, "ii") {
		t.Error(s)
	}

	for _, p := range []string{"dpkg", "base-files", "bash"} {
		if _, r := m.plan(packages.ChangeID, change(packages.Remove, p)); r.Error == "" {
			t.Errorf("removal of %s was planned: %+v", p, r.Plan)
		}
	}
	if _, r := m.plan(packages.ChangeID, change(packages.Remove, "openssh-server")); r.Plan == nil || r.Plan.Phrase == "" || r.Level != operation.Destructive {
		t.Errorf("removing the SSH server needs a typed confirmation: %+v", r)
	}
	m.refused(packages.ChangeID, change(packages.Install, "no-such-package"), "not available")
}

func packageTrouble(t *testing.T, m *machine) {
	withRepo(m)
	install := packages.ChangeParams{Action: packages.Install, Names: []string{"dast-bad"}}

	// The script of dast-bad fails, so it and its library are removed again.
	// Data from earlier must survive that.
	m.sh("root", "mkdir /var/lib/dast-data; echo precious > /var/lib/dast-data/x")
	m.want(packages.ChangeID, install, operation.RolledBack)
	if a, b := m.state("dast-bad"), m.state("dast-badlib"); strings.HasPrefix(a, "i") || strings.HasPrefix(b, "i") {
		t.Errorf("left behind: %s, %s", a, b)
	}
	has(t, m.sh("root", "cat /var/lib/dast-data/x"), "precious")

	// An installation broken by something else is noticed and repaired.
	m.sh("root", "DEBIAN_FRONTEND=noninteractive apt-get -y install dast-bad >/dev/null 2>&1 || true")
	if s := m.state("dast-bad"); s != "iF 1.0" {
		t.Fatal(s)
	}
	m.refused(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: []string{"dast-ok"}}, "Repair")
	repair := packages.ChangeParams{Action: packages.Repair}
	if o := m.want(packages.ChangeID, repair, operation.PartlyDone); len(o.Missing) == 0 {
		t.Errorf("%+v", o)
	}
	m.sh("root", "touch /run/dast-bad-works")
	m.want(packages.ChangeID, repair, operation.Done)
	if s := m.state("dast-bad"); s != "ii 1.0" {
		t.Error(s)
	}
	m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Purge, Names: []string{"dast-bad", "dast-badlib"}}, operation.Done)

	// Another package manager is working.
	m.sh("root", `systemd-run -q --unit dast-lock python3 -c '
import fcntl, time
f = open("/var/lib/dpkg/lock-frontend", "w"); fcntl.lockf(f, fcntl.LOCK_EX); time.sleep(300)'; sleep 1`)
	if o := m.want(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: []string{"dast-dep"}}, operation.RolledBack); !strings.Contains(o.Error, "another program") {
		t.Errorf("%+v", o)
	}
	m.sh("root", "systemctl stop dast-lock")
	if s := m.state("dast-dep"); strings.HasPrefix(s, "ii") {
		t.Error(s)
	}
}

func repositories(t *testing.T, m *machine) {
	withRepo(m)
	list := func() string {
		return m.sh("root", "cd /etc/apt; find sources.list* keyrings -type f -exec sha256sum {} + | sort -k2")
	}
	add := func(name, url, key string) packages.RepositoryParams {
		p := packages.RepositoryParams{Action: packages.Add, Name: name, Entry: repoEntry(url)}
		if key != "" {
			p.Key = m.pubKey(key)
		}
		return p
	}
	const main = "/etc/apt/sources.list.d/dasttest.sources"
	before := list()
	m.want(packages.RepositoryID, add("wrongkey", repoURL, "other"), operation.RolledBack)
	m.want(packages.RepositoryID, add("nokey", repoURL, ""), operation.RolledBack)
	m.want(packages.RepositoryID, add("down", "http://127.0.0.1:9", "good"), operation.RolledBack)
	edit := packages.RepositoryParams{Action: packages.Edit, File: main, Entry: repoEntry("http://127.0.0.1:9")}
	m.want(packages.RepositoryID, edit, operation.RolledBack)
	if after := list(); after != before {
		t.Errorf("not restored:\n%s\nwas\n%s", after, before)
	}
	if s := strings.TrimSpace(m.sh("root", "ls -d /run/dast-check-* 2>/dev/null || true")); s != "" {
		t.Errorf("left behind: %s", s)
	}

	// The fingerprint in the plan is the one GnuPG computes.
	_, r := m.plan(packages.RepositoryID, add("second", repoURL+"/", "good"))
	fpr := strings.TrimSpace(m.sh("root", "gpg --homedir /root/gpg --with-colons --list-keys good@example.invalid 2>/dev/null | awk -F: '$1==\"fpr\"{print $10; exit}'"))
	if r.Plan == nil || len(r.Plan.Changes) != 1 || strings.ReplaceAll(r.Plan.Changes[0].Detail, " ", "") != fpr {
		t.Errorf("%+v, want %s", r, fpr)
	}

	// An unrelated broken repository does not get in the way.
	m.sh("root", "echo 'deb http://127.0.0.1:9/ ./' > /etc/apt/sources.list.d/broken.list")
	for _, a := range []string{packages.Disable, packages.Enable} {
		m.want(packages.RepositoryID, packages.RepositoryParams{Action: a, File: main}, operation.Done)
	}
	m.want(packages.RepositoryID, packages.RepositoryParams{Action: packages.Delete, File: "/etc/apt/sources.list.d/broken.list"}, operation.Done)
	m.want(packages.RefreshID, struct{}{}, operation.Done)

	m.want(packages.PinID, packages.PinParams{Package: "dast-ok", Pin: "version 1.0", Priority: 1001}, operation.Done)
	has(t, m.sh("root", "apt-cache policy dast-ok"), "Candidate: 1.0")
	m.want(packages.PinID, packages.PinParams{Package: "dast-ok"}, operation.Done)
}

// lostConnection cuts the SSH connection while a package script runs.
func lostConnection(t *testing.T, m *machine) {
	withRepo(m)
	for _, c := range []struct{ user, term, command string }{{"alice", "dumb", "dast"}, {"root", "dumb", "dast --text"}, {"root", "xterm", "dast"}} {
		m.sh("root", "rm -f /var/lib/dast-slow.state; dpkg --purge dast-slow >/dev/null 2>&1 || true")
		x := m.interactive(c.user, c.term, c.command)
		if c.term == "xterm" {
			x.see("Software & Packages")
			x.send(key("Software & Packages"))
			x.see("Install by name")
			x.send("2")
			x.see("Recommended packages")
			x.send("dast-slow\t\t\r")
			x.see("Please confirm")
			x.send("\t\r")
		} else {
			x.answer("Choice: ", menu("Software & Packages"))
			x.answer("Choice: ", "2")
			x.answer("Packages", "dast-slow")
			x.answer("Recommended packages", "")
		}
		if c.user != "root" {
			x.answer("assword", password)
		}
		if c.term != "xterm" {
			x.answer("[no]: ", "yes")
		}
		x.expect("slow-script-started")
		x.stop()
		ok := false
		for end := time.Now().Add(40 * time.Second); !ok && time.Now().Before(end); time.Sleep(time.Second) {
			out, _ := m.try("root", "cat /var/lib/dast-slow.state; grep packages.change /var/log/dast/dast.log | tail -1")
			ok = strings.Contains(out, "finished") && strings.Contains(out, "operation completed")
		}
		if s := m.state("dast-slow"); s != "ii 1.0" || !ok {
			t.Errorf("as %s in %s: state %q, finished and logged: %v\n%s", c.user, c.term, s, ok, m.sh("root", "cat /var/lib/dast-slow.state; tail -3 /var/log/dast/dast.log; ps -ef | grep -E 'dast|dpkg|apt' | grep -v grep || true"))
		}
		m.sh("root", "dpkg --configure -a >/dev/null 2>&1 || true")
	}
}

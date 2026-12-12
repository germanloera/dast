//go:build vmtest

package vm

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/users"
)

// pending returns the ID of the change that waits for an answer.
func (m *machine) pending() string {
	m.t.Helper()
	return strings.TrimSpace(m.sh("root", `sed -n 's/^{"id":"\([0-9a-f]*\)".*/\1/p' /run/dast/trial.json 2>/dev/null || true`))
}

func (m *machine) keep() {
	m.t.Helper()
	m.want(operation.TrialKeep, operation.TrialParams{ID: m.pending()}, operation.Done)
}

func (m *machine) allowPasswords() {
	m.t.Helper()
	// The images allow only keys; an ordinary installation allows passwords.
	m.sh("root", `grep -rl ^PasswordAuthentication /etc/ssh | xargs -r sed -i 's/^PasswordAuthentication .*/PasswordAuthentication yes/'; systemctl try-reload-or-restart ssh; sleep 1`)
}

func sshPolicies(t *testing.T, m *machine) {
	set := func(kv ...string) sshd.Params {
		p := sshd.Params{Set: map[string]string{}}
		for i := 0; i < len(kv); i += 2 {
			p.Set[kv[i]] = kv[i+1]
		}
		return p
	}
	effective := func(key, want string) {
		t.Helper()
		if got := strings.TrimSpace(m.sh("root", "mkdir -p /run/sshd; sshd -T | sed -n 's/^"+key+" //p' | tr '\\n' ' '")); got != want {
			t.Errorf("%s is %q, want %q", key, got, want)
		}
	}
	byPassword := []string{"-o", "PreferredAuthentications=password,keyboard-interactive"}
	offers := func(method string, want bool) {
		t.Helper()
		out, _ := m.login("bob", byPassword...)
		if !strings.Contains(out, "Permission denied (") || strings.Contains(out, method) != want {
			t.Errorf("server offers %s: want %v: %s", method, want, out)
		}
	}
	m.allowPasswords()
	offers("password", true)

	// Without a recorded login with a key, passwords stay. Root's key must not
	// count as proof either once root may not log in.
	m.sh("root", "journalctl -q --rotate; journalctl -q --vacuum-time=1s 2>&1; : > /var/log/auth.log; rm -f /var/log/auth.log.1")
	m.refused(sshd.ChangeID, set(sshd.PasswordAuth, "no"), "only after a login with a key has worked")
	m.refused(sshd.ChangeID, set(sshd.AllowUsers, "bob"), "no administrator could log in")
	if _, ok := m.login("bob"); !ok {
		t.Fatal("bob cannot log in")
	}
	m.refused(sshd.ChangeID, set(sshd.PasswordAuth, "no"), "only after a login with a key has worked")
	if _, ok := m.login("alice"); !ok {
		t.Fatal("alice cannot log in")
	}

	// A session that is open during all changes must survive them.
	open := m.interactive("alice", "xterm", "bash --norc")
	open.send("echo start-$((40+2))\r")
	open.expect("start-42")

	m.want(sshd.ChangeID, set(sshd.PasswordAuth, "no", sshd.RootLogin, "no"), operation.Done)
	offers("password", false)
	offers("keyboard-interactive", false)
	if _, ok := m.login("root"); ok {
		t.Error("root can still log in")
	}
	if _, ok := m.login("alice"); !ok {
		t.Error("alice cannot log in with a key")
	}
	if u := m.sh("root", "systemctl list-units --plain --no-legend 'dast-trial-*'"); !strings.Contains(u, "running") {
		t.Errorf("nothing waits to take the change back: %q", u)
	}
	// While it waits, nothing else may change.
	if o := m.do(sshd.ChangeID, set(sshd.MaxTries, "4")); o.Status != operation.Refused || !strings.Contains(o.Error, "waits for your confirmation") {
		t.Errorf("%+v", o)
	}
	// Nobody answers: shorten the time and the old rules must return.
	m.sh("root", `sed -i 's/"deadline":[0-9]*/"deadline":1/' /run/dast/trial.json; for i in $(seq 20); do [ -e /run/dast/trial.json ] || break; sleep 1; done; [ ! -e /run/dast/trial.json ]; [ ! -e `+sshd.File+` ]`)
	offers("password", true)
	if out, ok := m.login("root"); !ok {
		t.Error("root's login did not return: ", out)
	}
	has(t, m.sh("root", "cat /var/log/dast/dast.log"), "was not confirmed in time and was taken back")

	// Confirmed, it stays.
	m.want(sshd.ChangeID, set(sshd.PasswordAuth, "no", sshd.RootLogin, "no"), operation.Done)
	m.keep()
	m.sh("root", "sleep 2; [ ! -e /run/dast/trial.json ]")
	offers("password", false)
	if u := m.sh("root", "systemctl list-units --all --plain --no-legend 'dast-trial-*'"); u != "" {
		t.Errorf("the watcher is still there: %q", u)
	}

	m.want(sshd.ChangeID, set(sshd.AllowUsers, "alice", sshd.MaxTries, "3", sshd.LoginGrace, "20", sshd.AliveEvery, "30", sshd.IdleTimeout, "1"), operation.Done)
	m.keep()
	effective("allowusers", "alice")
	effective("maxauthtries", "3")
	effective("logingracetime", "20")
	effective("clientaliveinterval", "30")
	if _, ok := m.login("bob"); ok {
		t.Error("bob can still log in")
	}
	// An unfinished login and an idle session are ended.
	start := time.Now()
	m.sh("root", "timeout 60 python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\",22)); s.sendall(b\"SSH-2.0-x\\r\\n\")\nwhile s.recv(9999): pass'")
	if d := time.Since(start); d < 15*time.Second || d > 45*time.Second {
		t.Errorf("an unfinished login was ended after %s", d)
	}
	idle := m.interactive("alice", "xterm", "bash --norc")
	idle.send("echo idle-$((40+2))\r")
	idle.expect("idle-42")
	for end := time.Now().Add(150 * time.Second); ; time.Sleep(time.Second) {
		idle.mu.Lock()
		eof := idle.eof
		idle.mu.Unlock()
		if eof {
			break
		}
		if time.Now().After(end) {
			t.Error("an idle session was not ended")
			break
		}
	}
	open.send("echo still-$((40+2))\r")
	open.expect("still-42")
	open.stop()

	// Another file wins: undone, and the file is named.
	m.sh("root", "echo 'MaxAuthTries 9' > "+sshd.Dir+"/00-a.conf")
	if o := m.want(sshd.ChangeID, set(sshd.MaxTries, "5"), operation.RolledBack); !strings.Contains(o.Error, "00-a.conf") {
		t.Errorf("%+v", o)
	}
	m.sh("root", "rm "+sshd.Dir+"/00-a.conf; echo 'Bogus yes' > "+sshd.Dir+"/99-bad.conf")
	m.refused(sshd.ChangeID, set(sshd.MaxTries, "5"), "cannot be read")
	m.sh("root", "rm "+sshd.Dir+"/99-bad.conf")
	effective("maxauthtries", "3")

	// The screens, as a person uses them.
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Security & SSH"))
	x.answer("Choice: ", fmt.Sprint(security("SSH Server")))
	x.answer("[sudo] password for alice: ", password)
	x.expect("Attempts per connection")
	x.answer("Choice: ", "5")
	x.answer("Attempts per connection [3]: ", "4")
	x.page("return by themselves after 5 minutes")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("please confirm")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("Can you still log in?")
	x.answer("Choice: ", "1")
	x.expect("none since the change")
	if _, ok := m.login("alice"); !ok {
		t.Error("alice cannot log in")
	}
	x.answer("Choice: ", "1")
	x.expect("alice from ")
	x.stop() // the person has to come back
	x = m.interactive("alice", "xterm", "dast --text")
	x.expect("Can you still log in?")
	x.answer("Choice: ", "2")
	x.answer("[sudo] password for alice: ", password)
	x.expect("The change stays in place.")
	x.stop()
	effective("maxauthtries", "4")

	m.want(sshd.ChangeID, sshd.Params{Reset: true}, operation.Done)
	m.keep()
	offers("password", true)
	if _, ok := m.login("bob"); !ok {
		t.Error("bob cannot log in after the reset")
	}
	m.sh("root", "[ ! -e "+sshd.File+" ]")
}

func rootAccount(t *testing.T, m *machine) {
	m.sh("root", "command -v cron >/dev/null || { apt-get -qq update; DEBIAN_FRONTEND=noninteractive apt-get -qq -y install cron; } 2>&1")
	su := func(pw string) bool {
		out, _ := m.try("bob", "echo '"+pw+"' | su root -c 'echo uid-$(id -u)' 2>&1")
		return strings.Contains(out, "uid-0")
	}
	sudo := func() bool {
		out, _ := m.try("alice", "echo '"+password+"' | sudo -S id -u 2>/dev/null")
		return strings.TrimSpace(out) == "0"
	}
	hash := func() string { return m.sh("root", "grep ^root: /etc/shadow") }
	before := hash()
	if !su(password) || !sudo() {
		t.Fatal("su or sudo does not work before the test")
	}

	m.sh("root", "usermod -L alice")
	m.refused(users.RootLockID, users.RootLockParams{Locked: true}, "no other working administrator")
	m.sh("root", "usermod -U alice; printf 'alice ALL=(ALL) !ALL\\n' > /etc/sudoers.d/zz; chmod 440 /etc/sudoers.d/zz")
	m.refused(users.RootLockID, users.RootLockParams{Locked: true}, "no other working administrator")
	m.sh("root", "rm /etc/sudoers.d/zz")

	// "Disable Root Login" as a person uses it: SSH first, then the password.
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Security & SSH"))
	x.answer("Choice: ", fmt.Sprint(security("Root Account")))
	x.answer("[sudo] password for alice: ", password)
	x.expect("Password: set.")
	x.answer("Choice: ", "2")
	x.expect("refuse root in the SSH server, then lock the password")
	x.answer("Press Enter to go back: ", "")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("Can you still log in?")
	x.answer("Choice: ", "2")
	x.expect("The change stays in place.")
	x.answer("Press Enter to go back: ", "")
	x.page(`type "LOCK root"`)
	x.send("LOCK root\r")
	x.page("The change was made and checked.")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("Password: locked. Through SSH: no.")
	x.stop()

	if su(password) {
		t.Error("su still accepts the password")
	}
	if _, ok := m.login("root"); ok {
		t.Error("root can log in through SSH")
	}
	c := m.console()
	c.send("\r")
	c.answer("login: ", "root")
	c.answer("assword: ", password)
	c.expect("ncorrect")
	c.stop()
	m.sh("root", "systemctl restart serial-getty@ttyS0") // a fresh prompt for the next test
	if !sudo() {
		t.Error("sudo no longer works")
	}
	if out := m.sh("alice", "echo '"+password+"' | sudo -S -i id -u 2>/dev/null"); !strings.Contains(out, "0") {
		t.Errorf("sudo -i: %q", out)
	}
	m.sh("root", `rm -f /run/cron-ran; echo '* * * * * root touch /run/cron-ran' > /etc/cron.d/dast-test; systemctl start cron
for i in $(seq 90); do [ -e /run/cron-ran ] && break; sleep 1; done; rm /etc/cron.d/dast-test; [ -e /run/cron-ran ]`)

	m.want(users.RootLockID, users.RootLockParams{}, operation.Done)
	if hash() != before || !su(password) {
		t.Error("unlocking did not bring the old password back")
	}
	m.want(users.RootPasswordID, users.RootPasswordParams{Password: "another-Pass-1"}, operation.Done)
	if su(password) || !su("another-Pass-1") {
		t.Error("the new password is not in use")
	}
	for _, f := range []string{"/var/log/dast", "/root/helper.err"} {
		if out, _ := m.try("root", "grep -rl another-Pass-1 "+f); out != "" {
			t.Errorf("the password is in %s", out)
		}
	}
	m.sh("root", "echo 'root:"+password+"' | chpasswd")
	m.want(sshd.ChangeID, sshd.Params{Reset: true}, operation.Done)
	m.keep()
}

// dialog opens a module of the security menu.
func (m *machine) dialog(module string) *terminal {
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Security & SSH"))
	x.answer("Choice: ", fmt.Sprint(security(module)))
	return x
}

func deployKeys(t *testing.T, m *machine) {
	m.allowPasswords()
	m.sh("root", "rm -rf /home/alice/.config/dast /home/alice/.ssh/id_* /home/alice/.ssh/known_hosts*; cp -p /home/bob/.ssh/authorized_keys /root/bob-keys")
	const pass = "a long passphrase"
	x := m.dialog("SSH Keys")
	for _, k := range []struct{ name, pass string }{{"id_ed25519", pass}, {"id_plain", ""}} {
		x.answer("Choice: ", "1")
		x.answer("File name", k.name)
		x.answer("Directory", "")
		x.answer("Comment", "made by dast")
		x.answer("Passphrase (not shown): ", k.pass)
		x.answer("Repeat passphrase (not shown): ", k.pass)
		x.page("Type yes to continue")
		x.send("yes\r")
		x.expect("created and read back")
		x.answer("Press Enter to go back: ", "")
	}
	x.stop()
	if p := m.sh("root", "cd /home/alice/.ssh; stat -c '%a %U' id_ed25519 id_plain id_plain.pub"); p != "600 alice\n600 alice\n644 alice\n" {
		t.Errorf("%q", p)
	}
	if out, _ := m.try("alice", "ssh-keygen -y -P '' -f .ssh/id_ed25519"); !strings.Contains(out, "passphrase") {
		t.Errorf("the key is not protected: %s", out)
	}

	print := func() string {
		return strings.Fields(m.sh("root", "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"))[1]
	}
	deploy := func(key string) *terminal {
		x := m.dialog("Servers")
		x.answer("Choice: ", "1")
		x.answer("User and server", "bob@127.0.0.1")
		x.answer("SSH port", "")
		x.expect("Which key shall open bob@127.0.0.1?")
		x.answer("Choice: ", key)
		return x
	}
	known := func() string { return m.sh("root", "cat /home/alice/.ssh/known_hosts 2>/dev/null || true") }

	// First contact: shown, and nothing happens without a yes.
	x = deploy("1")
	x.page("First contact with this server")
	x.page("Type yes to continue")
	x.send("\r")
	x.expect("Servers")
	x.stop()
	if known() != "" {
		t.Error("the server was trusted without an answer")
	}
	x = deploy("1")
	x.page("First contact with this server")
	x.page("Type yes to continue")
	x.mu.Lock()
	all := x.buf.String()
	x.mu.Unlock()
	if strings.Contains(all, "ssh-ed25519") && !strings.Contains(all, print()) {
		t.Errorf("the fingerprint is not the one of the server: %s", all)
	}
	x.send("yes\r")
	x.expect("How do you log in to bob@127.0.0.1?")
	x.answer("Choice: ", "1")
	x.answer("Password (not shown): ", password)
	x.page("Install the key now?")
	x.send("yes\r")
	x.answer("Passphrase (not shown): ", pass)
	x.page("a new connection with only this key works")
	x.answer("Press Enter to go back: ", "")
	x.expect("Remember this server?")
	x.answer("Choice: ", "1")
	x.expect("last 20")
	x.stop()
	if got, want := m.sh("root", "cat /home/bob/.ssh/authorized_keys"), m.sh("root", "cat /root/bob-keys /home/alice/.ssh/id_ed25519.pub"); got != want {
		t.Errorf("authorized_keys is %q, want %q", got, want)
	}
	if p := m.sh("root", "stat -c '%a %U' /home/bob/.ssh /home/bob/.ssh/authorized_keys"); p != "700 bob\n600 bob\n" {
		t.Errorf("%q", p)
	}
	if out := m.sh("root", "grep -rlE --exclude=authorized_keys '"+password+"|"+pass+"' /home/alice /var/log/dast 2>/dev/null || true"); out != "" {
		t.Errorf("a secret was stored in %s", out)
	}
	// OpenSSH's own client accepts what DAST wrote: the record and the keys.
	m.sh("root", "cat /home/alice/.ssh/id_plain.pub >> /home/bob/.ssh/authorized_keys")
	if out := m.sh("alice", "ssh -i .ssh/id_plain -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes bob@127.0.0.1 id -un"); out != "bob\n" {
		t.Errorf("%q", out)
	}

	// Again with the key itself: nothing is added.
	before := m.sh("root", "cat /home/bob/.ssh/authorized_keys")
	x = deploy("2")
	x.expect("How do you log in")
	x.answer("Choice: ", "3") // the key without passphrase
	x.page("Install the key now?")
	x.send("yes\r")
	x.page("was there already, nothing was added")
	x.page("a new connection with only this key works")
	x.stop()
	if got := m.sh("root", "cat /home/bob/.ssh/authorized_keys"); got != before {
		t.Errorf("%q, want %q", got, before)
	}

	// Remove the other key on the server; the one in use is refused.
	x = m.dialog("Servers")
	x.answer("Choice: ", "3")
	x.expect("Keys on the server")
	x.answer("Choice: ", "4")
	x.expect("How do you log in")
	x.answer("Choice: ", "3")
	for _, c := range []struct{ n, want string }{{"3", "this connection uses that key"}, {"2", "Keys on"}} {
		x.expect("in use now")
		x.answer("Choice: ", c.n)
		x.page("Remove now?")
		x.send("yes\r")
		x.expect(c.want)
		if c.n == "3" {
			x.answer("Press Enter to go back: ", "")
		}
	}
	x.stop()
	if got := m.sh("root", "cat /home/bob/.ssh/authorized_keys"); got != m.sh("root", "cat /root/bob-keys /home/alice/.ssh/id_plain.pub") {
		t.Errorf("after the removal: %q", got)
	}

	// Another identity: warned, refused by default, replaced only on purpose.
	old, trusted := print(), known()
	m.sh("root", "mkdir /root/hostkeys; mv /etc/ssh/ssh_host_* /root/hostkeys/; ssh-keygen -A >/dev/null; systemctl restart ssh; sleep 1")
	x = deploy("1")
	x.page("WARNING: the identity of this server has changed")
	x.page(old)
	x.page("Anything else cancels")
	x.send("yes\r")
	x.expect("Servers")
	x.stop()
	if known() != trusted {
		t.Error("the new identity was accepted")
	}
	x = deploy("1")
	x.page("Anything else cancels")
	x.send("TRUST 127.0.0.1\r")
	x.expect("How do you log in")
	x.stop()
	m.sh("alice", "ssh -i .ssh/id_plain -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes bob@127.0.0.1 true")
	m.sh("root", "rm /etc/ssh/ssh_host_*; mv /root/hostkeys/* /etc/ssh/; rmdir /root/hostkeys; systemctl restart ssh; cp -p /root/bob-keys /home/bob/.ssh/authorized_keys; rm -rf /home/alice/.config/dast /home/alice/.ssh/id_* /home/alice/.ssh/known_hosts*")
}
